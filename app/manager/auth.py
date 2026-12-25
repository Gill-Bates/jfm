#!/usr/bin/env python3
#
# app/manager/auth.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Claim, login, session and password routes."""

import asyncio
import logging
import re
import sqlite3
from http import HTTPStatus

from fastapi import APIRouter, Request, Response
from pydantic import BaseModel, ConfigDict, Field, StrictStr

from app.broker.errors import Code, Status
from app.broker.fields import is_id

from .access import Actor, Need, requires
from .auth_store import Admin, AuthClosedError, AuthStore, Limit
from .broker import BrokerClient, BrokerReply, BrokerRequestError, BrokerUnavailableError
from .guard import COOKIE, RefusalError, header_values, session_token
from .passwords import MAX_PASSWORD, HasherBusyError, acceptable_name, acceptable_password

SOURCE_WINDOW = 900
ACCOUNT_SOURCE_FAILURES = 5
SOURCE_FAILURES = 20
ACCOUNT_FAILURES = 100
ACCOUNT_WINDOW = 3600
TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")

log = logging.getLogger("uvicorn.error.jfm_auth")
router = APIRouter(prefix="/api/v1/auth")


def observe_ownership(broker: BrokerClient) -> BrokerReply | None:
    try:
        reply = broker.ownership()
    except BrokerUnavailableError:
        return None
    return reply if reply.status == Status.SUCCEEDED else None


class Body(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Login(Body):
    name: StrictStr = Field(max_length=64)
    password: StrictStr = Field(max_length=MAX_PASSWORD)


class Claim(Body):
    token: StrictStr = Field(max_length=64)
    name: StrictStr = Field(max_length=64)
    password: StrictStr = Field(max_length=MAX_PASSWORD)
    request_key: StrictStr = Field(max_length=128)


ADDRESS_ADVICE = " and, if it reports no public address, settings set-public-url URL"


class PasswordChange(Body):
    current_password: StrictStr = Field(max_length=MAX_PASSWORD)
    new_password: StrictStr = Field(max_length=MAX_PASSWORD)


class ThrottledError(RefusalError):
    def __init__(self, retry_after: int):
        super().__init__(429, "Too many attempts")
        self.retry_after = retry_after


def anonymous(request: Request, attempt: Attempt) -> Actor:
    return Actor("", attempt.source, clock=request.app.state.clock)


class Attempt:
    """One counted credential attempt; it stays a failure unless forgiven."""

    def __init__(self, request: Request, name: str, *, account_wide: bool):
        self.auth = request.app.state.auth
        self.now = int(request.app.state.clock())
        peer = request.client.host if request.client else ""
        self.source = request.state.settings.source(peer, header_values(request.scope, b"x-forwarded-for"))
        self.name = name
        self.account_wide = account_wide
        self.limits: list[Limit] = []

    async def admit(self) -> None:
        # A claim names no account, and must not depend on a session key that its repair replaces.
        digest = await asyncio.to_thread(self.auth.name_digest, self.name) if self.name else "claim"
        self.pair = f"pair:{digest}:{self.source}"
        self.limits = [
            Limit(self.pair, ACCOUNT_SOURCE_FAILURES, SOURCE_WINDOW, blocking=True),
            Limit(f"source:{self.source}", SOURCE_FAILURES, SOURCE_WINDOW, blocking=True),
        ]
        if self.account_wide:
            self.limits.append(Limit(f"account:{digest}", ACCOUNT_FAILURES, ACCOUNT_WINDOW, blocking=False))
        admission = await asyncio.to_thread(self.auth.admit, self.limits, now=self.now)
        if admission.retry_after:
            raise ThrottledError(admission.retry_after)
        if admission.alert:
            log.warning("event=login_failures_across_sources")
        if admission.delay:
            await asyncio.sleep(admission.delay)

    async def forgive(self, *, succeeded: bool = False) -> None:
        await asyncio.to_thread(self.auth.forgive, self.limits, clear=self.pair if succeeded else None)


def _set_session(response: Response, token: str, lifetime: int) -> None:
    response.set_cookie(
        COOKIE, token, max_age=lifetime, path="/", secure=True, httponly=True, samesite="strict"
    )


async def _verified(request: Request, name: str, password: str) -> tuple[Admin, Attempt]:
    attempt = Attempt(request, name, account_wide=True)
    await attempt.admit()
    admin = await asyncio.to_thread(attempt.auth.admin, name)
    try:
        matched = await request.app.state.passwords.verify(admin.password_hash if admin else None, password)
    except HasherBusyError:
        await attempt.forgive()
        raise
    if not matched or not admin.enabled:
        raise RefusalError(401, "Invalid name or password")
    return admin, attempt


async def _sign_in_failed(request: Request, kind: str, name: str, status: int) -> None:
    state = request.app.state
    peer = request.client.host if request.client else ""
    source = request.state.settings.source(peer, header_values(request.scope, b"x-forwarded-for"))
    actor = Actor("", source, clock=state.clock)
    try:
        await asyncio.to_thread(state.auth.record_sign_in_failure, kind, name, status, actor)
    except (OSError, sqlite3.Error, AuthClosedError) as error:
        log.exception("event=audit_write_failed error=%s", type(error).__name__)


@router.get("/claim")
@requires(Need.PUBLIC)
async def claim_state(request: Request) -> dict[str, str | bool]:
    state = request.app.state
    reply = await state.claim_observer.read(state.broker)
    if reply is None:
        raise RefusalError(503, "The installation state is unavailable")
    return {"claim": reply.result["claim"], "available": reply.result["available"]}


async def _require_repaired_claim(state, attempt: Attempt) -> None:
    """An existing owner is replaced only while a fresh observation says the broker was repaired."""
    reply = await asyncio.to_thread(observe_ownership, state.broker)
    if reply is None or reply.result.get("available") is not True:
        await attempt.forgive()
        raise RefusalError(503, "The installation state is unavailable")
    if reply.result.get("claim") != "unclaimed":
        raise RefusalError(409, "This installation already has an owner")


@router.post("/claim", status_code=201)
@requires(Need.PUBLIC)
async def claim(request: Request, body: Claim) -> dict[str, str | list[str]]:
    try:
        return await _claim(request, body)
    except RefusalError as refusal:
        if refusal.status != HTTPStatus.TOO_MANY_REQUESTS:
            await _sign_in_failed(request, "auth.claim", body.name.lower(), refusal.status)
        raise


async def _claim(request: Request, body: Claim) -> dict[str, str | list[str]]:
    """Consume the claim, then set the administrator; safe to repeat until an owner exists."""
    name = body.name.lower()
    if not acceptable_name(name):
        raise RefusalError(422, "The name must be 3 to 64 characters of a-z, 0-9 and . _ @ -")
    if not acceptable_password(body.password, name):
        raise RefusalError(422, "The password must have 12 to 128 characters and differ from the name")
    if not TOKEN.fullmatch(body.token) or not is_id(body.request_key):
        raise RefusalError(422, "Invalid claim request")
    state = request.app.state
    replace = await asyncio.to_thread(state.auth.owner_was_created)
    if not replace:
        await asyncio.to_thread(state.auth.require_key)
    # Counted before any broker call, so anonymous requests cannot use up its connections.
    attempt = Attempt(request, "", account_wide=False)
    await attempt.admit()
    # A repeat is refused once the token expired or, for an existing owner, was consumed.
    advice = (
        f"run the operator command recover{ADDRESS_ADVICE}"
        if replace
        else f"repeat with the same request key; if that is refused, run the operator command recover{ADDRESS_ADVICE}"
    )
    if replace:
        await _require_repaired_claim(state, attempt)
    try:
        # Hashed first: a refusal for load must not use up the one-time token.
        password_hash = await state.passwords.hash(body.password)
        reply = await asyncio.to_thread(state.broker.consume_claim, body.token, body.request_key)
    except HasherBusyError:
        await attempt.forgive()
        raise
    except BrokerRequestError:
        raise RefusalError(422, "Invalid claim request") from None
    except BrokerUnavailableError:
        await attempt.forgive()
        raise RefusalError(503, f"Claim outcome unknown; {advice}") from None
    if reply.status == Status.REJECTED and reply.error_code == Code.CLAIM_REFUSED:
        raise RefusalError(403, "Claim refused")
    if reply.status != Status.SUCCEEDED or reply.result.get("claim") != "claimed":
        await attempt.forgive()
        raise RefusalError(503, f"Claim not completed; {advice}")
    state.claim_observer.invalidate()
    try:
        owner = (name, password_hash, request.state.settings.public_origin)
        actor = anonymous(request, attempt)
        created = await _set_owner(state.auth, owner, replace=replace, now=attempt.now, actor=actor)
        await attempt.forgive(succeeded=True)
    except (OSError, sqlite3.Error, AuthClosedError) as error:
        log.warning("event=claim_consumed_without_administrator error=%s", type(error).__name__)
        raise RefusalError(503, f"Claim not completed; {advice}") from None
    return created


async def _set_owner(
    auth: AuthStore, owner: tuple, *, replace: bool, now: int, actor: Actor
) -> dict[str, str | list[str]]:
    name, password_hash, public_url = owner
    if replace:
        others = await asyncio.to_thread(auth.recover, name, password_hash, now=now, public_url=public_url, actor=actor)
        return {"name": name, "other_administrators": others}
    created = await asyncio.to_thread(
        auth.create_first_admin, name, password_hash, now=now, public_url=public_url, actor=actor
    )
    if not created:
        raise RefusalError(409, "This installation already has an owner")
    return {"name": name}


def _require_session(session: tuple | None) -> None:
    if session is None:
        raise RefusalError(401, "Invalid name or password")


@router.post("/login")
@requires(Need.PUBLIC)
async def login(request: Request, response: Response, body: Login) -> dict[str, str]:
    name = body.name.lower()
    try:
        admin, attempt = await _verified(request, name, body.password)
        session = await asyncio.to_thread(
            attempt.auth.create_session,
            admin,
            now=attempt.now,
            replaces=session_token(request.scope),
            actor=anonymous(request, attempt),
        )
        _require_session(session)
    except RefusalError as refusal:
        if refusal.status != HTTPStatus.TOO_MANY_REQUESTS:
            await _sign_in_failed(request, "auth.login", name, refusal.status)
        raise
    await attempt.forgive(succeeded=True)
    _set_session(response, session[0], session[2])
    return {"name": admin.name, "csrf_token": session[1]}


@router.get("/session")
@requires(Need.ACCOUNT)
async def session_info(request: Request) -> dict[str, str | int]:
    session = request.state.session
    return {"name": session.name, "csrf_token": session.csrf_token, "expires_at": session.expires_at}


@router.post("/logout", status_code=204)
@requires(Need.ACCOUNT, "auth.logout")
async def logout(request: Request) -> Response:
    state = request.app.state
    await asyncio.to_thread(
        state.auth.revoke, request.state.session.session_id, now=int(state.clock()), actor=request.state.actor
    )
    response = Response(status_code=204)
    response.delete_cookie(COOKIE, path="/", secure=True, httponly=True, samesite="strict")
    return response


@router.post("/password")
@requires(Need.ACCOUNT, "auth.password")
async def change_password(request: Request, response: Response, body: PasswordChange) -> dict[str, str]:
    name = request.state.session.name
    if not acceptable_password(body.new_password, name):
        raise RefusalError(422, "The password must have 12 to 128 characters and differ from the name")
    admin, attempt = await _verified(request, name, body.current_password)
    await attempt.forgive(succeeded=True)
    if request.state.session.must_change_password and body.new_password == body.current_password:
        raise RefusalError(422, "The password must differ from the current one")
    password_hash = await request.app.state.passwords.hash(body.new_password)
    session = await asyncio.to_thread(
        attempt.auth.change_password, admin, password_hash, now=attempt.now, actor=request.state.actor
    )
    if session is None:
        raise RefusalError(409, "The password was changed concurrently")
    _set_session(response, session[0], session[2])
    return {"name": name, "csrf_token": session[1]}
