#!/usr/bin/env python3
#
# app/manager/guard.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Default-deny boundary in front of every route, including routes added later."""

import asyncio
import json
import logging
import sqlite3
from dataclasses import replace
from http import HTTPStatus
from http.cookies import CookieError, SimpleCookie
from urllib.parse import quote

from fastapi.routing import iter_route_contexts
from starlette.routing import compile_path

from .access import Actor, Declaration, Need, RefusalError, allows
from .auth_store import AuthClosedError
from .settings import NETLOC, Settings
from .web.pages import PROTECTED_PAGES

COOKIE = "__Host-jfm_session"
CSRF_HEADER = b"x-csrf-token"
MAX_BODY = 8192
LIVENESS = "/health/live"
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
# Before the claim, under any host name.
CLAIM_ROUTES = frozenset({("GET", "/claim"), ("GET", "/api/v1/auth/claim"), ("POST", "/api/v1/auth/claim")})
# All that answers under an address that waits for its confirmation.
PENDING_ROUTES = frozenset(
    {
        ("GET", "/login"),
        ("POST", "/api/v1/auth/login"),
        ("GET", "/api/v1/auth/session"),
        ("POST", "/api/v1/auth/logout"),
        ("GET", "/settings"),
        ("POST", "/api/v1/settings/public-url/confirm"),
        ("POST", "/api/v1/settings/public-url/cancel"),
    }
)
INSECURE_CLAIM = (
    "This address cannot be claimed. Open the page through the https address of your reverse proxy; "
    "plain http works only on the server itself (localhost)."
)
CONTENT_SECURITY_POLICY = (
    b"default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; "
    b"connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
)
SECURITY_HEADERS = (
    (b"content-security-policy", CONTENT_SECURITY_POLICY),
    (b"referrer-policy", b"same-origin"),
    (b"x-content-type-options", b"nosniff"),
)
ASSET_CACHE = b"public, max-age=31536000, immutable"

log = logging.getLogger("uvicorn.error.jfm_auth")


def header_values(scope: dict, name: bytes) -> list[str]:
    return [value.decode("latin-1") for key, value in scope["headers"] if key.lower() == name]


def session_token(scope: dict) -> str | None:
    """The one session cookie; several candidates are refused rather than chosen."""
    found = []
    for header in header_values(scope, b"cookie"):
        for part in header.split(";"):
            if part.strip().startswith(f"{COOKIE}="):
                cookie = SimpleCookie()
                try:
                    cookie.load(part.strip())
                except CookieError:
                    return None
                found.extend(morsel.value for morsel in cookie.values())
    return found[0] if len(found) == 1 else None


async def respond(send, status: int, detail: str) -> None:
    body = json.dumps({"detail": detail}).encode()
    headers = [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body})


async def redirect(send, location: str) -> None:
    headers = [(b"location", location.encode()), (b"content-length", b"0")]
    await send({"type": "http.response.start", "status": 303, "headers": headers})
    await send({"type": "http.response.body", "body": b""})


async def redirect_to_login(send, scope: dict) -> None:
    query = [f"next={quote(scope['path'], safe='')}"]
    if session_token(scope):
        query.append("reason=expired")
    await redirect(send, f"/login?{'&'.join(query)}")


class Guard:
    def __init__(self, app, *, state):
        self.app = app
        self.state = state
        self.reported_closed = False
        self.routes: list | None = None

    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan":
            await self.app(scope, receive, send)
            return
        if scope["type"] != "http":
            await send({"type": "websocket.close", "code": 1008})
            return
        if scope["path"] == LIVENESS:
            if scope["method"] == "GET":
                await self.app(scope, receive, send)
            else:
                await respond(send, 405, "Method Not Allowed")
            return
        started = False

        async def guarded_send(message):
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
                headers = [(key, value) for key, value in message.get("headers", []) if key.lower() != b"cache-control"]
                versioned = message["status"] == HTTPStatus.OK and scope["path"] in self.state.asset_paths
                headers += [(b"cache-control", ASSET_CACHE if versioned else b"no-store"), *SECURITY_HEADERS]
                message = {**message, "headers": headers}
            await send(message)

        status = 500

        async def noted_send(message):
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
            await guarded_send(message)

        try:
            try:
                await self._authorize(scope)
                await self.app(scope, await self._buffered(scope, receive), noted_send)
            except RefusalError as refusal:
                status = refusal.status
                raise
            finally:
                await self._record_refusal(scope, status)
        except RefusalError as refusal:
            await self._refuse(guarded_send, scope, refusal)
        except AuthClosedError:
            log.warning("event=authentication_closed_session_key_unusable")
            if not started:
                await respond(guarded_send, 503, "Authentication is unavailable")

    async def _refuse(self, send, scope: dict, refusal: RefusalError) -> None:
        page = scope["method"] == "GET" and scope["path"] in PROTECTED_PAGES
        if refusal.status == HTTPStatus.SEE_OTHER:
            # Relative, so that no Host value is reflected.
            await redirect(send, "/claim")
        elif refusal.status == HTTPStatus.TEMPORARY_REDIRECT:
            await redirect(send, "/password")
        elif refusal.status == HTTPStatus.UNAUTHORIZED and page:
            await redirect_to_login(send, scope)
        else:
            await respond(send, refusal.status, refusal.detail)

    def _route(self, scope: dict) -> tuple[Declaration | None, dict, bool]:
        """Declaration and path parameters of the route that will answer, and whether only the method differs."""
        if self.routes is None:
            self.routes = [
                (compile_path(route.path)[0], route.methods or set(), getattr(route.endpoint, "access", None))
                for route in iter_route_contexts(scope["app"].router.routes)
            ]
        other_method = False
        for pattern, methods, declared in self.routes:
            if found := pattern.match(scope["path"]):
                if scope["method"] in methods:
                    return declared, found.groupdict(), False
                other_method = True
        return None, {}, other_method

    async def _record_refusal(self, scope: dict, status: int) -> None:
        """A signed-in user's change that was not made; accepted ones are recorded with the change."""
        state = scope.get("state", {})
        declared = state.get("declared")
        if (
            scope["method"] in SAFE_METHODS
            or status < HTTPStatus.BAD_REQUEST
            or status == HTTPStatus.TOO_MANY_REQUESTS
            or "actor" not in state
        ):
            return
        # A broker change has completed its own entry.
        if declared is None or declared.kind is None or state.get("audited"):
            return
        params = state["params"]
        target = next((value for name, value in reversed(params.items()) if name != "tenant_id"), "")
        try:
            management = self.state.management.acting(state["actor"], all_tenants=state["session"].all_tenants)
            await asyncio.to_thread(
                management.record_refusal,
                state.get("audit_kind", declared.kind),
                status,
                target,
                params.get("tenant_id"),
                params.get("domain_id") if "tenant_id" not in params else None,
            )
        except sqlite3.Error as error:
            log.exception("event=audit_write_failed error=%s", type(error).__name__)

    async def _address(self, scope: dict) -> tuple[Settings, bool]:
        """The settings of this request and whether it uses the pending address; refuses every other Host/Origin."""
        method = scope["method"]
        mutating = method not in SAFE_METHODS
        hosts = [value.lower() for value in header_values(scope, b"host")]
        origins = header_values(scope, b"origin")
        candidates = [(self.state.settings, False)]
        if self.state.settings is None:
            try:
                row = await asyncio.to_thread(self.state.store.access)
                # For the claim page and the redirect to it, without a second read.
                scope.setdefault("state", {}).update(
                    owner_missing=not row["has_admin"], address_missing=row["public_url"] is None
                )
                if row["public_url"] is None:
                    return self._unclaimed(row, scope, hosts, origins), False
                proxies = json.loads(row["trusted_proxies"])
                candidates = [(Settings.parse(row["public_url"], proxies), False)]
                if row["pending_url"] and self.state.clock() < row["pending_until"]:
                    candidates.append((Settings.parse(row["pending_url"], proxies), True))
            except (sqlite3.Error, ValueError, AttributeError) as error:
                log.exception("event=public_address_unreadable error=%s", type(error).__name__)
                raise RefusalError(503, "The settings cannot be read") from None
        elif self.state.settings.public_origin is None:
            raise RefusalError(503, "The public URL is not configured")
        matching = [(settings, pending) for settings, pending in candidates if hosts == [settings.public_host]]
        if not matching:
            raise RefusalError(400, "Invalid host")
        for settings, pending in matching:
            if not mutating or origins == [settings.public_origin]:
                return settings, pending
        raise RefusalError(403, "Invalid origin")

    def _unclaimed(self, row: dict, scope: dict, hosts: list[str], origins: list[str]) -> Settings:
        if row["has_admin"]:
            if not self.reported_closed:
                self.reported_closed = True
                log.error("event=no_public_address command='admin_cli.py settings set-public-url URL'")
            raise RefusalError(503, "No public address is stored; the operator sets it in the container")
        method = scope["method"]
        if len(hosts) != 1 or not NETLOC.fullmatch(hosts[0]):
            raise RefusalError(400, "Invalid host")
        if method == "GET" and scope["path"] in ("/", "/login"):
            raise RefusalError(303, "Claim the installation first")
        asset = method == "GET" and scope["path"] in self.state.asset_paths
        if not asset and (method, scope["path"]) not in CLAIM_ROUTES:
            raise RefusalError(403, "The installation has to be claimed first")
        # Stored by the operator before the claim; an unreadable list raises and answers 503.
        proxied = Settings.parse(None, json.loads(row["trusted_proxies"] or "[]"))
        if method in SAFE_METHODS:
            return proxied
        if len(origins) != 1:
            raise RefusalError(403, "Invalid origin")
        try:
            settings = Settings.parse(origins[0])
        except ValueError:
            raise RefusalError(403, INSECURE_CLAIM) from None
        if hosts != [settings.public_host] or origins != [settings.public_origin]:
            raise RefusalError(403, "Invalid origin")
        return replace(settings, trusted_proxies=proxied.trusted_proxies)

    async def _authorize(self, scope: dict) -> None:
        method = scope["method"]
        settings, pending = await self._address(scope)
        asset = method == "GET" and scope["path"] in self.state.asset_paths
        if pending and not asset and (method, scope["path"]) not in PENDING_ROUTES:
            raise RefusalError(403, "Confirm the new address first")
        scope.setdefault("state", {}).update(settings=settings, pending_address=pending)
        if method == "GET" and scope["path"] in ("/", "/login") and scope["state"].get("owner_missing"):
            raise RefusalError(303, "Claim the installation first")
        mutating = method not in SAFE_METHODS
        declared, params, other_method = self._route(scope)
        if asset or (declared and declared.need == Need.PUBLIC):
            return
        auth = getattr(self.state, "auth", None)
        token = session_token(scope)
        session = None
        if auth is not None and token:
            session = await asyncio.to_thread(auth.authenticate, token, now=int(self.state.clock()))
        if session is None:
            raise RefusalError(401, "Authentication required")
        client = settings.source(
            scope["client"][0] if scope.get("client") else "", header_values(scope, b"x-forwarded-for")
        )
        actor = Actor(session.name, client, session.admin_id, session.session_id, self.state.clock)
        scope["state"].update(session=session, actor=actor, declared=declared, params=params)
        if mutating:
            presented = header_values(scope, CSRF_HEADER)
            if len(presented) != 1 or not await asyncio.to_thread(auth.csrf_matches, token, presented[0]):
                raise RefusalError(403, "Invalid CSRF token")
        if declared is None:
            raise RefusalError(405, "Method Not Allowed") if other_method else RefusalError(404, "Not Found")
        if session.must_change_password and declared.need != Need.ACCOUNT:
            if method == "GET" and scope["path"] in PROTECTED_PAGES:
                raise RefusalError(307, "Change your password first")
            raise RefusalError(403, "Change your password first")
        if not allows(session.role, session.all_tenants, declared.need):
            raise RefusalError(403, "Not permitted")

    async def _buffered(self, scope: dict, receive):
        """Read at most MAX_BODY before the application parses anything."""
        body = bytearray()
        while True:
            message = await receive()
            if message["type"] != "http.request":
                raise RefusalError(400, "Incomplete request")
            body += message.get("body", b"")
            if len(body) > MAX_BODY:
                raise RefusalError(413, "Request too large")
            if not message.get("more_body", False):
                break
        if body:
            types = header_values(scope, b"content-type")
            if len(types) != 1 or types[0].partition(";")[0].strip().lower() != "application/json":
                raise RefusalError(415, "Content type must be application/json")
        replayed = False

        async def replay():
            nonlocal replayed
            if replayed:
                return await receive()
            replayed = True
            return {"type": "http.request", "body": bytes(body), "more_body": False}

        return replay
