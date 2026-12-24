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
from http import HTTPStatus
from http.cookies import CookieError, SimpleCookie
from urllib.parse import quote

from .auth_store import AuthClosedError
from .web.pages import PROTECTED_PAGES, PUBLIC_PAGES

COOKIE = "__Host-jfm_session"
CSRF_HEADER = b"x-csrf-token"
MAX_BODY = 8192
LIVENESS = "/health/live"
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
API_PUBLIC = (("GET", "/api/v1/auth/claim"), ("POST", "/api/v1/auth/claim"), ("POST", "/api/v1/auth/login"))
PUBLIC = frozenset(API_PUBLIC) | {("GET", path) for path in PUBLIC_PAGES}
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


class RefusalError(Exception):
    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status = status
        self.detail = detail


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


async def redirect_to_login(send, scope: dict) -> None:
    query = [f"next={quote(scope['path'], safe='')}"]
    if session_token(scope):
        query.append("reason=expired")
    headers = [(b"location", f"/login?{'&'.join(query)}".encode()), (b"content-length", b"0")]
    await send({"type": "http.response.start", "status": 303, "headers": headers})
    await send({"type": "http.response.body", "body": b""})


class Guard:
    def __init__(self, app, *, state):
        self.app = app
        self.state = state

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

        try:
            await self._authorize(scope)
            await self.app(scope, await self._buffered(scope, receive), guarded_send)
        except RefusalError as refusal:
            if (
                refusal.status == HTTPStatus.UNAUTHORIZED
                and scope["method"] == "GET"
                and scope["path"] in PROTECTED_PAGES
            ):
                await redirect_to_login(guarded_send, scope)
            else:
                await respond(guarded_send, refusal.status, refusal.detail)
        except AuthClosedError:
            log.warning("event=authentication_closed_session_key_unusable")
            if not started:
                await respond(guarded_send, 503, "Authentication is unavailable")

    async def _authorize(self, scope: dict) -> None:
        settings = self.state.settings
        method = scope["method"]
        if settings.public_origin is None:
            raise RefusalError(503, "The public URL is not configured")
        if [value.lower() for value in header_values(scope, b"host")] != [settings.public_host]:
            raise RefusalError(400, "Invalid host")
        mutating = method not in SAFE_METHODS
        if mutating and header_values(scope, b"origin") != [settings.public_origin]:
            raise RefusalError(403, "Invalid origin")
        if (method, scope["path"]) in PUBLIC or (method == "GET" and scope["path"] in self.state.asset_paths):
            return
        auth = getattr(self.state, "auth", None)
        token = session_token(scope)
        session = None
        if auth is not None and token:
            session = await asyncio.to_thread(auth.authenticate, token, now=int(self.state.clock()))
        if session is None:
            raise RefusalError(401, "Authentication required")
        if mutating:
            presented = header_values(scope, CSRF_HEADER)
            if len(presented) != 1 or not await asyncio.to_thread(auth.csrf_matches, token, presented[0]):
                raise RefusalError(403, "Invalid CSRF token")
        scope.setdefault("state", {})["session"] = session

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
