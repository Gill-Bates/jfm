#!/usr/bin/env python3
#
# tests/management/test_auth.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Administrator claim, sessions, CSRF, throttling and the default-deny boundary over real ASGI."""

import asyncio
import io
import json
import logging
import os
import secrets
import signal
import sqlite3
import stat
import sys
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager, closing, contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest import mock
from unittest.mock import patch

import pytest
from argon2 import PasswordHasher

from app.broker.errors import Code, Status
from app.broker.protocol import CORE_ENGINES
from app.manager import admin_cli, auth, auth_store
from app.manager.access import ABSOLUTE_SECONDS, SYSTEM
from app.manager.app import create_app
from app.manager.broker import BrokerReply, BrokerUnavailableError
from app.manager.database import close_store, open_store
from app.manager.passwords import MAX_PENDING, WORKERS, HasherBusyError, Passwords, new_hasher
from app.manager.settings import Settings

check = unittest.TestCase()
ORIGIN = "https://mail.example.test"
SETTINGS = Settings.parse(ORIGIN)
TOKEN = "T" * 43
KEY = "a" * 32
PASSWORD = secrets.token_urlsafe(24)
OTHER = secrets.token_urlsafe(24)


class FakeBroker:
    """The broker's claim contract: one winner, replayable only with its token and request key."""

    def __init__(self):
        self.receipt = None
        self.consumed = []
        self.lose_reply = False
        self.token = TOKEN
        self.available = True
        self.observed = 0
        self.revision, self.installs, self.identity, self.lose_install = 0, {}, {}, False
        self.certificate = {}

    def repair(self):
        self.receipt, self.token = None, "R" * 43

    def ownership(self):
        self.observed += 1
        claim = "claimed" if self.receipt or not self.available else "unclaimed"
        setup = {"setup": "open", "setup_available": True, "revision": self.revision or None}
        found = {"claim": claim, "available": self.available} | setup | self.identity | self.certificate
        return BrokerReply(Status.SUCCEEDED, None, found, None)

    def observe_service(self, service):
        result = {"service": service, "state": "disabled", "desired": "disabled", "revision": None}
        return BrokerReply(Status.SUCCEEDED, None, result, None)

    def observe_engines(self):
        return BrokerReply(Status.SUCCEEDED, None, dict.fromkeys(CORE_ENGINES, "unknown"), None)

    def install_setup(self, params, request_key):
        """setup.install: a replayed key returns its result, a stale expectation changes nothing."""
        if request_key not in self.installs:
            if params["expected_revision"] != self.revision:
                return BrokerReply(Status.REJECTED, None, None, Code.GENERATION_CONFLICT, "after_observe", "stale")
            self.identity = {name: params[name] for name in ("host_name", "mail_domain", "tls_mode")}
            self.revision += 1
            self.installs[request_key] = self.revision
        if self.lose_install:
            self.lose_install = False
            raise BrokerUnavailableError
        return BrokerReply(Status.SUCCEEDED, None, {"revision": self.installs[request_key]}, None)

    def consume_claim(self, token, request_key):
        self.consumed.append(request_key)
        if token != self.token or self.receipt not in (None, request_key):
            return BrokerReply(Status.REJECTED, None, None, Code.CLAIM_REFUSED)
        self.receipt = request_key
        if self.lose_reply:
            self.lose_reply = False
            raise BrokerUnavailableError
        return BrokerReply(Status.SUCCEEDED, None, {"claim": "claimed"}, None)


class Client:
    def __init__(self, app, peer="192.0.2.10"):
        self.app = app
        self.peer = peer
        self.cookie = None
        self.csrf = None

    async def call(self, method, path, body=None, *, headers=None, raw=None):
        sent = {"host": "mail.example.test"}
        if method != "GET":
            sent["origin"] = ORIGIN
        if self.cookie:
            sent["cookie"] = f"__Host-jfm_session={self.cookie}"
        if self.csrf and method != "GET":
            sent["x-csrf-token"] = self.csrf
        payload = raw if raw is not None else b"" if body is None else json.dumps(body).encode()
        if payload:
            sent["content-type"] = "application/json"
        sent.update(headers or {})
        messages = []
        pending = [{"type": "http.request", "body": payload, "more_body": False}]

        async def receive():
            return pending.pop() if pending else {"type": "http.disconnect"}

        async def send(message):
            messages.append(message)

        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "scheme": "http",
            "method": method,
            "path": path.partition("?")[0],
            "raw_path": path.partition("?")[0].encode(),
            "query_string": path.partition("?")[2].encode(),
            "root_path": "",
            "headers": [(k.encode(), v.encode()) for k, v in sent.items() if v is not None],
            "client": (self.peer, 40000),
            "server": ("127.0.0.1", 8080),
        }
        await self.app(scope, receive, send)
        start = next(m for m in messages if m["type"] == "http.response.start")
        data = b"".join(m.get("body", b"") for m in messages if m["type"] == "http.response.body")
        replied = {k.decode(): v.decode() for k, v in start["headers"]}
        if cookie := replied.get("set-cookie"):
            self.cookie = cookie.split(";")[0].partition("=")[2].strip('"') or None
        result = json.loads(data) if data else None
        if isinstance(result, dict) and "csrf_token" in result:
            self.csrf = result["csrf_token"]
        return start["status"], result, replied

    async def claim(self, name="admin", key=KEY, token=TOKEN, password=PASSWORD, **kwargs):
        body = {"token": token, "name": name, "password": password, "request_key": key}
        return await self.call("POST", "/api/v1/auth/claim", body, **kwargs)

    async def login(self, name="admin", password=PASSWORD, **kwargs):
        return await self.call("POST", "/api/v1/auth/login", {"name": name, "password": password}, **kwargs)


@asynccontextmanager
async def running(path, broker=None, settings=SETTINGS):
    app = create_app(path / "management.sqlite", settings)

    @app.post("/api/v1/added-later")
    async def added_later():
        return {"reached": True}

    async with app.router.lifespan_context(app):
        app.state.broker = broker or FakeBroker()
        app.state.now = 1_000_000
        app.state.clock = lambda: app.state.now
        yield app


def rows(path, sql):
    with closing(sqlite3.connect(path / "management.sqlite")) as connection:
        return connection.execute(sql).fetchall()


@pytest.fixture
def restored_umask():
    """The operator CLI narrows the process umask, which later tests would inherit."""
    previous = os.umask(0)
    os.umask(previous)
    yield
    os.umask(previous)


@pytest.fixture
def unprivileged_cli(monkeypatch):
    """Run as root, the test directory is root-owned, which the operator command refuses."""
    monkeypatch.setattr(admin_cli, "drop_to_owner", lambda _directory: None)


def scenario(function):
    def run(tmp_path, caplog):
        caplog.set_level(logging.DEBUG)
        asyncio.run(function(tmp_path))
        for secret in (TOKEN, PASSWORD, OTHER):
            check.assertNotIn(secret, caplog.text)

    run.__name__ = function.__name__
    return run


@scenario
async def test_new_routes_are_closed_by_default(path):
    async with running(path) as app:
        client = Client(app)
        for method, route in (("POST", "/api/v1/added-later"), ("GET", "/anything"), ("DELETE", "/api/v1/auth/claim")):
            status, _, headers = await client.call(method, route)
            check.assertEqual((status, headers["cache-control"]), (401, "no-store"))
        await client.claim()
        await client.login()
        # Without a declared permission a session does not open it either.
        status, body, _ = await client.call("POST", "/api/v1/added-later")
        check.assertEqual((status, body), (404, {"detail": "Not Found"}))


@scenario
async def test_session_cookie_csrf_origin_and_host(path):
    async with running(path) as app:
        client = Client(app)
        check.assertEqual((await client.claim())[0], 201)
        status, _, headers = await client.login()
        check.assertEqual(status, 200)
        attributes = headers["set-cookie"].lower()
        for attribute in ("__host-jfm_session=", "secure", "httponly", "samesite=strict", "path=/"):
            check.assertIn(attribute, attributes)
        check.assertNotIn("domain=", attributes)
        check.assertEqual((await client.call("GET", "/api/v1/auth/session"))[1]["name"], "admin")
        for headers, expected in (
            ({"x-csrf-token": None}, 403),
            ({"x-csrf-token": "wrong"}, 403),
            ({"origin": None}, 403),
            ({"origin": "https://attacker.example.test"}, 403),
            ({"host": "attacker.example.test"}, 400),
        ):
            status = (await client.call("POST", "/api/v1/auth/logout", headers=headers))[0]
            check.assertEqual(status, expected, headers)
        status = (await client.login(headers={"origin": None}))[0]
        check.assertEqual(status, 403)
        stored = client.cookie
        check.assertNotIn(stored.partition(".")[2], str(rows(path, "SELECT * FROM sessions")))
        check.assertEqual((await client.call("POST", "/api/v1/auth/logout"))[0], 204)
        client.cookie = stored
        check.assertEqual((await client.call("GET", "/api/v1/auth/session"))[0], 401)


@scenario
async def test_refused_bodies_are_not_echoed(path):
    async with running(path) as app:
        client = Client(app)
        for body in ({"name": "admin", "password": PASSWORD, "extra": OTHER}, {"password": PASSWORD}):
            status, reply, _ = await client.call("POST", "/api/v1/auth/login", body)
            check.assertEqual((status, reply), (422, {"detail": "Invalid request"}))
        check.assertEqual((await client.call("POST", "/api/v1/auth/login", raw=b"{" + PASSWORD.encode()))[0], 422)
        check.assertEqual((await client.call("POST", "/api/v1/auth/login", raw=b"x" * 8193))[0], 413)
        headers = {"content-type": "text/plain"}
        check.assertEqual((await client.call("POST", "/api/v1/auth/login", raw=b"{}", headers=headers))[0], 415)


@scenario
async def test_racing_claimants_give_one_administrator(path):
    async with running(path) as app:
        results = await asyncio.gather(
            Client(app, "192.0.2.1").claim("first", "1" * 32), Client(app, "192.0.2.2").claim("second", "2" * 32)
        )
        check.assertEqual(sorted(status for status, _, _ in results), [201, 403])
        check.assertEqual(len(rows(path, "SELECT name FROM admins")), 1)


@scenario
async def test_refused_claims(path):
    broker = FakeBroker()
    async with running(path, broker) as app:
        client = Client(app)
        check.assertEqual((await client.claim(password=PASSWORD[:5]))[0], 422)
        check.assertEqual((await client.claim(name="a b"))[0], 422)
        check.assertEqual(broker.consumed, [])
        check.assertEqual((await client.claim(token="W" * 43))[0], 403)
        check.assertEqual((await client.claim())[0], 201)
        check.assertEqual((await client.claim())[0], 409)
        check.assertEqual((await client.claim("other", "b" * 32))[0], 409)


@scenario
async def test_interrupted_claim_resumes_after_restart_for_the_same_claimant_only(path):
    broker = FakeBroker()
    broker.lose_reply = True
    async with running(path, broker) as app:
        status, body, _ = await Client(app).claim()
        check.assertEqual(status, 503)
        check.assertIn("recover", body["detail"])
    async with running(path, broker) as app:
        check.assertEqual((await Client(app).claim(key="b" * 32))[0], 403)
        check.assertEqual((await Client(app).claim())[0], 201)
        check.assertEqual((await Client(app).login())[0], 200)


@scenario
async def test_lost_database_stays_closed_until_operator_recovery(path):
    broker = FakeBroker()
    async with running(path, broker) as app:
        client = Client(app)
        await client.claim()
        await client.login()
        cookie = client.cookie
    (path / "management.sqlite").unlink()
    async with running(path, broker) as app:
        client = Client(app)
        check.assertEqual((await client.claim())[0], 409)
        client.cookie = cookie
        check.assertEqual((await client.call("GET", "/api/v1/auth/session"))[0], 401)


@scenario
async def test_session_expiry_password_change_and_restart(path):
    broker = FakeBroker()
    async with running(path, broker) as app:
        client, second = Client(app), Client(app)
        await client.claim()
        await client.login()
        await second.login()
        previous = client.cookie
        await client.login()
        check.assertNotEqual(client.cookie, previous)
        change = {"current_password": PASSWORD, "new_password": OTHER}
        check.assertEqual((await client.call("POST", "/api/v1/auth/password", change))[0], 200)
        check.assertEqual((await client.call("GET", "/api/v1/auth/session"))[0], 200)
        check.assertEqual((await second.call("GET", "/api/v1/auth/session"))[0], 401)
        cookie = client.cookie
    async with running(path, broker) as app:
        client = Client(app)
        client.cookie = cookie
        check.assertEqual((await client.call("GET", "/api/v1/auth/session"))[0], 200)
        app.state.now += auth_store.IDLE_SECONDS
        check.assertEqual((await client.call("GET", "/api/v1/auth/session"))[0], 401)
        check.assertEqual((await client.login(password=OTHER))[0], 200)
        for _ in range(ABSOLUTE_SECONDS // 1500 + 1):
            app.state.now += 1500
            status = (await client.call("GET", "/api/v1/auth/session"))[0]
        check.assertEqual(status, 401)


@pytest.mark.parametrize("damage", [lambda key: key.unlink(), lambda key: key.write_bytes(b"x" * 32)])
def test_lost_or_replaced_session_key_closes_authentication(tmp_path, damage):
    async def exercise():
        async with running(tmp_path) as app:
            client = Client(app)
            await client.claim()
            await client.login()
            key = tmp_path / auth_store.KEY_FILE
            check.assertEqual(key.stat().st_mode & 0o777, 0o600)
            damage(key)
            check.assertEqual((await client.call("GET", "/api/v1/auth/session"))[0], 503)
            check.assertEqual((await Client(app).login())[0], 503)

    asyncio.run(exercise())


@scenario
async def test_unknown_accounts_look_and_cost_like_wrong_passwords(path):
    verified = []
    verify = PasswordHasher.verify

    def recording(hasher, verifier, password):
        verified.append(verifier.split("$")[1:4])
        return verify(hasher, verifier, password)

    async with running(path) as app:
        await Client(app).claim()
        with patch.object(PasswordHasher, "verify", recording):
            known = await Client(app).login(password=OTHER)
            unknown = await Client(app).login(name="nobody", password=OTHER)
        check.assertEqual(known[:2], unknown[:2])
        check.assertEqual(known[0], 401)
        check.assertEqual(verified[0], verified[1])


@scenario
async def test_throttle_delays_grow_without_permanent_lockout_and_ignore_forged_headers(path):
    async with running(path) as app:
        await Client(app).claim()
        client = Client(app)
        for number in range(5):
            forged = {"x-forwarded-for": f"198.51.100.{number}"}
            check.assertEqual((await client.login(password=OTHER, headers=forged))[0], 401)
        status, _, headers = await client.login()
        check.assertEqual((status, headers["retry-after"]), (429, "2"))
        app.state.now += 2
        check.assertEqual((await client.login(password=OTHER))[0], 401)
        check.assertEqual((await client.login())[2]["retry-after"], "4")
        check.assertEqual((await Client(app, "192.0.2.99").login())[0], 200)
        app.state.now += 4
        check.assertEqual((await client.login())[0], 200)
        names = [await Client(app, "192.0.2.50").login(name=f"name{n}", password=OTHER) for n in range(21)]
        check.assertEqual([status for status, _, _ in names], [401] * 20 + [429])


@scenario
async def test_parallel_guesses_do_not_pass_the_limit(path):
    async with running(path) as app:
        await Client(app).claim()
        results = await asyncio.gather(*(Client(app).login(password=OTHER) for _ in range(8)))
        check.assertEqual(sorted(status for status, _, _ in results), [401] * 5 + [429] * 3)


def test_concurrent_logins_are_bounded(tmp_path):
    release = threading.Event()
    verify = PasswordHasher.verify

    def held(hasher, verifier, password):
        release.wait(10)
        return verify(hasher, verifier, password)

    async def exercise():
        async with running(tmp_path) as app:
            await Client(app).claim()
            with patch.object(PasswordHasher, "verify", held):
                tasks = [asyncio.create_task(Client(app, f"192.0.2.{n}").login()) for n in range(12)]
                try:
                    # The refused requests finish while the admitted ones are still held.
                    for refused in asyncio.as_completed(tasks, timeout=10):
                        check.assertEqual((await refused)[0], 503)
                        if sum(task.done() for task in tasks) == len(tasks) - MAX_PENDING:
                            break
                finally:
                    release.set()
                statuses = [status for status, _, _ in await asyncio.gather(*tasks)]
            check.assertEqual(sorted(statuses), [200] * MAX_PENDING + [503] * (len(tasks) - MAX_PENDING))

    asyncio.run(exercise())


def test_rejected_password_submissions_do_not_exhaust_capacity(monkeypatch):
    calls = []
    submit = ThreadPoolExecutor.submit
    error = RuntimeError("rejected")
    pools = []

    def pool_factory(**kwargs):
        pool = ThreadPoolExecutor(**kwargs)
        pools.append(pool)
        return pool

    def rejected(pool, function, *args, **kwargs):
        if pool in pools:
            raise error
        return submit(pool, function, *args, **kwargs)

    async def exercise():
        monkeypatch.setattr("app.manager.passwords.ThreadPoolExecutor", pool_factory)
        passwords = Passwords()
        try:
            with patch.object(ThreadPoolExecutor, "submit", rejected):
                for _ in range(MAX_PENDING + 1):
                    with pytest.raises(RuntimeError):
                        await passwords.hash(PASSWORD)
            monkeypatch.setattr(PasswordHasher, "hash", lambda _hasher, value: calls.append(value) or "verifier")
            check.assertEqual(await passwords.hash(PASSWORD), "verifier")
            check.assertEqual(calls, [PASSWORD])
        finally:
            passwords.close()

    asyncio.run(asyncio.wait_for(exercise(), timeout=10))


def test_thread_start_failure_cancels_partial_submission_before_reusing_capacity(monkeypatch):
    calls = []
    start = threading.Thread.start
    error = RuntimeError("rejected")

    def rejected(thread):
        if thread.name.startswith("argon2"):
            raise error
        return start(thread)

    async def exercise():
        passwords = Passwords()
        monkeypatch.setattr(PasswordHasher, "hash", lambda _hasher, value: calls.append(value) or "verifier")
        try:
            with patch.object(threading.Thread, "start", rejected):
                for _ in range(MAX_PENDING + 1):
                    with pytest.raises(RuntimeError):
                        await passwords.hash(OTHER)
            check.assertEqual(await passwords.hash(PASSWORD), "verifier")
            check.assertEqual(calls, [PASSWORD])
        finally:
            passwords.close()

    asyncio.run(asyncio.wait_for(exercise(), timeout=10))


def test_cancelled_password_callers_keep_running_work_in_the_admission_limit(monkeypatch):
    release = threading.Event()

    async def exercise():
        passwords = Passwords()
        loop = asyncio.get_running_loop()
        started, completed = asyncio.Queue(), asyncio.Queue()

        def held(_hasher, value):
            loop.call_soon_threadsafe(started.put_nowait, value)
            try:
                check.assertTrue(release.wait(5))
                return "verifier"
            finally:
                loop.call_soon_threadsafe(completed.put_nowait, value)

        monkeypatch.setattr(PasswordHasher, "hash", held)
        tasks = []
        try:
            for _ in range(WORKERS):
                tasks.append(asyncio.create_task(passwords.hash(PASSWORD)))
                await started.get()
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            tasks = [asyncio.create_task(passwords.hash(PASSWORD)) for _ in range(MAX_PENDING - WORKERS)]
            await asyncio.sleep(0)
            with pytest.raises(HasherBusyError):
                await passwords.hash(OTHER)
            release.set()
            await asyncio.gather(*tasks)
            for _ in range(MAX_PENDING):
                await completed.get()
            check.assertEqual(await passwords.hash(PASSWORD), "verifier")
        finally:
            release.set()
            await asyncio.gather(*tasks, return_exceptions=True)
            passwords.close()

    asyncio.run(asyncio.wait_for(exercise(), timeout=10))


def test_cancelled_pool_recovery_and_close_never_overlap_password_executors():
    release, resume_shutdown = threading.Event(), threading.Event()
    start, shutdown = threading.Thread.start, ThreadPoolExecutor.shutdown
    pools, calls = [], []

    def pool_factory(**kwargs):
        pools.append(ThreadPoolExecutor(**kwargs))
        return pools[-1]

    def thread_start(thread):
        if thread.name == "argon2_1":
            raise RuntimeError
        return start(thread)

    async def exercise():
        loop, started, draining = asyncio.get_running_loop(), asyncio.Event(), asyncio.Event()

        def held(_hasher, value):
            calls.append(value)
            loop.call_soon_threadsafe(started.set)
            check.assertTrue(release.wait(5))
            return "verifier"

        def drain(pool, *args, **kwargs):
            if pool in pools:
                loop.call_soon_threadsafe(draining.set)
                check.assertTrue(resume_shutdown.wait(5))
            return shutdown(pool, *args, **kwargs)

        with patch("app.manager.passwords.ThreadPoolExecutor", pool_factory):
            passwords = Passwords()
            with (
                patch.object(PasswordHasher, "hash", held),
                patch.object(threading.Thread, "start", thread_start),
                patch.object(ThreadPoolExecutor, "shutdown", drain),
            ):
                tasks = [asyncio.create_task(passwords.hash(PASSWORD))]
                try:
                    await started.wait()
                    tasks.append(asyncio.create_task(passwords.hash(OTHER)))
                    await draining.wait()
                    tasks[1].cancel()
                    with pytest.raises(asyncio.CancelledError):
                        await tasks[1]
                    with pytest.raises(HasherBusyError):
                        await passwords.hash(OTHER)
                    check.assertEqual(len(pools), 1)
                    tasks.append(asyncio.create_task(asyncio.to_thread(passwords.close)))
                    release.set()
                    check.assertEqual(await tasks[0], "verifier")
                    # Let the existing worker consume all queued work before shutdown can cancel it.
                    with patch.object(ThreadPoolExecutor, "_adjust_thread_count", lambda _pool: None):
                        await asyncio.wrap_future(pools[0].submit(resume_shutdown.set))
                    await tasks[2]
                    with pytest.raises(HasherBusyError):
                        await passwords.hash(OTHER)
                    check.assertLessEqual(len(pools), 2)
                    check.assertEqual(calls, [PASSWORD])
                    check.assertFalse(any(thread.name.startswith("argon2") for thread in threading.enumerate()))
                finally:
                    release.set()
                    resume_shutdown.set()
                    await asyncio.gather(*tasks, return_exceptions=True)
                    passwords.close()

    asyncio.run(asyncio.wait_for(exercise(), timeout=10))


def test_failed_pool_recovery_stays_closed_until_partial_queue_is_drained(monkeypatch):
    calls, pools, closed = [], [], []
    shutdown = ThreadPoolExecutor.shutdown

    def pool_factory(**kwargs):
        pool = ThreadPoolExecutor(**kwargs)
        pools.append(pool)
        return pool

    async def exercise():
        monkeypatch.setattr("app.manager.passwords.ThreadPoolExecutor", pool_factory)
        passwords = Passwords()
        monkeypatch.setattr(PasswordHasher, "hash", lambda _hasher, value: calls.append(value) or "verifier")
        monkeypatch.setattr(
            ThreadPoolExecutor, "shutdown", lambda pool, **kwargs: closed.append(pool) or shutdown(pool, **kwargs)
        )
        try:
            # Both Argon2 submission and the recovery offload fail before a thread can start.
            with patch.object(threading.Thread, "start", side_effect=RuntimeError), pytest.raises(HasherBusyError):
                await passwords.hash(PASSWORD)
            with pytest.raises(HasherBusyError):
                await passwords.hash(OTHER)
            passwords.close()
            with pytest.raises(HasherBusyError):
                await passwords.hash(OTHER)
            check.assertEqual((calls, len(pools)), ([], 1))
        finally:
            passwords.close()
        check.assertEqual(closed, pools)

    asyncio.run(asyncio.wait_for(exercise(), timeout=10))


@pytest.mark.parametrize("lose_database", [False, True])
def test_repaired_claim_replaces_the_credential_and_only_with_the_new_token(tmp_path, lose_database):
    broker = FakeBroker()

    async def exercise():
        async with running(tmp_path, broker) as app:
            client = Client(app)
            check.assertEqual((await client.claim())[1], {"name": "admin"})
            app.state.auth.recover("second", new_hasher().hash(PASSWORD), now=1)
            await client.login()
            cookie = client.cookie
        if lose_database:
            (tmp_path / "management.sqlite").unlink()
        broker.repair()
        async with running(tmp_path, broker) as app:
            key = (tmp_path / auth_store.KEY_FILE).read_bytes()
            before = None if lose_database else rows(tmp_path, "SELECT * FROM admins")
            sessions = rows(tmp_path, "SELECT * FROM sessions")
            broker.available = False
            check.assertEqual((await Client(app).claim(token="R" * 43, password=OTHER))[0], 503)
            broker.available = True
            check.assertEqual((await Client(app).claim(password=OTHER))[0], 403)
            if before is not None:
                check.assertEqual(rows(tmp_path, "SELECT * FROM admins"), before)
            check.assertEqual(rows(tmp_path, "SELECT * FROM sessions"), sessions)
            check.assertEqual((tmp_path / auth_store.KEY_FILE).read_bytes(), key)
            results = await asyncio.gather(
                *(Client(app, f"192.0.2.{n}").claim(key=str(n) * 32, token="R" * 43, password=OTHER) for n in (1, 2))
            )
            check.assertEqual(sorted(status for status, _, _ in results), [201, 403])
            replaced = min(results, key=lambda result: result[0])[1]
            others = [] if lose_database else ["second"]
            check.assertEqual(replaced, {"name": "admin", "other_administrators": others})
            check.assertNotEqual((tmp_path / auth_store.KEY_FILE).read_bytes(), key)
            client = Client(app)
            client.cookie = cookie
            check.assertEqual((await client.call("GET", "/api/v1/auth/session"))[0], 401)
            check.assertEqual((await Client(app).claim())[0], 409)
            check.assertEqual((await Client(app).login())[0], 401)
            check.assertEqual((await Client(app).login(password=OTHER))[0], 200)

    asyncio.run(exercise())


def test_claims_on_an_owned_installation_are_counted_before_the_broker_is_asked(tmp_path):
    broker = FakeBroker()

    async def exercise():
        async with running(tmp_path, broker) as app:
            await Client(app).claim()
            observed = broker.observed
            results = await asyncio.gather(*(Client(app, "192.0.2.9").claim() for _ in range(8)))
            check.assertEqual(sorted(status for status, _, _ in results), [409] * 5 + [429] * 3)
            check.assertEqual(broker.observed - observed, 5)
            broker.repair()
            broker.lose_reply = True
            status, body, _ = await Client(app).claim(token="R" * 43, password=OTHER)
            check.assertEqual(status, 503)
            check.assertIn("recover", body["detail"])

    asyncio.run(exercise())


@pytest.mark.usefixtures("restored_umask", "unprivileged_cli")
def test_crash_after_consuming_a_repaired_claim_leaves_recovery_working(tmp_path, monkeypatch):
    broker = FakeBroker()

    async def exercise():
        async with running(tmp_path, broker) as app:
            await Client(app).claim()
            broker.repair()

            with patch.object(app.state.auth, "recover", side_effect=OSError):
                status, body, _ = await Client(app).claim(token="R" * 43, password=OTHER)
            check.assertEqual(status, 503)
            check.assertIn("recover", body["detail"])
            check.assertEqual((await Client(app).claim(token="R" * 43, password=OTHER))[0], 409)
            check.assertEqual((await Client(app).login())[0], 200)

    asyncio.run(exercise())
    monkeypatch.setattr(admin_cli, "installation_is_claimed", lambda: broker.receipt is not None)
    monkeypatch.setattr("sys.stdin", io.StringIO(OTHER + "\n"))
    admin_cli.main(["recover", "--name", "admin", "--database", str(tmp_path / "management.sqlite")])


@pytest.mark.parametrize("restart", [False, True])
def test_marker_lost_to_a_crash_is_written_again(tmp_path, restart):
    broker = FakeBroker()
    marker = tmp_path / auth_store.CREATED_MARKER

    async def exercise():
        async with running(tmp_path, broker) as app:
            await Client(app).claim()
            marker.unlink()
            if not restart:
                check.assertEqual((await Client(app).claim())[0], 409)
                check.assertTrue(marker.exists())
        if restart:
            async with running(tmp_path, broker):
                check.assertTrue(marker.exists())

    asyncio.run(exercise())


@scenario
async def test_claim_state_is_shared_and_cached_but_claims_observe_afresh(path):
    broker = FakeBroker()
    async with running(path, broker) as app:
        replies = await asyncio.gather(*(Client(app).call("GET", "/api/v1/auth/claim") for _ in range(20)))
        check.assertEqual({status for status, _, _ in replies}, {200})
        await Client(app).call("GET", "/api/v1/auth/claim")
        check.assertEqual(broker.observed, 1)
        await Client(app).claim()
        check.assertEqual((await Client(app).call("GET", "/api/v1/auth/claim"))[1]["claim"], "claimed")
        broker.repair()
        check.assertEqual((await Client(app).claim(token="R" * 43))[0], 201)


@scenario
async def test_account_limit_across_sources_delays_and_alerts_without_lockout(path):
    check.assertEqual((auth.ACCOUNT_FAILURES, auth.ACCOUNT_WINDOW), (100, 3600))
    async with running(path) as app:
        await Client(app).claim()
        slept = []

        async def record(seconds):
            slept.append(seconds)

        with (
            patch.object(auth, "ACCOUNT_FAILURES", 3),
            patch.object(auth.asyncio, "sleep", record),
            check.assertLogs(auth.log, logging.WARNING) as logged,
        ):
            for number in range(5):
                await Client(app, f"192.0.2.{number}").login(password=OTHER)
            check.assertEqual((await Client(app, "192.0.2.77").login())[0], 200)
        check.assertEqual([record.getMessage() for record in logged.records], ["event=login_failures_across_sources"])
        check.assertEqual(slept, [1, 2, 3])


@scenario
async def test_session_free_routes_refuse_foreign_origins_and_other_content_types(path):
    broker = FakeBroker()
    async with running(path, broker) as app:
        for route in ("/api/v1/auth/claim", "/api/v1/auth/login"):
            for origin in (None, "https://attacker.example.test", "null"):
                status = (await Client(app).call("POST", route, {}, headers={"origin": origin}))[0]
                check.assertEqual(status, 403, (route, origin))
            for content_type in (None, "text/plain", "application/x-www-form-urlencoded"):
                headers = {"content-type": content_type}
                status = (await Client(app).call("POST", route, {}, headers=headers))[0]
                check.assertEqual(status, 415, (route, content_type))
        check.assertEqual(broker.consumed, [])


def test_filling_the_table_never_evicts_an_active_block(tmp_path, monkeypatch):
    monkeypatch.setattr(auth_store, "MAX_BUCKETS", 10)

    async def exercise():
        async with running(tmp_path) as app:
            admit = app.state.auth.admit

            def limit(bucket):
                return [auth_store.Limit(bucket, 5, 900, blocking=True)]

            for _ in range(5):
                admit(limit("blocked"), now=1)
            for number in range(50):
                check.assertEqual(admit(limit(f"b{number}"), now=2).retry_after, 0)
            check.assertEqual(rows(tmp_path, "SELECT failures FROM throttle WHERE bucket = 'blocked'"), [(5,)])
            for number in range(9):
                for _ in range(5):
                    admit(limit(f"held{number}"), now=3)
            check.assertGreater(admit(limit("newcomer"), now=4).retry_after, 0)
            check.assertEqual(len(rows(tmp_path, "SELECT * FROM throttle")), 10)
            check.assertEqual(admit(limit("newcomer"), now=1000).retry_after, 0)

    asyncio.run(exercise())


@scenario
async def test_clock_stepping_back_neither_blocks_nor_extends_sessions(path):
    async with running(path) as app:
        client = Client(app)
        await client.claim()
        await client.login()
        for _ in range(6):
            await Client(app, "192.0.2.9").login(password=OTHER)
        app.state.now -= 86_400
        check.assertEqual((await client.call("GET", "/api/v1/auth/session"))[0], 401)
        check.assertEqual((await Client(app, "192.0.2.9").login())[0], 200)


def test_throttle_storage_is_bounded_and_keeps_active_and_drops_expired_counters(tmp_path, monkeypatch):
    monkeypatch.setattr(auth_store, "MAX_BUCKETS", 10)

    async def exercise():
        async with running(tmp_path) as app:
            admit = app.state.auth.admit
            active = [auth_store.Limit("active", 5, 900, blocking=True)]
            for number in range(50):
                admit([auth_store.Limit(f"b{number}", 5, 900, blocking=True)], now=number)
                if number % 8 == 0:
                    admit(active, now=number)
            check.assertGreater(admit(active, now=50).retry_after, 0)
            check.assertEqual(len(rows(tmp_path, "SELECT * FROM throttle")), 10)
            admit([auth_store.Limit("late", 5, 900, blocking=True)], now=10_000)
            check.assertEqual(rows(tmp_path, "SELECT bucket FROM throttle"), [("late",)])

    asyncio.run(exercise())


def test_only_a_configured_proxy_names_the_client():
    proxied = Settings.parse(ORIGIN, ["192.0.2.1"])
    chain = ["203.0.113.9, 198.51.100.7"]
    check.assertEqual(SETTINGS.source("192.0.2.1", chain), "192.0.2.1")
    check.assertEqual(proxied.source("192.0.2.2", chain), "192.0.2.2")
    check.assertEqual(proxied.source("192.0.2.1", chain), "198.51.100.7")
    check.assertEqual(proxied.source("192.0.2.1", ["not-an-address"]), "192.0.2.1")
    check.assertEqual(proxied.source("2001:db8::1", []), "2001:db8::/64")


@pytest.mark.parametrize(
    ("url", "proxies"),
    [
        ("http://mail.example.test", []),
        ("https://mail.example.test/path", []),
        (None, ["127.0.0.1"]),
        (None, ["192.0.2.0/24"]),
    ],
)
def test_unsafe_settings_are_refused(url, proxies):
    with pytest.raises(ValueError, match=r"https|Loopback|single IP"):
        Settings.parse(url, proxies)


@scenario
async def test_without_a_public_url_only_liveness_answers(path):
    async with running(path, settings=Settings()) as app:
        check.assertEqual((await Client(app).claim())[0], 503)
        check.assertEqual((await Client(app).call("GET", "/health/live"))[0], 200)


@pytest.mark.usefixtures("restored_umask", "unprivileged_cli")
def test_operator_recovery_restores_access_and_revokes_sessions(tmp_path, monkeypatch, capsys):
    broker = FakeBroker()
    broker.receipt = KEY

    async def before():
        async with running(tmp_path, broker) as app:
            app.state.auth.create_first_admin("admin", new_hasher().hash(PASSWORD), now=1)
            app.state.auth.recover("second", new_hasher().hash(PASSWORD), now=1)
            client = Client(app)
            await client.login()
            (tmp_path / auth_store.KEY_FILE).unlink()
            return client.cookie

    cookie = asyncio.run(before())
    monkeypatch.setattr(admin_cli, "installation_is_claimed", lambda: True)
    monkeypatch.setattr("sys.stdin", io.StringIO(OTHER + "\n"))
    admin_cli.main(["recover", "--name", "admin", "--database", str(tmp_path / "management.sqlite")])
    output = capsys.readouterr()
    check.assertNotIn(OTHER, output.out + output.err)
    check.assertIn("remain valid: second\n", output.out)
    check.assertEqual(rows(tmp_path, "SELECT count(*) FROM admins"), [(2,)])

    async def after():
        async with running(tmp_path, broker) as app:
            client = Client(app)
            client.cookie = cookie
            check.assertEqual((await client.call("GET", "/api/v1/auth/session"))[0], 401)
            check.assertEqual((await Client(app).login())[0], 401)
            check.assertEqual((await Client(app).login(password=OTHER))[0], 200)

    asyncio.run(after())


@pytest.mark.usefixtures("restored_umask", "unprivileged_cli")
def test_operator_recovery_refuses_an_unclaimed_installation(tmp_path, monkeypatch):
    monkeypatch.setattr(admin_cli, "installation_is_claimed", lambda: False)
    with pytest.raises(SystemExit) as error:
        admin_cli.main(["recover", "--name", "admin", "--database", str(tmp_path / "management.sqlite")])
    check.assertEqual(error.value.code, 1)
    check.assertEqual(list(tmp_path.iterdir()), [])


@contextmanager
def owned_auth(path):
    store = open_store(path / "management.sqlite")
    try:
        value = auth_store.AuthStore(store, path)
        value.require_key()
        value.create_first_admin("admin", new_hasher().hash(PASSWORD), now=1)
        yield value
    finally:
        close_store(store)


def assert_usable(value):
    value.require_key()
    admin = value.admin("admin")
    token, *_ = value.create_session(admin, now=10)
    check.assertIsNotNone(value.authenticate(token, now=10))
    value.recover("admin", new_hasher().hash(OTHER), now=11)
    value.require_key()


def test_a_failed_recovery_leaves_the_session_key_usable(tmp_path):
    with owned_auth(tmp_path) as value:
        value.store.connection.execute(
            "CREATE TEMP TRIGGER refuse BEFORE UPDATE ON admins BEGIN SELECT RAISE(ABORT, 'refused'); END"
        )
        with pytest.raises(sqlite3.IntegrityError):
            value.recover("admin", new_hasher().hash(OTHER), now=2)
        value.store.connection.execute("DROP TRIGGER refuse")
        assert_usable(value)


KILLED_RECOVERY = """
import os, pathlib, signal, sys
sys.path.insert(0, sys.argv[1])
from app.manager import auth_store
from app.manager.database import open_store

directory, point = pathlib.Path(sys.argv[2]), sys.argv[3]
store = open_store(directory / "management.sqlite")
die = lambda *_args: os.kill(os.getpid(), signal.SIGKILL)
if point == "before-commit":
    store.connection.create_function("die", 0, die)
    store.connection.execute("CREATE TEMP TRIGGER stop BEFORE UPDATE ON admins BEGIN SELECT die(); END")
else:
    replace = pathlib.Path.replace
    pathlib.Path.replace = lambda self, target: (die if target.name == auth_store.KEY_FILE else replace)(self, target)
auth_store.AuthStore(store, directory).recover("admin", sys.argv[4], now=2)
"""


@pytest.mark.parametrize("point", ["before-commit", "before-key-swap"])
def test_a_killed_recovery_leaves_the_session_key_usable(tmp_path, point):
    with owned_auth(tmp_path):
        pass
    root = str(Path(__file__).resolve().parents[2])
    arguments = [sys.executable, "-c", KILLED_RECOVERY, root, str(tmp_path), point, new_hasher().hash(OTHER)]

    async def run_until_killed():
        process = await asyncio.create_subprocess_exec(*arguments)
        return await asyncio.wait_for(process.wait(), timeout=30)

    check.assertEqual(asyncio.run(run_until_killed()), -signal.SIGKILL)
    with closing(open_store(tmp_path / "management.sqlite").connection):
        pass
    store = open_store(tmp_path / "management.sqlite")
    try:
        assert_usable(auth_store.AuthStore(store, tmp_path))
    finally:
        close_store(store)


def test_a_short_write_does_not_publish_a_truncated_key(tmp_path, monkeypatch):
    write = os.write
    monkeypatch.setattr(auth_store.os, "write", lambda descriptor, data: write(descriptor, bytes(data[:5])))
    store = open_store(tmp_path / "management.sqlite")
    try:
        value = auth_store.AuthStore(store, tmp_path)
        value.require_key()
        value.require_key()
    finally:
        close_store(store)


def test_login_revokes_only_the_session_whose_secret_it_presents(tmp_path):
    async def exercise():
        async with running(tmp_path) as app:
            victim, other = Client(app), Client(app)
            await victim.claim()
            await victim.login()
            own = victim.cookie
            other.cookie = own.partition(".")[0] + ".guessed"
            check.assertEqual((await other.login())[0], 200)
            check.assertEqual((await victim.call("GET", "/api/v1/auth/session"))[0], 200)
            await victim.login()
            stale = Client(app)
            stale.cookie = own
            check.assertEqual((await stale.call("GET", "/api/v1/auth/session"))[0], 401)

    asyncio.run(exercise())


@pytest.mark.parametrize(
    ("sent", "password"),
    [("secret\n", "secret"), ("secret\r\n", "secret"), ("secret\r", "secret\r"), ("se\rcret\n", "se\rcret")],
)
def test_operator_password_loses_only_the_line_ending(monkeypatch, sent, password):
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(sent.encode()), newline="\n"))
    check.assertEqual(admin_cli.read_password(), password)


def owned_directory(uid, mode=stat.S_IFDIR | 0o700):
    return SimpleNamespace(lstat=lambda: SimpleNamespace(st_mode=mode, st_uid=uid, st_gid=4242))


@pytest.fixture
def privileges(monkeypatch):
    calls = []
    monkeypatch.setattr(admin_cli.os, "geteuid", lambda: 0)
    for name in ("setgroups", "setgid", "setuid"):
        monkeypatch.setattr(admin_cli.os, name, lambda value, name=name: calls.append((name, value)))
    monkeypatch.setattr(admin_cli.os, "getgrouplist", lambda user, gid: [gid, len(user)])
    return calls


@pytest.mark.parametrize("directory", [owned_directory(0), owned_directory(4242, stat.S_IFLNK | 0o777)])
def test_operator_recovery_refuses_a_root_owned_or_non_directory_location(privileges, directory):
    with pytest.raises(SystemExit):
        admin_cli.drop_to_owner(directory)
    check.assertEqual(privileges, [])


def test_operator_recovery_takes_the_groups_of_the_directory_owner(privileges, monkeypatch):
    monkeypatch.setattr(admin_cli.pwd, "getpwuid", lambda _uid: SimpleNamespace(pw_name="owner"))
    admin_cli.drop_to_owner(owned_directory(4242))
    check.assertEqual(privileges, [("setgroups", [4242, 5]), ("setgid", 4242), ("setuid", 4242)])


def test_recovery_removes_only_its_own_stale_key_copies(tmp_path):
    own = [".session-key." + "0" * 16, "..session-key.next." + "a" * 16]
    foreign = [".session-key.backup", ".session-key." + "0" * 17, "session-key." + "0" * 16, ".other." + "0" * 16]
    with owned_auth(tmp_path) as value:
        for name in own + foreign:
            (tmp_path / name).write_bytes(b"x")
        value.recover("admin", new_hasher().hash(OTHER), now=2)
    check.assertEqual([name for name in own + foreign if (tmp_path / name).exists()], foreign)


@pytest.mark.usefixtures("restored_umask", "unprivileged_cli")
def test_operator_recovery_says_when_the_password_is_already_changed(tmp_path, monkeypatch, capsys):
    with owned_auth(tmp_path):
        pass
    monkeypatch.setattr(admin_cli, "installation_is_claimed", lambda: True)
    monkeypatch.setattr("sys.stdin", io.StringIO(OTHER + "\n"))
    (tmp_path / auth_store.CREATED_MARKER).unlink()

    create = auth_store.__dict__["_create_file"]

    def full_disk(path, content):
        if path.name == auth_store.CREATED_MARKER:
            raise OSError
        create(path, content)

    monkeypatch.setattr(auth_store, "_create_file", full_disk)
    with pytest.raises(SystemExit) as error:
        admin_cli.main(["recover", "--name", "admin", "--database", str(tmp_path / "management.sqlite")])
    check.assertEqual(error.value.code, 1)
    check.assertIn("The new password is set", capsys.readouterr().err)


NEW = "https://new.example.test"
AT_NEW = {"host": "new.example.test", "origin": NEW}


@scenario
async def test_before_the_claim_only_the_claim_answers_and_stores_the_origin(path):
    async with running(path, settings=None) as app:
        client = Client(app)
        for url in ("/", "/login"):
            status, _, headers = await client.call("GET", url)
            check.assertEqual((status, headers["location"]), (303, "/claim"), url)
        for method, url in [("POST", "/login"), ("GET", "/dashboard"), ("POST", "/api/v1/auth/login")]:
            check.assertEqual((await client.call(method, url))[0], 403, url)
        check.assertEqual((await client.call("GET", "/claim", headers={"host": "a b"}))[0], 400)
        plain = {"host": "mail.example.test", "origin": "http://mail.example.test"}
        status, answer, _ = await client.call("POST", "/api/v1/auth/claim", {}, headers=plain)
        check.assertEqual(status, 403)
        check.assertIn("https address of your reverse proxy", answer["detail"])
        crossed = {"host": "other.example.test"}
        check.assertEqual((await client.call("POST", "/api/v1/auth/claim", {}, headers=crossed))[0], 403)
        app.state.management.acting(SYSTEM, all_tenants=True).operator_change(proxies=[client.peer])
        forwarded = {"x-forwarded-for": "203.0.113.9"}
        with mock.patch.object(app.state.auth, "admit", wraps=app.state.auth.admit) as admit:
            check.assertEqual((await client.claim(headers=forwarded))[0], 201)
        check.assertIn("source:203.0.113.9", [limit.bucket for limit in admit.call_args.args[0]])
        check.assertEqual(app.state.store.access()["public_url"], ORIGIN)
        check.assertEqual((await client.call("GET", "/claim", headers={"host": "other.example.test"}))[0], 400)
        check.assertEqual((await client.login())[0], 200)


@scenario
async def test_an_owner_without_a_stored_address_leaves_only_liveness(path):
    async with running(path, settings=None) as app:
        client = Client(app)
        await client.claim()
        app.state.store.connection.execute("UPDATE settings SET public_url = NULL")
        for url in ("/claim", "/login", "/api/v1/auth/claim"):
            check.assertEqual((await client.call("GET", url))[0], 503, url)
        check.assertEqual((await client.call("GET", "/health/live"))[0], 200)


@scenario
async def test_an_unreadable_store_answers_closed(path):
    async with running(path, settings=None) as app:
        with mock.patch.object(app.state.store, "access", side_effect=sqlite3.OperationalError("locked")):
            check.assertEqual((await Client(app).call("GET", "/login"))[0], 503)


@scenario
async def test_a_new_address_becomes_final_only_through_itself_and_in_time(path):
    async with running(path, settings=None) as app:
        app.state.worker.stop()
        old = Client(app)
        await old.claim()
        await old.login()
        url = "/api/v1/settings/public-url"
        body = {"public_url": NEW, "expected_revision": 0, "idempotency_key": "u1"}
        check.assertEqual((await old.call("POST", url, body))[0], 200)
        check.assertEqual((await old.call("POST", f"{url}/confirm"))[0], 409)

        new = Client(app)
        for method, refused in [
            ("GET", "/api/v1/settings"),
            ("GET", "/api/v1/tenants"),
            ("GET", "/dashboard"),
            ("GET", "/claim"),
            ("POST", "/api/v1/auth/claim"),
            ("POST", "/api/v1/auth/password"),
            ("POST", url),
        ]:
            check.assertEqual((await new.call(method, refused, headers=AT_NEW))[0], 403, refused)
        app.state.now += 301
        check.assertEqual((await new.call("GET", "/login", headers=AT_NEW))[0], 400)
        check.assertEqual((await old.call("GET", "/api/v1/settings"))[0], 200)

        body = {**body, "expected_revision": 1, "idempotency_key": "u2"}
        check.assertEqual((await old.call("POST", url, body))[0], 200)
        login = {"name": "admin", "password": PASSWORD}
        check.assertEqual((await new.call("POST", "/api/v1/auth/login", login, headers=AT_NEW))[0], 200)
        check.assertEqual((await new.call("POST", f"{url}/confirm", headers=AT_NEW))[0], 200)
        check.assertEqual((await old.call("GET", "/api/v1/settings"))[0], 400)
        check.assertEqual((await new.call("GET", "/api/v1/settings", headers=AT_NEW))[0], 200)


@pytest.mark.usefixtures("restored_umask", "unprivileged_cli")
def test_the_operator_sets_the_address_and_the_proxies(tmp_path, capsys):
    database = ["--database", str(tmp_path / "management.sqlite")]
    admin_cli.main(["settings", "set-public-url", NEW, *database])
    admin_cli.main(["settings", "set-trusted-proxies", "192.0.2.1", *database])
    check.assertIn(f"Public address: {NEW}", capsys.readouterr().out)
    admin_cli.main(["settings", "reset-trusted-proxies", *database])
    check.assertIn("Trusted proxies: none", capsys.readouterr().out)
    with pytest.raises(SystemExit, match="https"):
        admin_cli.main(["settings", "set-public-url", "http://mail.example.test", *database])
    check.assertEqual(rows(tmp_path, "SELECT revision, public_url FROM settings"), [(3, NEW)])
    check.assertEqual(rows(tmp_path, "SELECT count(*) FROM operations"), [(3,)])


@pytest.mark.usefixtures("restored_umask", "unprivileged_cli")
def test_recover_without_a_stored_address_names_the_way_in(tmp_path, monkeypatch, capsys):
    database = tmp_path / "management.sqlite"
    monkeypatch.setattr(admin_cli, "installation_is_claimed", lambda: True)
    monkeypatch.setattr("sys.stdin", io.StringIO(f"{PASSWORD}\n"))
    admin_cli.main(["recover", "--name", "admin", "--database", str(database)])
    check.assertIn("settings set-public-url URL", capsys.readouterr().out)

    async def sign_in(expected):
        async with running(tmp_path, settings=None) as app:
            check.assertEqual((await Client(app).login())[0], expected)

    asyncio.run(sign_in(503))
    admin_cli.main(["settings", "set-public-url", ORIGIN, "--database", str(database)])
    asyncio.run(sign_in(200))


@scenario
async def test_the_settings_page_survives_a_change_that_ends_while_it_renders(path):
    async with running(path, settings=None) as app:
        app.state.worker.stop()
        client = Client(app)
        await client.claim()
        app.state.management.acting(SYSTEM, all_tenants=True).request_public_url(NEW, int(app.state.now), 0, "u1")
        await client.call("POST", "/api/v1/auth/login", {"name": "admin", "password": PASSWORD}, headers=AT_NEW)
        ended = {"public_url": ORIGIN, "pending": None, "trusted_proxies": []}
        with mock.patch.object(app.state.management, "access", return_value=ended):
            check.assertEqual((await fetch_page(client, "/settings", AT_NEW))[0], 200)


async def fetch_page(client, path, headers):
    messages = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        messages.append(message)

    sent = {**headers, "cookie": f"__Host-jfm_session={client.cookie}"}
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "scheme": "http",
        "method": "GET",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "root_path": "",
        "headers": [(k.encode(), v.encode()) for k, v in sent.items()],
        "client": (client.peer, 40000),
        "server": ("127.0.0.1", 8080),
    }
    await client.app(scope, receive, send)
    body = b"".join(m.get("body", b"") for m in messages if m["type"] == "http.response.body")
    return next(m for m in messages if m["type"] == "http.response.start")["status"], body.decode()


@scenario
async def test_a_claimed_installation_without_administrator_names_the_operator_command(path):
    async with running(path, settings=None) as app:
        client, host = Client(app), {"host": "mail.example.test"}
        await client.claim()
        _, page = await fetch_page(client, "/claim", host)
        check.assertIn('href="/login">Sign in', page)
        check.assertNotIn("admin_cli.py", page)
        app.state.store.connection.execute("DELETE FROM admins")
        status, _, headers = await client.call("GET", "/login")
        check.assertEqual((status, headers["location"]), (303, "/claim"))
        _, page = await fetch_page(client, "/claim", host)
        check.assertIn("recover --name admin", page)
        check.assertNotIn('href="/login">Sign in', page)
        check.assertNotIn("set-public-url", page)
