#!/usr/bin/env python3
#
# tests/management/test_gui.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""GUI boundary: public list, redirects, headers, caching and escaping over real ASGI."""

import asyncio
import re
import threading
import unittest
from types import SimpleNamespace

import pytest

from app.broker.protocol import SERVICES
from app.manager import observer
from app.manager.access import SYSTEM
from app.manager.broker import BrokerUnavailableError
from app.manager.passwords import new_hasher
from app.manager.settings import Settings
from app.manager.store import DomainCommand
from app.manager.web import pages, status
from app.manager.web.assets import load_assets
from tests.management.test_auth import PASSWORD, TOKEN, Client, FakeBroker, running

check = unittest.TestCase()


async def fetch(app, path, *, method="GET", cookie=None):
    messages = []
    headers = [(b"host", b"mail.example.test"), (b"origin", b"https://mail.example.test")]
    if cookie:
        headers.append((b"cookie", f"__Host-jfm_session={cookie}".encode()))

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        messages.append(message)

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "scheme": "http",
        "method": method,
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "root_path": "",
        "headers": headers,
        "client": ("192.0.2.10", 40000),
        "server": ("127.0.0.1", 8080),
    }
    await app(scope, receive, send)
    start = next(message for message in messages if message["type"] == "http.response.start")
    body = b"".join(message.get("body", b"") for message in messages if message["type"] == "http.response.body")
    return start["status"], {key.decode(): value.decode() for key, value in start["headers"]}, body


def check_protected(headers):
    policy = headers["content-security-policy"]
    check.assertIn("default-src 'none'", policy)
    check.assertIn("frame-ancestors 'none'", policy)
    check.assertNotIn("unsafe", policy)
    check.assertNotIn("http", policy)
    check.assertEqual(headers["referrer-policy"], "same-origin")
    check.assertEqual(headers["x-content-type-options"], "nosniff")


def test_only_the_listed_pages_and_assets_are_public(tmp_path):
    async def exercise():
        async with running(tmp_path) as app:
            urls, assets = load_assets()
            check.assertEqual(
                sorted(urls),
                [
                    "css/app.css",
                    "css/tokens.css",
                    "js/app.js",
                    "js/dashboard.js",
                    "js/locale-format.js",
                    "js/manage.js",
                    "js/theme.js",
                    "js/toast.js",
                    "vendor/gridstack/gridstack-all.js",
                    "vendor/gridstack/gridstack.min.css",
                    "vendor/ibm-plex-sans/ibm-plex-sans-latin-400-normal.woff2",
                    "vendor/ibm-plex-sans/ibm-plex-sans-latin-500-normal.woff2",
                    "vendor/ibm-plex-sans/ibm-plex-sans-latin-600-normal.woff2",
                    "vendor/ibm-plex-sans/ibm-plex-sans.css",
                    "vendor/material-icons/material-icons.css",
                    "vendor/material-icons/material-icons.woff2",
                ],
            )
            for path in ("/login", "/claim"):
                status, headers, body = await fetch(app, path)
                check.assertEqual((status, headers["cache-control"]), (200, "no-store"))
                check_protected(headers)
                check.assertIn(
                    b'<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">',
                    body,
                )
                check.assertIn(b'<meta name="theme-color" content="">', body)
                # No inline script, inline style or external origin in the markup.
                check.assertIsNone(re.search(rb"<style|\sstyle=|\son\w+=|<script(?![^>]*\ssrc=)|https?://", body))
            for url, asset in assets.items():
                status, headers, body = await fetch(app, url)
                check.assertEqual((status, body), (200, asset.content))
                check.assertEqual(headers["cache-control"], "public, max-age=31536000, immutable")
                check_protected(headers)
            script = urls["js/app.js"]
            for path in ("/assets/", script + "x", script.replace("/js/", "/js/../js/"), "/static/js/app.js"):
                status, headers, _ = await fetch(app, path)
                check.assertEqual((status, headers["cache-control"]), (401, "no-store"), path)
            status, _, _ = await fetch(app, script, method="POST")
            check.assertEqual(status, 401)

    asyncio.run(exercise())


@pytest.mark.parametrize(
    ("path", "target"),
    [
        ("/", "%2F"),
        ("/dashboard", "%2Fdashboard"),
        ("/domains", "%2Fdomains"),
        ("/mailboxes", "%2Fmailboxes"),
        ("/password", "%2Fpassword"),
    ],
)
def test_pages_redirect_to_login_with_a_fixed_local_target(tmp_path, path, target):
    async def exercise():
        async with running(tmp_path) as app:
            status, headers, _ = await fetch(app, path)
            check.assertEqual((status, headers["location"]), (303, f"/login?next={target}"))
            check_protected(headers)
            status, headers, _ = await fetch(app, path, cookie="stale.session")
            check.assertEqual(headers["location"], f"/login?next={target}&reason=expired")
            status, _, _ = await fetch(app, "/api/v1/auth/session")
            check.assertEqual(status, 401)

    asyncio.run(exercise())


@pytest.mark.parametrize(
    ("claim", "available", "word"),
    [("claimed", True, b"Claimed"), ("unclaimed", True, b"Unclaimed"), ("claimed", False, b"Unavailable")],
)
def test_dashboard_reports_only_what_was_observed_and_escapes_it(tmp_path, claim, available, word):
    class Observed(FakeBroker):
        def ownership(self):
            reply = super().ownership()
            reply.result.update(claim=claim, available=available)
            return reply

    async def exercise():
        async with running(tmp_path, Observed()) as app:
            session = await asyncio.to_thread(sign_in, app, "<b>x</b>")
            status, headers, body = await fetch(app, "/dashboard", cookie=session)
            check.assertEqual((status, headers["cache-control"]), (200, "no-store"))
            check.assertIn(b">" + word + b"</p>", body)
            check.assertEqual(body.count(b">Unknown</p>"), 2)
            check.assertIn(b"&lt;b&gt;x&lt;/b&gt;", body)
            check.assertNotIn(b"<b>x</b>", body)

    asyncio.run(exercise())


def pending_change(app, error=None):
    """A stored job that the stopped worker cannot move, with the outcome a transfer would have left."""
    store = app.state.store.acting(SYSTEM)
    app.state.worker.stop()
    store.create_tenant("secret-tenant", "Secret tenant")
    store.add_domain(DomainCommand("secret-tenant", "domain", "hidden.example.test", 0, "request"))
    if error:
        job = store.lease_job(now=app.state.now, lease_seconds=30)
        store.defer_job(job.job_id, job.lease_token, error, now=app.state.now)


@pytest.mark.parametrize(
    ("error", "word", "detail"),
    [
        (None, b"Pending", b"1 change(s) waiting"),
        ("unconfirmed", b"Unconfirmed", b"may already be active"),
        ("dovecot:staging_failed", b"Failed", b"prepared on disk"),
        ("kumomta:foreign_generation", b"Needs the operator", b"Nothing is overwritten"),
    ],
)
def test_dashboard_shows_the_transfer_state_without_names(tmp_path, monkeypatch, error, word, detail):
    async def exercise():
        async with running(tmp_path) as app:
            session = await asyncio.to_thread(sign_in, app, "admin")
            _, _, body = await fetch(app, "/dashboard", cookie=session)
            check.assertIn(b">No changes waiting</p>", body)
            await asyncio.to_thread(pending_change, app, error)
            _, _, body = await fetch(app, "/dashboard", cookie=session)
            check.assertIn(b">Not running</p>", body)
            monkeypatch.setattr(type(app.state.worker), "alive", True)
            _, _, body = await fetch(app, "/dashboard", cookie=session)
            check.assertIn(b">" + word + b"</p>", body)
            check.assertIn(detail, body)
            check.assertNotIn(b"hidden.example.test", body)
            check.assertNotIn(b"Secret tenant", body)

    asyncio.run(exercise())


@pytest.mark.parametrize(
    ("state", "word"),
    [
        ("running", b"Running"),
        ("failed", b"Failed"),
        ("disabled", b"Off"),
        ("unknown", b"Not observable"),
        (None, b"Unavailable"),
    ],
)
def test_dashboard_tells_service_states_apart(tmp_path, state, word):
    class Services(FakeBroker):
        calls = 0

        def observe_service(self, service):
            self.calls += 1
            if state is None:
                raise BrokerUnavailableError
            reply = super().observe_service(service)
            reply.result["state"] = state
            return reply

    async def exercise():
        broker = Services()
        async with running(tmp_path, broker) as app:
            session = await asyncio.to_thread(sign_in, app, "admin")
            pages = await asyncio.gather(*(fetch(app, "/dashboard", cookie=session) for _ in range(5)))
            for _, _, body in pages:
                card = body.partition(b'id="services-title"')[2].partition(b"</section>")[0]
                check.assertIn(b">" + word, card)
                if state != "running":
                    check.assertNotIn(b">Running<", body)
            # Open tabs share one observation; a missing answer ends it after the first service.
            check.assertEqual(broker.calls, 1 if state is None else len(SERVICES))

    asyncio.run(exercise())


@pytest.mark.parametrize(("earlier", "age"), [(False, 0), (True, 60), (True, 61)])
def test_dashboard_does_not_wait_for_a_hanging_broker(tmp_path, monkeypatch, earlier, age):
    release = threading.Event()
    now = [1000.0]
    monkeypatch.setattr(observer, "time", SimpleNamespace(monotonic=lambda: now[0]))
    monkeypatch.setattr(observer, "OBSERVATION_SECONDS", 0)
    monkeypatch.setattr(pages, "PAGE_WAIT_SECONDS", 0.5)

    class Hanging(FakeBroker):
        hang = False

        def observe_service(self, service):
            if self.hang:
                release.wait(timeout=30)
            return super().observe_service(service)

    async def exercise():
        broker = Hanging()
        async with running(tmp_path, broker) as app:
            session = await asyncio.to_thread(sign_in, app, "admin")
            if earlier:
                await fetch(app, "/dashboard", cookie=session)
            broker.hang = True
            now[0] += age
            try:
                status, _, body = await asyncio.wait_for(fetch(app, "/dashboard", cookie=session), 10)
                check.assertEqual(status, 200)
                # The last observation keeps its own time; without one nothing is claimed.
                recent = earlier and age <= observer.STALE_SECONDS
                check.assertEqual(b">Off</span>" in body, recent)
                check.assertEqual(b"gave no observation" in body, not recent)
            finally:
                release.set()

    asyncio.run(exercise())


@pytest.mark.parametrize("method", ["ownership", "observe_service"])
def test_dashboard_turns_a_raising_observation_into_unavailable(tmp_path, caplog, method):
    def fail(*_args):
        message = "someone@example.test"
        raise RuntimeError(message)

    async def exercise():
        broker = FakeBroker()
        async with running(tmp_path, broker) as app:
            session = await asyncio.to_thread(sign_in, app, "admin")
            setattr(broker, method, fail)
            status, _, body = await fetch(app, "/dashboard", cookie=session)
            check.assertEqual(status, 200)
            check.assertIn(b">Unavailable</p>", body)

    asyncio.run(exercise())
    check.assertNotIn("example.test", caplog.text.replace("mail.example.test", ""))


def sign_in(app, name):
    """A stored name the API would refuse, so the page's own escaping is what protects."""
    auth = app.state.auth
    auth.create_first_admin(name, new_hasher().hash(PASSWORD), now=app.state.now)
    return auth.create_session(auth.admin(name), now=app.state.now, replaces=None)[0]


def test_optional_password_entry_redirects_to_the_shell_modal(tmp_path):
    async def exercise():
        async with running(tmp_path) as app:
            client = Client(app)
            await client.call("POST", "/api/v1/auth/claim", {"token": TOKEN, "name": "admin", "password": PASSWORD})
            await client.login()
            status, headers, _ = await fetch(app, "/password", cookie=client.cookie)
            check.assertEqual(status, 303)
            check.assertEqual(headers[b"location"], b"/dashboard")
            status, _, body = await fetch(app, "/dashboard", cookie=client.cookie)
            check.assertEqual(status, 200)
            check.assertIn(b"data-password-open", body)
            check.assertIn(b"data-own-password-dialog", body)
            check.assertEqual(body.count(b'data-form="password"'), 1)

    asyncio.run(exercise())


def test_without_a_public_url_the_gui_stays_closed(tmp_path):
    async def exercise():
        async with running(tmp_path, settings=Settings()) as app:
            for path in ("/login", "/claim", "/dashboard", *load_assets()[1]):
                status, _, _ = await fetch(app, path)
                check.assertEqual(status, 503, path)

    asyncio.run(exercise())


def test_pages_show_what_rest_stored_and_escape_it(tmp_path):
    async def exercise():
        async with running(tmp_path) as app:
            app.state.worker.stop()
            session = await asyncio.to_thread(sign_in, app, "admin")
            management = app.state.management.acting(SYSTEM, all_tenants=True)
            tenant = await management.create_tenant("<i>t</i>", "key")
            management.create_domain(tenant["id"], "shown.example.test", 0, "domain")
            domain = management.list_domains(tenant["id"])["items"][0]
            management.create_mailbox(tenant["id"], domain["id"], "user", 0, (1, "mailbox"))
            management.create_alias(tenant["id"], domain["id"], "team", ["User@shown.example.test"], (2, "alias"))
            shown = (
                ("/domains", b"postmaster@shown.example.test"),
                ("/mailboxes", b"Unlimited"),
                ("/aliases", b"Targets: user@shown.example.test"),
            )
            for path, words in shown:
                status, headers, body = await fetch(app, path, cookie=session)
                check.assertEqual((status, headers["cache-control"]), (200, "no-store"))
                check.assertIn(words, body)
                check.assertIn(b"&lt;i&gt;t&lt;/i&gt;", body)
                check.assertNotIn(b"<i>t</i>", body)
                check.assertIn(b">Pending</span>", body)
                check.assertIsNone(re.search(rb"<style|\sstyle=|\son\w+=|<script(?![^>]*\ssrc=)", body))

    asyncio.run(exercise())


@pytest.mark.parametrize(
    ("state", "word"),
    [("running", b"Running"), ("starting", b"Starting"), ("failed", b"Failed"), ("unknown", b"Not observable")],
)
def test_dashboard_shows_each_core_engine_state(tmp_path, state, word):
    class Engines(FakeBroker):
        def observe_engines(self):
            reply = super().observe_engines()
            reply.result.update(dict.fromkeys(reply.result, "running") | {"dovecot": state})
            return reply

    async def exercise():
        async with running(tmp_path, Engines()) as app:
            session = await asyncio.to_thread(sign_in, app, "admin")
            _, _, body = await fetch(app, "/dashboard", cookie=session)
            card = body.partition(b'id="engines-title"')[2].partition(b"</section>")[0]
            row = card.partition(b"(Dovecot)")[2].partition(b"</li>")[0]
            check.assertIn(b">" + word + b"<", row)
            check.assertEqual(b"Mail cannot be delivered" in row, state == "failed")
            check.assertEqual(b"A mail engine has failed" in card, state == "failed")
            check.assertNotIn(b"not observed", body)

            _, _, health = await fetch(app, "/health/live")
            for disclosed in (b"dovecot", b"Dovecot", word):
                check.assertNotIn(disclosed, health)

    asyncio.run(exercise())


def test_dashboard_names_the_age_of_an_earlier_engine_answer(tmp_path, monkeypatch):
    release = threading.Event()
    wall = [1_000_000.0]
    monkeypatch.setattr(observer, "OBSERVATION_SECONDS", 0)
    monkeypatch.setattr(pages, "PAGE_WAIT_SECONDS", 0.5)
    steady = [500.0]
    clocks = SimpleNamespace(time=lambda: wall[0], monotonic=lambda: steady[0])
    monkeypatch.setattr(pages, "time", clocks)
    monkeypatch.setattr(status, "time", clocks)

    class Hanging(FakeBroker):
        hang = False

        def observe_engines(self):
            if self.hang:
                release.wait(timeout=30)
            return super().observe_engines()

    async def exercise():
        broker = Hanging()
        async with running(tmp_path, broker) as app:
            session = await asyncio.to_thread(sign_in, app, "admin")
            _, _, body = await fetch(app, "/dashboard", cookie=session)
            check.assertNotIn(b"earlier answer", body)
            broker.hang = True
            # The wall clock is set forward by an hour; the age must not follow it.
            wall[0] += 3620
            steady[0] += 20
            try:
                _, _, body = await asyncio.wait_for(fetch(app, "/dashboard", cookie=session), 10)
                check.assertIn(b"earlier answer, 20 seconds old", body)
            finally:
                release.set()

    asyncio.run(exercise())
