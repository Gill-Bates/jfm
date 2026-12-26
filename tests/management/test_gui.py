#!/usr/bin/env python3
#
# tests/management/test_gui.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""GUI boundary: public list, redirects, headers, caching and escaping over real ASGI."""

import asyncio
import json
import os
import re
import shutil
import subprocess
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
from tests.management.test_auth import PASSWORD, FakeBroker, running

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
        "path": path.partition("?")[0],
        "raw_path": path.partition("?")[0].encode(),
        "query_string": path.partition("?")[2].encode(),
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
            check.assertIn(b"No domains are available in this authorized page", body)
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
            card = body.partition(b'id="transfer-title"')[2].partition(b"</section>")[0]
            check.assertNotIn(b"hidden.example.test", card)
            check.assertNotIn(b"Secret tenant", card)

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
            session = await asyncio.to_thread(sign_in, app, "admin")
            status, headers, _ = await fetch(app, "/password", cookie=session)
            check.assertEqual(status, 303)
            check.assertEqual(headers["location"], "/dashboard")
            status, _, body = await fetch(app, "/dashboard", cookie=session)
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
                if path == "/domains":
                    check.assertIn(b'class="ui-table"', body)
                    check.assertIn(b"data-create-dialog", body)
                    check.assertNotIn(b"&lt;i&gt;t&lt;/i&gt;", body)
                    check.assertNotIn(b'data-form="tenant"', body)
                    check.assertNotIn(b'name="tenant"', body)
                else:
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


@pytest.mark.parametrize("addresses", [[], ["8.8.8.8", "2606:4700:4700::1111"]])
def test_settings_renders_operator_declared_smtp_addresses_with_install_authority(tmp_path, addresses):
    async def exercise():
        async with running(tmp_path) as app:
            app.state.worker.stop()
            app.state.dns_monitor.stop()
            session = await asyncio.to_thread(sign_in, app, "admin")
            store = app.state.store.acting(SYSTEM)
            store.set_smtp_sending_addresses(addresses, 0, "smtp")
            code, headers, body = await fetch(app, "/settings", cookie=session)
            check.assertEqual((code, headers["cache-control"]), (200, "no-store"))
            check.assertIn(b'data-revision="1"', body)
            check.assertIn(b'name="smtp_sending_addresses"', body)
            check.assertIn(b'aria-describedby="smtp-sending-rule"', body)
            check.assertIn(b'role="alert" data-error', body)
            check.assertIn(b"operator-declared", body)
            check.assertIn(b"not NAT or network configuration", body)
            if addresses:
                check.assertIn(f'value="{", ".join(addresses)}"'.encode(), body)
            else:
                check.assertIn(b"Unknown", body)
            with store.transaction() as connection:
                connection.execute("UPDATE admins SET role = 'operator'")
            check.assertEqual((await fetch(app, "/settings", cookie=session))[0], 403)

    asyncio.run(exercise())


def test_domain_pages_render_cached_checks_and_retained_findings_without_lookup(tmp_path, monkeypatch):
    async def exercise():
        async with running(tmp_path) as app:
            app.state.worker.stop()
            app.state.dns_monitor.stop()
            session = await asyncio.to_thread(sign_in, app, "admin")
            store = app.state.store.acting(SYSTEM)
            store.create_tenant("one", "One")
            store.add_domain(DomainCommand("one", "domain", "example.test", 0, "domain"))
            unsafe = '<script>alert("cached")</script>'
            result = {
                "kind": "mx",
                "selector": "",
                "state": "wrong",
                "reason": "mx_missing",
                "found": [{"name": unsafe, "priority": 10}],
                "expected": "mail.example.test",
            }
            store.finish_dns_check(store.lease_dns_check(100), [result], "first", 101)
            store.request_dns_check("domain")
            store.finish_dns_check(
                store.lease_dns_check(102), [result | {"state": "unknown", "reason": "servfail"}], "next", 103
            )
            calls = []

            def no_lookup(*_args, **_kwargs):
                calls.append(True)
                raise AssertionError

            monkeypatch.setattr("app.manager.dns.observe", no_lookup)
            monkeypatch.setattr("app.manager.tls_probe.observe", no_lookup)
            for path in ("/domains", "/dashboard"):
                code, headers, body = await fetch(app, path, cookie=session)
                check.assertEqual((code, headers["cache-control"]), (200, "no-store"))
                check.assertIn(b">Unknown</span>", body)
                check.assertIn(b"Not checked", body)
                check.assertIn(b"Previous finding remains unresolved", body)
                check.assertIn(b"1970-01-01T00:01:41Z", body)
                check.assertIn(b'data-ts datetime="1970-01-01T00:01:43Z"', body)
                check.assertIn(b"&lt;script&gt;", body)
                check.assertIn(b'"priority": 10', body.replace(b"&#34;", b'"'))
                check.assertNotIn(unsafe.encode(), body)
                check.assertNotIn(b"JFM does not check DNS yet", body)
            check.assertEqual(calls, [])
            _, _, body = await fetch(app, "/domains", cookie=session)
            check.assertIn(b'data-dns-check="domain"', body)
            store.set_smtp_sending_addresses(["8.8.8.8"], 0, "smtp")
            _, _, body = await fetch(app, "/domains", cookie=session)
            check.assertIn(b"earlier inputs, not the current configuration", body)
            check.assertIn(b"Previous finding remains unresolved", body)
            current = result | {"state": "correct", "reason": "matches"}
            store.finish_dns_check(store.lease_dns_check(104), [current], "current", 105)
            _, _, body = await fetch(app, "/domains", cookie=session)
            check.assertIn(b">Correct</span>", body)
            check.assertNotIn(b"Previous finding remains unresolved", body)
            check.assertNotIn(b"All correct", body)
            with store.transaction() as connection:
                connection.execute("UPDATE admins SET role = 'reader'")
            _, _, body = await fetch(app, "/domains", cookie=session)
            check.assertNotIn(b"data-dns-check=", body)

    asyncio.run(exercise())


async def check_domain_catalog(app, session, calls):
    calls.clear()
    code, _, body = await fetch(app, "/domains", cookie=session)
    check.assertEqual(code, 200)
    check.assertEqual(len(calls), 10)
    check.assertIn(b"Managed domains (12)", body)
    check.assertIn(b'data-domain="domain-0" data-revision="12"', body)
    check.assertNotIn(b"hidden.test", body)
    check.assertNotIn(b"a10.test", body)
    check.assertNotIn(b"data-create-open", body)
    check.assertNotIn(b"Macro", body)
    check.assertNotIn(b'<p class="ui-alert ui-alert-danger" role="alert">', body)
    calls.clear()
    code, _, body = await fetch(app, "/domains?q=a11", cookie=session)
    check.assertEqual(code, 200)
    check.assertEqual(calls, ["domain-11"])
    check.assertIn(b"Managed domains (1)", body)
    check.assertIn(b"a11.test", body)
    check.assertNotIn(b"a00.test", body)
    _, _, body = await fetch(app, "/domains?q=a&after=a09.test", cookie=session)
    check.assertIn(b"Managed domains (12)", body)
    check.assertIn(b"a10.test", body)
    check.assertNotIn(b"a00.test", body)
    for query in ("q=hidden", "dkim=hidden", "dkim=missing"):
        code, _, body = await fetch(app, f"/domains?{query}", cookie=session)
        check.assertEqual(code, 200)
        check.assertNotIn(b"hidden.test", body)
        check.assertIn(b"No domains match" if query.startswith("q=") else b"domain was not found", body)
    code, _, _ = await fetch(app, f"/domains?q={'a' * 254}", cookie=session)
    check.assertEqual(code, 422)
    code, _, body = await fetch(app, "/domains?q=%3Cscript%3E%C3%9F%3C%2Fscript%3E", cookie=session)
    check.assertEqual(code, 200)
    check.assertIn(
        b'<p class="ui-alert ui-alert-danger" role="alert">Enter this internationalised domain in its xn-- form.</p>',
        body,
    )
    check.assertIn('value="&lt;script&gt;ß&lt;/script&gt;"'.encode(), body)
    check.assertNotIn(b"<script>", body)
    check.assertNotIn(b"Macro", body)


def test_dashboard_monitoring_is_bounded_to_authorized_domains(tmp_path, monkeypatch):
    async def exercise():
        async with running(tmp_path) as app:
            app.state.worker.stop()
            app.state.dns_monitor.stop()
            session = await asyncio.to_thread(sign_in, app, "admin")
            store = app.state.store.acting(SYSTEM)
            store.create_tenant("one", "One")
            store.create_tenant("foreign", "Foreign")
            for number in range(12):
                store.add_domain(DomainCommand("one", f"domain-{number}", f"a{number:02}.test", number, str(number)))
            store.add_domain(DomainCommand("foreign", "hidden", "hidden.test", 0, "hidden"))
            with store.transaction() as connection:
                connection.execute("UPDATE admins SET all_tenants = 0, role = 'operator'")
                connection.execute("INSERT INTO admin_tenants SELECT id, 'one' FROM admins")
            management_type = type(app.state.management)
            original = management_type.dns_monitor_view
            calls = []

            def cached(management, domain_id):
                calls.append(domain_id)
                return original(management, domain_id)

            monkeypatch.setattr(management_type, "dns_monitor_view", cached)
            code, _, body = await fetch(app, "/dashboard", cookie=session)
            check.assertEqual(code, 200)
            check.assertEqual(len(calls), 10)
            check.assertNotIn(b"hidden.test", body)
            check.assertNotIn(b"a10.test", body)
            check.assertIn(b"Limited authorized coverage", body)
            check.assertIn(b"More authorized domains exist beyond this page", body)
            check.assertIn(b"not a complete installation-wide alarm list", body)
            await check_domain_catalog(app, session, calls)

    asyncio.run(exercise())


@pytest.mark.parametrize("reply_status", [202, 403, 0])
def test_dns_request_pending_state_survives_list_replacement(reply_status):
    urls, assets = load_assets()
    node = shutil.which("node")
    check.assertIsNotNone(node, "The installed project Node.js runtime is required for the GUI VM test")
    driver = r"""
import assert from "node:assert/strict";
import vm from "node:vm";
const { script, status } = JSON.parse(process.env.JFM_GUI_VM_INPUT);
const deferred = () => {
    let resolve;
    const promise = new Promise(done => { resolve = done; });
    return { promise, resolve };
};
const response = deferred();
const started = deferred();
const timers = new Map();
const handlers = new Map();
const requests = [];
let timerId = 0;
function listing() {
    const attributes = new Map();
    const button = {
        dataset: { dnsCheck: "domain", key: "dns-domain" }, disabled: false,
        setAttribute: (key, value) => attributes.set(key, value),
        removeAttribute: key => attributes.delete(key),
        getAttribute: key => attributes.get(key),
        closest() { return this; },
    };
    const notice = { textContent: "", hidden: true };
    const panel = {
        dataset: { dnsDomain: "domain" },
        querySelector: selector => selector === "[data-dns-check]" ? button : notice,
    };
    const list = {
        dataset: { tenant: "one", revision: "1", pending: "true" },
        button, notice, panel,
        contains: () => false,
        querySelectorAll: selector => selector === "[data-dns-domain]" ? [panel] : [],
        replaceWith(next) { current = next; },
    };
    return list;
}
let current = listing();
const document = {
    activeElement: null,
    querySelector: selector => selector === "[data-list]" ? current
        : selector === "[data-disable-confirm]" ? { addEventListener() {} } : null,
    querySelectorAll: selector => selector === "[data-dns-check]" ? [current.button]
        : selector === "[data-dns-domain]" ? [current.panel] : [],
    adoptNode: node => node,
    addEventListener: (name, handler) => handlers.set(name, handler),
};
const root = {
    document, location: { href: "https://mail.example.test/domains" }, AbortController,
    setTimeout(callback, delay) {
        const id = ++timerId;
        timers.set(id, { callback, delay });
        return id;
    },
    clearTimeout: id => timers.delete(id),
    fetch: async () => ({ ok: true, redirected: false, text: async () => "cached page" }),
    DOMParser: class {
        parseFromString() { return { querySelector: () => listing() }; }
    },
    jfmApp: {
        csrfToken: async () => ({ csrf: "token" }),
        api(path, options) {
            requests.push({ path, options });
            started.resolve();
            return response.promise;
        },
        failure: () => "Not permitted", expired() {}, bindForm() {}, newKey() {}, REQUEST_TIMEOUT: 30000,
    },
};
vm.runInNewContext(script, { window: root, URL });
const click = () => handlers.get("click")({ target: current.button });
const original = current.button;
const pending = click();
await started.promise;
assert.equal(original.disabled, true);
assert.equal(original.getAttribute("aria-busy"), "true");
assert.equal(current.notice.hidden, false);
const scheduled = [...timers.values()].find(timer => timer.delay === 1000);
assert.ok(scheduled);
await scheduled.callback();
assert.notEqual(current.button, original);
assert.equal(current.button.disabled, true);
assert.equal(current.button.getAttribute("aria-busy"), "true");
assert.match(current.notice.textContent, /Requesting a check/);
assert.equal(current.notice.hidden, false);
await click();
assert.equal(requests.length, 1);
assert.equal(requests[0].path, "domains/domain/dns/check");
assert.equal(requests[0].options.method, "POST");
assert.equal(JSON.stringify(requests[0].options.body), "{}");
const replacement = current.button;
response.resolve({ status, data: {} });
await pending;
for (const button of [original, replacement, current.button]) {
    assert.equal(button.disabled, false);
    assert.equal(button.getAttribute("aria-busy"), undefined);
}
assert.equal(current.notice.hidden, false);
assert.match(current.notice.textContent, status === 202 ? /Check requested, not passed/
    : status === 0 ? /outcome is unknown/ : /Not permitted/);
"""
    result = subprocess.run(
        ["/usr/bin/node", "--input-type=module", "-"],
        executable=node,
        input=driver,
        env={
            **os.environ,
            "JFM_GUI_VM_INPUT": json.dumps(
                {"script": assets[urls["js/manage.js"]].content.decode(), "status": reply_status}
            ),
        },
        text=True,
        capture_output=True,
        check=False,
        timeout=10,
    )
    check.assertEqual(result.returncode, 0, result.stderr)


def test_domain_controls_use_canonical_paths_and_replay_exact_requests():
    urls, assets = load_assets()
    node = shutil.which("node")
    check.assertIsNotNone(node, "The installed project Node.js runtime is required for the GUI VM test")
    driver = r"""
import assert from "node:assert/strict";
import vm from "node:vm";
const script = JSON.parse(process.env.JFM_GUI_VM_INPUT);
const handlers = new Map(), forms = new Map(), requests = [], notices = [];
let revision = "7", serial = 0, result = 0, refreshed = 0;
const field = { value: "new.test" };
const element = { elements: { name: field }, reset() { field.value = ""; } };
const dialog = { open: true, close() { this.open = false; }, addEventListener() {}, querySelectorAll: () => [],
    querySelector: () => ({ addEventListener() {} }) };
const list = { dataset: { pending: "false" }, contains: () => false, querySelectorAll: () => [],
    replaceWith() { refreshed++; } };
const row = { dataset: { revision } };
const button = { disabled: false, dataset: { enable: "domains/one/enabled", key: "one" },
    closest() { return this; } };
const document = {
    activeElement: null, adoptNode: node => node,
    querySelector(selector) {
        if (selector === "[data-list]" || selector === "[data-domain-catalog]") return list;
        if (selector === '[data-domain="one"]') { row.dataset.revision = revision; return row; }
        if (selector === '[data-form="domain"]') return element;
        if (selector === "[data-create-dialog]") return dialog;
        if (selector === "[data-create-open]") return { disabled: true, addEventListener() {}, focus() {} };
        if (selector === "[data-disable-confirm]") return { addEventListener() {} };
        return null;
    },
    querySelectorAll: () => [], addEventListener: (name, handler) => handlers.set(name, handler),
};
const root = {
    document, location: { href: "https://mail.example.test/domains?q=new&after=a.test" }, AbortController,
    setTimeout: () => 1, clearTimeout() {},
    fetch: async url => {
        assert.equal(url.searchParams.get("q"), "new");
        assert.equal(url.searchParams.has("tenant"), false);
        return { ok: true, text: async () => "page" };
    },
    DOMParser: class { parseFromString() { return { querySelector: () => list }; } },
    jfmToast: { success: (...args) => notices.push(args), warning: (...args) => notices.push(args) },
    jfmApp: {
        csrfToken: async () => ({ csrf: "token" }), newKey: () => `key-${++serial}`, REQUEST_TIMEOUT: 30000,
        failure: () => "Refused", expired() {}, bindForm: (name, handler) => forms.set(name, handler),
        api: async (path, options) => {
            requests.push({ path, body: structuredClone(options.body), csrf: options.csrf });
            return { status: result, data: {} };
        },
    },
};
vm.runInNewContext(script, { window: root, URL });
const errors = [];
await forms.get("domain")({ name: field.value }, message => errors.push(message), element);
assert.equal(field.value, "new.test");
assert.equal(dialog.open, true);
assert.match(errors[0], /outcome is unknown/);
result = 201;
await forms.get("domain")({ name: field.value }, () => {}, element);
assert.equal(requests[0].path, "domains");
assert.deepEqual(requests[0], requests[1]);
assert.deepEqual(requests[0].body, { name: "new.test", idempotency_key: "key-1" });
assert.equal(field.value, "");
assert.equal(dialog.open, false);
result = 0;
await handlers.get("click")({ target: button });
await new Promise(setImmediate);
revision = "9";
await handlers.get("click")({ target: button });
await new Promise(setImmediate);
assert.equal(requests[2].path, "domains/one/enabled");
assert.equal(requests[2].body.expected_revision, 7);
assert.deepEqual(requests[2], requests[3]);
assert.ok(refreshed >= 3);
assert.equal(requests.every(request => request.csrf === "token"), true);
"""
    result = subprocess.run(
        ["/usr/bin/node", "--input-type=module", "-"],
        executable=node,
        input=driver,
        env={**os.environ, "JFM_GUI_VM_INPUT": json.dumps(assets[urls["js/manage.js"]].content.decode())},
        text=True,
        capture_output=True,
        check=False,
        timeout=10,
    )
    check.assertEqual(result.returncode, 0, result.stderr)
