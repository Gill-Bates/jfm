#!/usr/bin/env python3
#
# tests/management/test_app.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Minimal status surface and independent ASGI startup, without engine or database fixtures."""

import asyncio
import http.client
import json
import os
import runpy
import signal
import socket
import sqlite3
import subprocess
import sys
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

import pytest

from app.manager import app as app_module
from app.manager import service
from app.manager.app import create_app
from app.manager.database import close_store, open_store
from app.manager.dns_monitor import DnsMonitor
from app.manager.observer import BrokerObserver
from app.manager.settings import Settings
from app.manager.worker import Worker

ROOT = Path(__file__).resolve().parents[2]
check = unittest.TestCase()
SETTINGS = Settings.parse("https://mail.example.test")


async def request(method, path, *, app=None, headers=()):
    messages = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        messages.append(message)

    application = app if app is not None else create_app(settings=SETTINGS)
    await application(
        {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "scheme": "http",
            "method": method,
            "path": path,
            "raw_path": path.encode(),
            "query_string": b"",
            "root_path": "",
            "headers": list(headers),
            "client": ("127.0.0.1", 12345),
            "server": ("127.0.0.1", 8080),
        },
        receive,
        send,
    )
    status = next(message["status"] for message in messages if message["type"] == "http.response.start")
    body = b"".join(message.get("body", b"") for message in messages if message["type"] == "http.response.body")
    return status, json.loads(body)


def test_liveness_does_not_claim_mail_or_production_readiness():
    status, body = asyncio.run(request("GET", "/health/live"))
    check.assertEqual(status, 200)
    check.assertEqual(body, {"manager": "alive", "mail": "unknown", "production_ready": False})


@pytest.mark.parametrize("path", ["/docs", "/redoc", "/openapi.json", "/setup", "/api/v1/domains"])
def test_unimplemented_routes_are_unavailable(path):
    status, body = asyncio.run(request("GET", path, headers=[(b"host", b"mail.example.test")]))
    check.assertEqual(status, 401)
    check.assertEqual(body, {"detail": "Authentication required"})


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
def test_liveness_has_no_mutation_method(method):
    status, _ = asyncio.run(request(method, "/health/live"))
    check.assertEqual(status, 405)


def test_image_entrypoint_serves_the_inherited_listener_without_proxy_or_access_logs(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT))
    listener = socket.socket()
    with (
        listener,
        patch("app.manager.service.receive", return_value=listener),
        patch("uvicorn.Server") as server,
    ):
        runpy.run_path(str(ROOT / "app/manager/main.py"), run_name="__main__")
        check.assertEqual(listener.fileno(), -1)
    server.return_value.run.assert_called_once_with(sockets=[listener])
    config = server.call_args.args[0]
    app = config.app
    check.assertIsNone(app.state.settings)
    check.assertIsInstance(app, type(create_app()))
    routes = {(path, method.upper()) for path, operations in app.openapi()["paths"].items() for method in operations}
    check.assertEqual(
        routes,
        {
            ("/health/live", "GET"),
            ("/api/v1/services", "GET"),
            ("/api/v1/services/{service}/state", "POST"),
            ("/api/v1/auth/claim", "GET"),
            ("/api/v1/auth/claim", "POST"),
            ("/api/v1/auth/login", "POST"),
            ("/api/v1/auth/session", "GET"),
            ("/api/v1/auth/logout", "POST"),
            ("/api/v1/auth/password", "POST"),
            ("/api/v1/tenants", "GET"),
            ("/api/v1/tenants", "POST"),
            ("/api/v1/domains", "POST"),
            ("/api/v1/domains", "GET"),
            ("/api/v1/domains/{domain_id}", "GET"),
            ("/api/v1/domains/{domain_id}/dns", "GET"),
            ("/api/v1/domains/{domain_id}/dns/check", "POST"),
            ("/api/v1/domains/{domain_id}/mailboxes", "GET"),
            ("/api/v1/domains/{domain_id}/aliases", "GET"),
            ("/api/v1/domains/{domain_id}/dkim", "GET"),
            ("/api/v1/domains/{domain_id}/dkim", "POST"),
            ("/api/v1/domains/{domain_id}/dkim/{selector}/retire", "POST"),
            ("/api/v1/domains/{domain_id}/dkim/signing", "POST"),
            ("/api/v1/domains/{domain_id}/enabled", "POST"),
            ("/api/v1/domains/{domain_id}/catchall", "POST"),
            ("/api/v1/domains/{domain_id}/mailboxes", "POST"),
            ("/api/v1/domains/{domain_id}/mailboxes/{mailbox_id}/enabled", "POST"),
            ("/api/v1/domains/{domain_id}/mailboxes/{mailbox_id}/reception", "POST"),
            ("/api/v1/domains/{domain_id}/mailboxes/{mailbox_id}/send-limits", "POST"),
            ("/api/v1/domains/{domain_id}/mailboxes/{mailbox_id}/password", "POST"),
            ("/api/v1/domains/{domain_id}/aliases", "POST"),
            ("/api/v1/domains/{domain_id}/aliases/{alias_id}/targets", "POST"),
            ("/api/v1/domains/{domain_id}/aliases/{alias_id}/delete", "POST"),
            ("/api/v1/domains/{domain_id}/operations/{operation_id}", "GET"),
            ("/api/v1/tenants/{tenant_id}/domains", "GET"),
            ("/api/v1/tenants/{tenant_id}/domains", "POST"),
            ("/api/v1/tenants/{tenant_id}/domains/{domain_id}/enabled", "POST"),
            ("/api/v1/tenants/{tenant_id}/domains/{domain_id}/catchall", "POST"),
            ("/api/v1/tenants/{tenant_id}/domains/{domain_id}/dkim", "GET"),
            ("/api/v1/tenants/{tenant_id}/domains/{domain_id}/dkim", "POST"),
            ("/api/v1/tenants/{tenant_id}/domains/{domain_id}/dkim/{selector}/retire", "POST"),
            ("/api/v1/tenants/{tenant_id}/mailboxes", "GET"),
            ("/api/v1/tenants/{tenant_id}/mailboxes", "POST"),
            ("/api/v1/tenants/{tenant_id}/mailboxes/{mailbox_id}/enabled", "POST"),
            ("/api/v1/tenants/{tenant_id}/mailboxes/{mailbox_id}/reception", "POST"),
            ("/api/v1/tenants/{tenant_id}/mailboxes/{mailbox_id}/send-limits", "POST"),
            ("/api/v1/tenants/{tenant_id}/mailboxes/{mailbox_id}/password", "POST"),
            ("/api/v1/tenants/{tenant_id}/aliases", "GET"),
            ("/api/v1/tenants/{tenant_id}/aliases", "POST"),
            ("/api/v1/tenants/{tenant_id}/aliases/{alias_id}/targets", "POST"),
            ("/api/v1/tenants/{tenant_id}/aliases/{alias_id}/delete", "POST"),
            ("/api/v1/tenants/{tenant_id}/operations/{operation_id}", "GET"),
            ("/api/v1/dashboard/layout", "PUT"),
            ("/api/v1/settings", "GET"),
            ("/api/v1/setup/identity", "POST"),
            ("/api/v1/setup/tls", "POST"),
            ("/api/v1/setup/confirm", "POST"),
            ("/api/v1/setup/certificate", "POST"),
            ("/api/v1/setup/seal", "POST"),
            ("/api/v1/settings/mail-size", "POST"),
            ("/api/v1/settings/session-lifetime", "POST"),
            ("/api/v1/settings/smtp-sending-addresses", "POST"),
            ("/api/v1/settings/public-url", "POST"),
            ("/api/v1/settings/public-url/confirm", "POST"),
            ("/api/v1/settings/public-url/cancel", "POST"),
            ("/api/v1/settings/trusted-proxies/preview", "POST"),
            ("/api/v1/settings/trusted-proxies", "POST"),
            ("/api/v1/users", "GET"),
            ("/api/v1/users", "POST"),
            ("/api/v1/users/{user_id}", "POST"),
            ("/api/v1/users/{user_id}/enabled", "POST"),
            ("/api/v1/users/{user_id}/password", "POST"),
            ("/api/v1/users/{user_id}/delete", "POST"),
            ("/api/v1/audit", "GET"),
        },
    )
    status, body = asyncio.run(request("GET", "/health/live", app=app))
    check.assertEqual(status, 200)
    check.assertEqual(body, {"manager": "alive", "mail": "unknown", "production_ready": False})
    check.assertFalse(config.proxy_headers)
    check.assertFalse(config.server_header)
    check.assertFalse(config.access_log)
    check.assertEqual(config.timeout_graceful_shutdown, 5)


@pytest.mark.parametrize(
    "authority",
    ["mail.example.test:abc", "mail.example.test:65536", "mail.example.test:0", "mail.example.test:", "[::1"],
)
def test_public_url_with_an_unusable_port_or_bracket_is_rejected_by_name(authority):
    with pytest.raises(ValueError, match="valid port"):
        Settings.parse(f"https://{authority}")


def test_real_server_starts_and_stops_without_engines(tmp_path):
    # An inherited pre-bound socket avoids fixed ports and a free-port race.
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        descriptor = listener.fileno()
        port = listener.getsockname()[1]
        code = (
            "import socket,sys,uvicorn; "
            f"sys.path.insert(0, {str(ROOT)!r}); "
            "from app.manager.app import create_app; "
            f"listener=socket.socket(fileno={descriptor}); "
            f"from pathlib import Path; app=create_app(Path({str(tmp_path / 'management.sqlite')!r})); "
            "server=uvicorn.Server(uvicorn.Config(app, access_log=False, proxy_headers=False)); "
            "server.run(sockets=[listener])"
        )
        with (tmp_path / "server.log").open("w+") as log:
            process = subprocess.Popen(
                [sys.executable, "-I", "-"],
                cwd=tmp_path,
                pass_fds=(descriptor,),
                stdin=subprocess.PIPE,
                stdout=log,
                stderr=log,
            )
            try:
                process.stdin.write(code.encode())
                process.stdin.close()
                connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                try:
                    connection.request("GET", "/health/live")
                    response = connection.getresponse()
                    check.assertEqual(response.status, 200)
                    check.assertFalse(json.loads(response.read())["production_ready"])
                finally:
                    connection.close()
                process.terminate()
                # Uvicorn completes shutdown, then re-raises the received signal.
                check.assertEqual(process.wait(timeout=10), -signal.SIGTERM)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=5)
                log.seek(0)
                output = log.read()
            check.assertIn("Application startup complete", output)
            check.assertIn("Application shutdown complete", output)
    check.assertEqual(sorted(path.name for path in tmp_path.iterdir()), ["management.sqlite", "server.log"])


@pytest.mark.parametrize(
    "authority",
    ["a b", "*", "a,b", "a%zz", "mail.\texample.test", "mail.example.test\n.evil", "a..b", "-a.test", "[::zz]"],
)
def test_public_url_with_invalid_host_characters_is_rejected_by_name(authority):
    with pytest.raises(ValueError, match="https address"):
        Settings.parse(f"https://{authority}")


@pytest.mark.parametrize(
    ("url", "host"),
    [
        ("https://Mail.Example.Test:0443", "mail.example.test"),
        ("https://mail.example.test:08443", "mail.example.test:8443"),
        ("https://[2001:DB8:0:0::1]:443", "[2001:db8::1]"),
        ("http://127.0.0.1:0080/", "127.0.0.1"),
    ],
)
def test_public_url_host_and_port_are_normalised(url, host):
    check.assertEqual(Settings.parse(url).public_host, host)


def test_exactly_one_worker_runs_and_stops_before_the_store_closes(tmp_path, monkeypatch):
    order = []
    monkeypatch.setattr(Worker, "start", lambda _self: order.append("start"))
    monkeypatch.setattr(Worker, "stop", lambda _self: order.append("stop"))
    monkeypatch.setattr(DnsMonitor, "start", lambda _self: order.append("dns_start"))
    monkeypatch.setattr(DnsMonitor, "alive", property(lambda _self: True))
    monkeypatch.setattr(DnsMonitor, "stop", lambda _self: order.append("dns_stop"))
    monkeypatch.setattr(app_module, "close_store", lambda store: order.append("close") or close_store(store))

    async def exercise():
        app = app_module.create_app(tmp_path / "management.sqlite")
        for _ in range(2):
            async with app.router.lifespan_context(app):
                check.assertEqual(order[-1], "dns_start")
            check.assertFalse(hasattr(app.state, "store"))

    asyncio.run(exercise())
    check.assertEqual(order, ["start", "dns_start", "dns_stop", "stop", "close"] * 2)


@pytest.mark.parametrize(
    "failure", ["marker", "passwords", "management", "setup", "start", "start_running", "body", "stop", "pool", "store"]
)
def test_lifespan_releases_acquired_resources_after_failures(tmp_path, monkeypatch, failure):
    order, stores = [], []
    error = RuntimeError(failure)

    def opened(path):
        store = open_store(path)
        stores.append(store)
        return store

    def failed(point):
        if failure == point:
            raise error

    class PasswordPool:
        def __init__(self):
            failed("passwords")

        def close(self):
            order.append("pool")
            failed("pool")

    worker_start, worker_stop = Worker.start, Worker.stop

    def start(worker):
        order.append("start")
        failed("start")
        if failure == "start_running":
            worker_start(worker)
            failed("start_running")

    def stop(worker):
        order.append("stop")
        if failure == "start_running":
            worker_stop(worker)
        failed("stop")

    def closed(store):
        order.append("store")
        close_store(store)
        failed("store")

    monkeypatch.setattr(app_module, "open_store", opened)
    monkeypatch.setattr(app_module, "close_store", closed)
    monkeypatch.setattr(app_module, "Passwords", PasswordPool)
    monkeypatch.setattr(app_module.AuthStore, "ensure_marker", lambda _auth: failed("marker"))
    monkeypatch.setattr(Worker, "start", start)
    monkeypatch.setattr(Worker, "stop", stop)
    if failure in ("management", "setup"):
        monkeypatch.setattr(
            app_module, "Management" if failure == "management" else "SetupWizard", lambda *_: failed(failure)
        )
    app = create_app(tmp_path / "management.sqlite")

    async def exercise():
        async with app.router.lifespan_context(app):
            failed("body")

    # The assertion's retained traceback must not keep an open connection or pool alive.
    with pytest.raises(RuntimeError) as raised:
        asyncio.run(exercise())
    check.assertIs(raised.value, error)
    expected = ["store"] if failure in ("marker", "passwords") else ["pool", "store"]
    if failure == "start":
        expected = ["start", *expected]
    elif failure not in ("marker", "passwords", "management", "setup"):
        expected = ["start", "stop", *expected]
    check.assertEqual(order, expected)
    for name in (
        "store",
        "broker",
        "auth",
        "claim_observer",
        "passwords",
        "management",
        "setup",
        "service_observer",
        "worker",
    ):
        check.assertFalse(hasattr(app.state, name), name)
    with pytest.raises(sqlite3.ProgrammingError, match="closed"):
        stores[0].connection.execute("SELECT 1")


@pytest.mark.parametrize("point", ["store", "marker", "passwords", "stop", "pool"])
def test_cancelled_lifespan_waits_for_owned_thread_resources(tmp_path, monkeypatch, point):
    release = threading.Event()
    stores, order = [], []

    async def exercise():
        loop = asyncio.get_running_loop()
        blocked = asyncio.Event()

        def hold(name):
            if point == name:
                loop.call_soon_threadsafe(blocked.set)
                check.assertTrue(release.wait(5))

        def opened(path):
            store = open_store(path)
            stores.append(store)
            hold("store")
            return store

        def closed(store):
            order.append("store")
            close_store(store)

        class PasswordPool:
            def __init__(self):
                hold("passwords")

            def close(self):
                hold("pool")
                order.append("pool")

        def stop(_worker):
            hold("stop")
            order.append("stop")

        monkeypatch.setattr(app_module, "open_store", opened)
        monkeypatch.setattr(app_module, "close_store", closed)
        monkeypatch.setattr(app_module, "Passwords", PasswordPool)
        monkeypatch.setattr(app_module.AuthStore, "ensure_marker", lambda _auth: hold("marker"))
        monkeypatch.setattr(Worker, "start", lambda _worker: None)
        monkeypatch.setattr(Worker, "stop", stop)
        app = create_app(tmp_path / "management.sqlite")

        async def lifecycle():
            async with app.router.lifespan_context(app):
                pass

        task = asyncio.create_task(lifecycle())
        try:
            await blocked.wait()
            for _ in range(2):
                task.cancel()
                await asyncio.sleep(0)
                check.assertFalse(task.done())
            check.assertEqual(order, ["stop"] if point == "pool" else [])
            release.set()
            with pytest.raises(asyncio.CancelledError):
                await task
            expected = {"store": ["store"], "marker": ["store"], "passwords": ["pool", "store"]}.get(
                point, ["stop", "pool", "store"]
            )
            check.assertEqual(order, expected)
            check.assertFalse(hasattr(app.state, "store"))
            with pytest.raises(sqlite3.ProgrammingError, match="closed"):
                stores[0].connection.execute("SELECT 1")
        finally:
            release.set()
            await asyncio.gather(task, return_exceptions=True)

    asyncio.run(asyncio.wait_for(exercise(), timeout=10))


def test_a_broken_handoff_keeps_no_descriptor(tmp_path):
    path = str(tmp_path / "holder.sock")
    with socket.socket() as listener, socket.socket(socket.AF_UNIX) as server:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        server.bind(path)
        server.listen()

        def hold():
            connection, _ = server.accept()
            with connection:
                socket.send_fds(connection, [b"x"], [listener.fileno()])

        holder = threading.Thread(target=hold)
        before = len(list(Path("/proc/self/fd").iterdir()))
        holder.start()
        # The kept traceback would hold an unclosed socket alive.
        with pytest.raises((RuntimeError, ValueError)) as refused:
            service.receive(path, port=listener.getsockname()[1], holder_uid=os.getuid())
        holder.join(timeout=5)
        check.assertEqual(len(list(Path("/proc/self/fd").iterdir())), before, refused.value)


def test_a_cancelled_observation_is_no_answer():
    async def exercise():
        observer = BrokerObserver(lambda _broker: "reply")
        reading = asyncio.create_task(observer.latest(None, 5))
        await asyncio.sleep(0)
        for task in asyncio.all_tasks() - {reading, asyncio.current_task()}:
            task.cancel()
        check.assertIsNone(await reading)

    asyncio.run(exercise())
