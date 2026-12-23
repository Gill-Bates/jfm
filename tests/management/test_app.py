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
import runpy
import signal
import socket
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

import pytest

from app.manager.app import create_app

ROOT = Path(__file__).resolve().parents[2]
check = unittest.TestCase()


async def request(method, path, *, app=None):
    messages = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        messages.append(message)

    application = app if app is not None else create_app()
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
            "headers": [],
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
    status, body = asyncio.run(request("GET", path))
    check.assertEqual(status, 404)
    check.assertEqual(body, {"detail": "Not Found"})


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
def test_liveness_has_no_mutation_method(method):
    status, _ = asyncio.run(request(method, "/health/live"))
    check.assertEqual(status, 405)


def test_image_entrypoint_uses_loopback_without_proxy_or_access_logs(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT))
    with patch("uvicorn.run") as run:
        runpy.run_path(str(ROOT / "app/manager/main.py"), run_name="__main__")
    run.assert_called_once()
    check.assertEqual(len(run.call_args.args), 1)
    app = run.call_args.args[0]
    check.assertIsInstance(app, type(create_app()))
    routes = {(route.path, method) for route in app.routes for method in route.methods}
    check.assertEqual(routes, {("/health/live", "GET")})
    status, body = asyncio.run(request("GET", "/health/live", app=app))
    check.assertEqual(status, 200)
    check.assertEqual(body, {"manager": "alive", "mail": "unknown", "production_ready": False})
    check.assertEqual(
        run.call_args.kwargs,
        {
            "host": "127.0.0.1",
            "port": 8080,
            "proxy_headers": False,
            "server_header": False,
            "access_log": False,
            "timeout_graceful_shutdown": 10,
        },
    )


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
