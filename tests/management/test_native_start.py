#!/usr/bin/env python3
#
# tests/management/test_native_start.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Native launcher configuration and real isolated manager lifecycle."""

import asyncio
import http.client
import json
import re
import signal
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

import pytest

import run
from app.manager.settings import Settings

ROOT = Path(__file__).resolve().parents[2]
check = unittest.TestCase()


def test_native_defaults_use_local_state_without_exposing_the_manager(tmp_path, monkeypatch):
    monkeypatch.setattr(run, "ROOT", tmp_path)
    monkeypatch.chdir(tmp_path.parent)
    with patch("run.create_app") as create_app, patch("uvicorn.run") as serve:
        run.main([])
    database = tmp_path / ".local" / "manager" / "management.sqlite"
    create_app.assert_called_once_with(database, Settings.parse("http://127.0.0.1:8000"))
    serve.assert_called_once_with(
        create_app.return_value,
        host="127.0.0.1",
        port=8000,
        proxy_headers=False,
        server_header=False,
        access_log=False,
        timeout_graceful_shutdown=10,
        log_level="info",
    )
    check.assertTrue(database.parent.is_dir())
    check.assertFalse(database.exists())


def test_native_options_resolve_relative_database_from_the_callers_directory(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    with patch("run.create_app") as create_app, patch("uvicorn.run") as serve:
        run.main(["--port", "8123", "--database", "state/gui.sqlite", "--log-level", "debug"])
    create_app.assert_called_once_with(tmp_path / "state" / "gui.sqlite", Settings.parse("http://127.0.0.1:8123"))
    check.assertEqual(serve.call_args.kwargs["port"], 8123)
    check.assertEqual(serve.call_args.kwargs["log_level"], "debug")


@pytest.mark.parametrize(
    "arguments",
    [["--port", "-1"], ["--port", "65536"], ["--port", "invalid"], ["--log-level", "invalid"], ["--host", "192.0.2.1"]],
)
def test_invalid_native_options_exit_before_creating_state(arguments, tmp_path, monkeypatch):
    monkeypatch.setattr(run, "ROOT", tmp_path)
    with patch("run.create_app") as create_app, patch("uvicorn.run") as serve, pytest.raises(SystemExit) as error:
        run.main(arguments)
    check.assertEqual(error.value.code, 2)
    create_app.assert_not_called()
    serve.assert_not_called()
    check.assertEqual(list(tmp_path.iterdir()), [])


def test_native_help_exits_without_creating_state(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(run, "ROOT", tmp_path)
    with patch("uvicorn.run") as serve, pytest.raises(SystemExit) as error:
        run.main(["--help"])
    check.assertEqual(error.value.code, 0)
    check.assertIn("127.0.0.1", capsys.readouterr().out)
    serve.assert_not_called()
    check.assertEqual(list(tmp_path.iterdir()), [])


def test_native_script_starts_the_real_manager_and_closes_its_database(tmp_path):
    async def exercise():
        database = tmp_path / "state" / "management.sqlite"
        process = await asyncio.create_subprocess_exec(
            sys.executable,
            str(ROOT / "run.py"),
            "--port",
            "0",
            "--database",
            str(database),
            cwd=tmp_path,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        output = []

        async def ready():
            while line := await process.stdout.readline():
                output.append(line.decode())
                if match := re.search(r"Uvicorn running on http://127\.0\.0\.1:(\d+)", output[-1]):
                    return int(match[1])
            message = "Native startup ended before listening:\n" + "".join(output)
            raise AssertionError(message)

        def fetch(port):
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                connection.request("GET", "/health/live?token=native-test-marker")
                response = connection.getresponse()
                return response.status, json.loads(response.read()), response.getheader("Server")
            finally:
                connection.close()

        try:
            # A real child process needs a bounded readiness signal, not a fixed startup sleep.
            port = await asyncio.wait_for(ready(), timeout=10)
            status, body, server = await asyncio.to_thread(fetch, port)
            check.assertEqual(status, 200)
            check.assertEqual(body, {"manager": "alive", "mail": "unknown", "production_ready": False})
            check.assertIsNone(server)
            check.assertTrue(database.is_file())
            process.terminate()
            check.assertEqual(await asyncio.wait_for(process.wait(), timeout=10), -signal.SIGTERM)
        finally:
            if process.returncode is None:
                process.kill()
                await asyncio.wait_for(process.wait(), timeout=5)
            output.append((await process.stdout.read()).decode())
        log = "".join(output)
        check.assertIn("Application startup complete", log)
        check.assertIn("Application shutdown complete", log)
        check.assertNotIn("native-test-marker", log)
        check.assertEqual(sorted(path.name for path in database.parent.iterdir()), ["management.sqlite"])

    asyncio.run(exercise())
