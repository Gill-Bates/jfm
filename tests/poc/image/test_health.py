#!/usr/bin/env python3
#
# tests/poc/image/test_health.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Execute the image's process-health check with isolated supervisor status replies."""

import os
import socket
import subprocess
import sys
import threading
import unittest
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
HEALTH = ROOT / "docker/rootfs/usr/local/sbin/jfm-health"
PROGRAMS = ("broker", "manager", "valkey", "unbound", "rspamd", "dovecot", "kumod")
check = unittest.TestCase()


def probe(tmp_path, status, *, exit_code=0, resolver_exit=0):
    reply = tmp_path / "status"
    reply.write_text(status)
    executable = tmp_path / "supervisorctl"
    executable.write_text('#!/bin/sh\ncat "$STATUS_FILE"\nexit "$STATUS_EXIT"\n')
    executable.chmod(0o700)
    # The real DNS query is covered by tests/resolver_core against a running daemon.
    interpreter = tmp_path / "python3"
    interpreter.write_text(f"#!/bin/sh\nexit {resolver_exit}\n")
    interpreter.chmod(0o700)
    environment = {
        **os.environ,
        "PATH": f"{tmp_path}:{os.environ['PATH']}",
        "STATUS_FILE": str(reply),
        "STATUS_EXIT": str(exit_code),
    }
    return subprocess.run(
        ["/usr/bin/bash", "-s"],
        input=HEALTH.read_bytes(),
        env=environment,
        capture_output=True,
        check=False,
        timeout=5,
    ).returncode


def running(programs=PROGRAMS):
    return "".join(f"{program} RUNNING pid 123, uptime 0:01:00\n" for program in programs)


def test_all_mandatory_processes_are_required(tmp_path):
    check.assertEqual(probe(tmp_path, running()), 0)


@pytest.mark.parametrize("missing", PROGRAMS)
def test_a_missing_process_is_not_healthy(tmp_path, missing):
    check.assertNotEqual(probe(tmp_path, running(p for p in PROGRAMS if p != missing)), 0)


@pytest.mark.parametrize("state", ["STOPPED", "STARTING", "BACKOFF", "EXITED", "FATAL"])
def test_failed_or_starting_process_is_not_healthy(tmp_path, state):
    check.assertEqual(probe(tmp_path, running().replace("manager RUNNING", f"manager {state}"), exit_code=3), 1)


@pytest.mark.parametrize("status", ["", "manager RUNNING pid 123\n", "not a supervisor response\n"])
def test_empty_or_incomplete_status_is_not_healthy(tmp_path, status):
    check.assertNotEqual(probe(tmp_path, status), 0)


def test_supervisor_error_is_not_healthy(tmp_path):
    check.assertNotEqual(probe(tmp_path, running(), exit_code=1), 0)


def test_optional_programs_do_not_mask_mandatory_process_liveness(tmp_path):
    status = running() + "clamd STOPPED disabled\njfm-cert FATAL unavailable\n"
    check.assertEqual(probe(tmp_path, status, exit_code=3), 0)


def test_running_processes_without_a_resolver_answer_are_not_healthy(tmp_path):
    check.assertNotEqual(probe(tmp_path, running(), resolver_exit=1), 0)


@pytest.mark.parametrize(
    ("reply", "healthy"),
    [(b"HTTP/1.1 200 OK\r\n\r\n", True), (b"HTTP/1.1 503 No\r\n\r\n", False), (None, False), ("refused", False)],
)
def test_web_probe_needs_an_answer_from_the_manager(reply, healthy):
    source = HEALTH.read_text().split("<<'WEB'\n")[1].split("\nWEB\n")[0]
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        if reply != "refused":
            server.listen()
        source = source.replace("8080", str(server.getsockname()[1]))

        def answer():
            connection, _ = server.accept()
            with connection:
                connection.recv(1024)
                connection.sendall(reply)

        if isinstance(reply, bytes):
            threading.Thread(target=answer, daemon=True).start()
        result = subprocess.run(
            [sys.executable, "-I", "-"], input=source.encode(), capture_output=True, check=False, timeout=8
        )
    check.assertEqual(result.returncode == 0, healthy, result.stderr)
