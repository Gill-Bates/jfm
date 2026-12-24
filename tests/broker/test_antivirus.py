#
# tests/broker/test_antivirus.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Virus scanner settings, observation and the update agent's decisions."""

import json
import os
import signal
import time
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import MagicMock

import pytest

from app.broker.antivirus import Antivirus, database_header
from app.broker.config import Config
from app.broker.errors import BrokerError
from app.broker.freshclam_agent import Agent, Tracker, sleeping
from app.broker.protocol import parse_request

check = TestCase()


class Supervisor:
    def __init__(self) -> None:
        self.calls = []
        self.broken = False

    def observe(self, service):
        return {"service": service, "desired": "enabled"}

    def process_state(self, _program):
        return "RUNNING"

    def control(self, method, program, argument):
        if self.broken and method == "startProcess" and argument is True:
            raise OSError
        self.calls.append((method, program))


@pytest.fixture
def scanner(tmp_path):
    for name in ("state", "db"):
        (tmp_path / name).mkdir()
    config = Config(
        state_dir=tmp_path / "state",
        scanner_dir=tmp_path / "scanner",
        database_dir=tmp_path / "db",
        clamav_uid=os.geteuid(),
    )
    supervisor = Supervisor()
    antivirus = Antivirus(config, supervisor)
    antivirus.prepare()
    return antivirus, supervisor, tmp_path


def _request(params):
    body = {"protocol": 1, "request_id": "r1", "operation": "antivirus.configure", "deadline_ms": 1000}
    return parse_request(json.dumps(body | {"idempotency_key": "k1", "params": params}).encode())


@pytest.mark.parametrize(
    "extra",
    [
        {"mirror": "http://mirror.example.org"},
        {"mirror": "https://user@mirror.example.org"},
        {"mirror": "https://database.clamav.net"},
        {"mirror": "https://mirror.example.org\nOnUpdateExecute x"},
        {"proxy": {"host": "proxy.example.org x", "port": 8080}},
        {"proxy": {"host": "proxy.example.org", "port": 0}},
        {"checks_per_day": 25},
    ],
)
def test_nothing_unchecked_reaches_the_configuration(extra):
    with pytest.raises(BrokerError):
        _request({"revision": 1, "checks_per_day": 12} | extra)


def test_settings_are_rendered_and_a_refusal_restores_the_previous_file(scanner):
    antivirus, supervisor, root = scanner
    rendered = root / "scanner" / "freshclam.conf"
    check.assertIn("DatabaseMirror database.clamav.net", rendered.read_text())
    params = {"revision": 1, "checks_per_day": 3, "mirror": "https://mirror.example.org/clamav"}
    antivirus.configure(_request(params).params)
    previous = rendered.read_text()
    check.assertIn("PrivateMirror https://mirror.example.org/clamav\n", previous)
    supervisor.broken = True
    with pytest.raises(BrokerError):
        antivirus.configure({"revision": 2, "checks_per_day": 24})
    check.assertEqual(rendered.read_text(), previous)
    check.assertEqual(antivirus.observe()["revision"], 1)


def test_update_respects_spacing_and_cool_down(scanner):
    antivirus, supervisor, root = scanner
    antivirus.update()
    check.assertEqual(supervisor.calls, [("signalProcess", "freshclam")])
    with pytest.raises(BrokerError, match="15 minutes"):
        antivirus.update()
    (root / "db" / "jfm-status.json").write_text(json.dumps({"cooldown_until": time.time() + 60}))
    (root / "db" / "jfm-status.json").chmod(0o640)
    with pytest.raises(BrokerError, match="cool-down"):
        antivirus.update()


def test_observation_passes_only_known_words_and_reads_the_headers(scanner):
    antivirus, _, root = scanner
    (root / "db" / "jfm-status.json").write_text(json.dumps({"error": "raw engine text", "last_success_at": "x"}))
    (root / "db" / "jfm-status.json").chmod(0o640)
    (root / "db" / "daily.cvd").write_bytes(
        b"ClamAV-VDB:24 Dec 2026 06-00 +0000:27856:1:90:md5:sig:builder:0".ljust(512)
    )
    (root / "db" / "main.cvd").symlink_to(root / "db" / "daily.cvd")
    observed = antivirus.observe()
    check.assertIsNone(observed["error"])
    check.assertIsNone(observed["last_success_at"])
    check.assertEqual(observed["databases"]["daily"]["version"], 27856)
    check.assertIsNone(observed["databases"]["main"])
    check.assertIsNone(database_header(b"<html>404</html>"))


def test_failures_back_off_and_a_cool_down_stops_every_wake_up():
    tracker = Tracker(86400 / 2, {}, jitter=lambda *_: 1.0)
    delays = []
    for start in (0, 1000, 2000):
        for line in ("ClamAV update process started at x", "Couldn't resolve host name", "Update failed."):
            tracker.line(line)
        tracker.finish(start)
        delays.append(tracker.retry_at - start)
    check.assertEqual((tracker.error, delays), ("dns", [300, 600, 1200]))
    until = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(10_000_000))
    for line in (
        "update process started",
        "received error code 429 from",
        f"cool-down until after: {until}",
    ):
        tracker.line(line)
    tracker.finish(3000)
    check.assertEqual((tracker.error, tracker.retry_at), ("rate_limited", None))
    check.assertFalse(tracker.may_wake(4000))
    for line in ("update process started", "daily.cvd database is up-to-date"):
        tracker.line(line)
    tracker.finish(20_000_000)
    check.assertEqual((tracker.error, tracker.last_success_at), (None, 20_000_000))


def test_no_signal_reaches_a_running_check(tmp_path):
    (tmp_path / "7").mkdir()
    for mask, expected in (("0000000000004003", False), ("0000000000004203", True)):
        (tmp_path / "7" / "status").write_text(f"Name:\tfreshclam\nSigCgt:\t{mask}\n")
        check.assertIs(sleeping(7, tmp_path), expected)
    check.assertFalse(Tracker(3600, {}).may_wake(100))


@pytest.mark.parametrize("caught", [False, True])
def test_an_update_signal_only_reaches_the_sleeping_native_daemon(monkeypatch, caught):
    sent = []
    recorded = []
    child = SimpleNamespace(pid=7, send_signal=sent.append, stdout=SimpleNamespace(fileno=lambda: 9), wait=lambda: 0)
    selector = MagicMock()
    selector.__enter__.return_value = selector
    selector.select.side_effect = [[], [True]]
    tracker = Tracker(3600, {})
    tracker.finish(100)
    agent = Agent()
    agent.request()
    monkeypatch.setattr("app.broker.freshclam_agent.time.time", lambda: 101)
    monkeypatch.setattr("app.broker.freshclam_agent.sleeping", lambda _pid: caught)
    monkeypatch.setattr("app.broker.freshclam_agent.write_status", lambda _tracker: recorded.append(_tracker.checking))
    monkeypatch.setattr("app.broker.freshclam_agent.subprocess.Popen", lambda *_args, **_options: child)
    monkeypatch.setattr("app.broker.freshclam_agent.selectors.DefaultSelector", lambda: selector)
    monkeypatch.setattr("app.broker.freshclam_agent.os.read", lambda *_args: b"")
    agent.run_once(tracker)
    check.assertEqual(sent, [signal.SIGUSR1] if caught else [])
    check.assertEqual(recorded, [True] if caught else [])


def test_a_missing_patch_database_does_not_hide_the_real_update_failure():
    tracker = Tracker(3600, {}, jitter=lambda *_: 1.0)
    for line in (
        "update process started",
        "daily.cld not found",
        "Could not resolve host",
        "Update failed",
    ):
        tracker.line(line)
    tracker.finish(100)
    check.assertEqual(tracker.error, "dns")
    check.assertEqual(tracker.retry_at, 400)
    check.assertIsNone(tracker.last_success_at)
