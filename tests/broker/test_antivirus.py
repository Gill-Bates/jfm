#!/usr/bin/env python3
#
# tests/broker/test_antivirus.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Virus scanner settings, observation and the update agent's decisions."""

import json
import os
import signal
import subprocess
import time
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import MagicMock

import pytest

from app.broker.antivirus import Antivirus, database_header, usable_memory
from app.broker.config import Config
from app.broker.errors import BrokerError
from app.broker.freshclam_agent import Agent, Tracker, sleeping
from app.broker.protocol import parse_request
from app.broker.services import Services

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
    supervisor.calls.clear()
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
    child = SimpleNamespace(
        pid=7,
        send_signal=sent.append,
        stdout=SimpleNamespace(fileno=lambda: 9, close=lambda: None),
        wait=lambda **_options: 0,
        poll=lambda: 0,
    )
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
    check.assertEqual(recorded, [True, False] if caught else [])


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


@pytest.fixture
def updater(monkeypatch):
    agent, child, selector = Agent(), MagicMock(), MagicMock()
    child.pid = 7
    child.wait.return_value = 0
    child.poll.return_value = None
    selector.__enter__.return_value = selector
    read, sleeping_mock, record = MagicMock(), MagicMock(return_value=False), MagicMock()
    monkeypatch.setattr("app.broker.freshclam_agent.subprocess.Popen", lambda *_args, **_options: child)
    monkeypatch.setattr("app.broker.freshclam_agent.selectors.DefaultSelector", lambda: selector)
    monkeypatch.setattr("app.broker.freshclam_agent.os.read", read)
    monkeypatch.setattr("app.broker.freshclam_agent.sleeping", sleeping_mock)
    monkeypatch.setattr("app.broker.freshclam_agent.write_status", record)
    monkeypatch.setattr("app.broker.freshclam_agent.time.time", lambda: 123)
    monkeypatch.setattr("app.broker.freshclam_agent.time.monotonic", lambda: 3)
    monkeypatch.setattr("app.broker.freshclam_agent.sys.stdout", MagicMock())
    return agent, child, selector, read, sleeping_mock, record


@pytest.mark.parametrize("failure", [b"received error code 403\n", b"received error code 403", b"unexpected exit"])
def test_a_native_exit_finalizes_the_failed_check_without_claiming_success(updater, failure):
    agent, child, selector, read, _, _ = updater
    selector.select.side_effect = [[True], [True]]
    read.side_effect = [b"update process started\n" + failure, b""]
    tracker = Tracker(3600, {})
    agent.run_once(tracker)
    check.assertEqual(tracker.error, "mirror_refused" if b"403" in failure else "internal")
    check.assertEqual(tracker.last_check_at, 123)
    check.assertIsNone(tracker.last_success_at)
    child.stdout.close.assert_called_once()


def test_an_accepted_update_request_waits_for_the_native_signal_handler(updater):
    agent, child, selector, read, sleeping_mock, _ = updater
    tracker = Tracker(3600, {})
    tracker.finish(100)
    agent.request()
    selector.select.side_effect = [[], [], [True]]
    sleeping_mock.side_effect = [False, True]
    read.return_value = b""
    agent.run_once(tracker)
    child.send_signal.assert_called_once_with(signal.SIGUSR1)
    check.assertFalse(agent.requested)


def test_a_failed_status_write_keeps_the_daemon_running(updater, caplog):
    agent, _child, selector, _, sleeping_mock, record = updater
    sleeping_mock.return_value = True
    record.side_effect = OSError("status write failed")
    waits = iter([[], []])

    def select(**_options):
        if (result := next(waits, None)) is None:
            agent.stop()
            return []
        return result

    selector.select.side_effect = select
    agent.run_once(Tracker(3600, {}))
    check.assertGreaterEqual(selector.select.call_count, 3)
    check.assertIn("event=freshclam_status_not_written", caplog.text)


@pytest.mark.parametrize("slow_exit", [False, True])
def test_a_failure_terminates_reaps_and_closes_the_owned_native_child(updater, slow_exit):
    agent, child, selector, _, _, _ = updater
    selector.select.side_effect = OSError("select failed")
    if slow_exit:
        child.wait.side_effect = [subprocess.TimeoutExpired("freshclam", 10), 0]
    with pytest.raises(OSError, match="select failed"):
        agent.run_once(Tracker(3600, {}))
    child.terminate.assert_called_once()
    check.assertEqual(child.kill.call_count, int(slow_exit))
    child.wait.assert_called()
    child.stdout.close.assert_called_once()


def test_a_secondary_child_cleanup_error_preserves_the_first_failure(updater, caplog):
    agent, child, selector, _, _, _ = updater
    original = OSError("select failed")
    selector.select.side_effect = original
    child.terminate.side_effect = OSError("cleanup failed")
    with pytest.raises(OSError) as caught:
        agent.run_once(Tracker(3600, {}))
    check.assertIs(caught.value, original)
    child.stdout.close.assert_called_once()
    check.assertIn("event=freshclam_child_cleanup_failed", caplog.text)


def test_shutdown_during_selection_reaps_without_signalling_an_update(updater):
    agent, child, selector, _, sleeping_mock, _ = updater
    tracker = Tracker(3600, {})
    tracker.finish(100)
    agent.request()
    sleeping_mock.return_value = True

    def stop(**_options):
        agent.stop()
        return []

    selector.select.side_effect = stop
    agent.run_once(tracker)
    child.send_signal.assert_not_called()
    child.terminate.assert_called_once()
    child.stdout.close.assert_called_once()


class Programs(Services):
    """The real switching logic over a supervisor and a Rspamd that only record."""

    def __init__(self, config, monkeypatch, answers=True):
        self.answers = answers = {"loaded": answers}
        super().__init__(config)
        self.config, self.calls, self.states = config, [], {}
        self.prepare()
        placed = config.rule_dir / "antivirus.conf"
        monkeypatch.setattr(
            "app.broker.scanner_rule.ScannerRule._probe",
            lambda _: {"CLAM_VIRUS": {}, "CLAM_VIRUS_PART": {}} if placed.exists() and answers.get("loaded") else {},
        )

    def _call(self, method, *args):
        self.calls.append((method, args[0], (self.config.rule_dir / "antivirus.conf").exists()))
        if method == "getProcessInfo":
            return {"statename": self.states.get(args[0], "STOPPED"), "pid": 1}
        if method in ("startProcess", "stopProcess"):
            self.states[args[0]] = "RUNNING" if method == "startProcess" else "STOPPED"
        return True

    def rule(self):
        return self._rule_of("clamav")

    def _ready(self, _service):
        return self.states.get("clamd") == "RUNNING"


def _programs(tmp_path, monkeypatch, **options):
    (tmp_path / "state").mkdir()
    source = tmp_path / "rule.conf"
    source.write_text("clamav {}\n")
    config = Config(state_dir=tmp_path / "state", rule_dir=tmp_path / "rule", rule_source=source)
    return Programs(config, monkeypatch, **options)


def test_the_rule_is_placed_after_the_scanner_answers_and_removed_before_it_stops(tmp_path, monkeypatch):
    programs = _programs(tmp_path, monkeypatch)
    observed = programs.set_state("clamav", "enabled", 1, time.monotonic() + 30)
    check.assertEqual(observed["state"], "running")
    check.assertEqual([placed for method, _, placed in programs.calls if method == "startProcess"], [False, False])
    programs.calls.clear()
    check.assertEqual(programs.set_state("clamav", "disabled", 2, time.monotonic() + 30)["state"], "disabled")
    check.assertEqual([placed for method, _, placed in programs.calls if method == "stopProcess"], [False, False])


def test_an_activation_rspamd_does_not_confirm_restores_the_previous_state(tmp_path, monkeypatch):
    monkeypatch.setattr("app.broker.services._MAX_RULE_SECONDS", 0.2)
    programs = _programs(tmp_path, monkeypatch, answers=False)
    with pytest.raises(BrokerError):
        programs.set_state("clamav", "enabled", 1, time.monotonic() + 30)
    check.assertEqual(programs.observe("clamav")["desired"], "disabled")
    check.assertEqual(set(programs.states.values()), {"STOPPED"})


def test_a_rule_left_by_a_kill_is_reported_only_after_rspamd_confirmed_it(tmp_path, monkeypatch):
    programs = _programs(tmp_path, monkeypatch)
    programs.set_state("clamav", "enabled", 1, time.monotonic() + 30)
    restarted = Programs(programs.config, monkeypatch)
    restarted.states = dict(programs.states)
    check.assertEqual(restarted.observe("clamav")["state"], "pending_enable")
    restarted.reconcile()
    check.assertEqual(restarted.observe("clamav")["state"], "running")


@pytest.mark.parametrize("restart", [False, True])
def test_a_failed_repeated_enable_keeps_the_rule(tmp_path, monkeypatch, restart):
    monkeypatch.setattr("app.broker.services._MAX_RULE_SECONDS", 0.2)
    programs = _programs(tmp_path, monkeypatch)
    programs.set_state("clamav", "enabled", 1, time.monotonic() + 30)
    if restart:
        states = programs.states
        programs = Programs(programs.config, monkeypatch, answers=False)
        programs.states = states
    else:
        programs.answers["loaded"] = False
        rule = programs.rule()
        rule.remove()
        rule.place()
    with pytest.raises(BrokerError):
        programs.set_state("clamav", "enabled", 2, time.monotonic() + 30)
    check.assertTrue((programs.config.rule_dir / "antivirus.conf").exists())
    check.assertEqual(programs.observe("clamav")["desired"], "enabled")


def test_a_lost_rule_file_is_back_at_start(tmp_path, monkeypatch):
    programs = _programs(tmp_path, monkeypatch)
    programs.set_state("clamav", "enabled", 1, time.monotonic() + 30)
    rule = programs.config.rule_dir / "antivirus.conf"
    rule.unlink()
    Programs(programs.config, monkeypatch)
    check.assertTrue(rule.exists())


def test_failed_enabled_reconciliation_keeps_newly_placed_protection(tmp_path, monkeypatch):
    monkeypatch.setattr("app.broker.services._MAX_RULE_SECONDS", 0.2)
    programs = _programs(tmp_path, monkeypatch, answers=False)
    (programs.config.state_dir / "services.json").write_text('{"clamav":{"state":"enabled","revision":1}}')
    programs.states = {"freshclam": "RUNNING", "clamd": "RUNNING"}
    check.assertFalse((programs.config.rule_dir / "antivirus.conf").exists())
    programs.reconcile()
    check.assertTrue((programs.config.rule_dir / "antivirus.conf").exists())
    check.assertEqual(programs.observe("clamav")["desired"], "enabled")
    check.assertEqual(programs.observe("clamav")["state"], "pending_enable")
    state = programs.config.state_dir / "services.json"
    check.assertNotIn("active", json.loads(state.read_text())["clamav"])
    programs.answers["loaded"] = True
    programs.reconcile()
    check.assertEqual(programs.observe("clamav")["state"], "running")
    check.assertIs(json.loads(state.read_text())["clamav"]["active"], True)


@pytest.mark.parametrize(("limit", "expected"), [("max\n", 2048 * 1024), ("1048576\n", 1048576), (None, 2048 * 1024)])
def test_usable_memory_is_the_smaller_of_host_and_limit(tmp_path, limit, expected):
    (tmp_path / "meminfo").write_text("MemTotal:       2048 kB\n")
    if limit:
        (tmp_path / "max").write_text(limit)
    check.assertEqual(usable_memory(tmp_path / "meminfo", tmp_path / "max"), expected)
