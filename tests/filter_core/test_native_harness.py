#!/usr/bin/env python3
#
# tests/filter_core/test_native_harness.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Failure and readiness contracts of the isolated native filter fixtures."""

import json
import os
import signal
import struct
import subprocess
import unittest
from pathlib import Path
from unittest.mock import Mock

import dns_fixture
import native_filter
import native_smtp
import pytest
import race_probe

ROOT = Path(__file__).resolve().parents[2]
check = unittest.TestCase()


def run_probe(monkeypatch, replies):
    clock = iter([0, *([0] * len(replies)), 46])
    monkeypatch.setattr(race_probe.time, "monotonic", lambda: next(clock))
    monkeypatch.setattr(race_probe, "request", Mock(side_effect=replies))
    race_probe.main()


@pytest.mark.parametrize(
    "replies",
    [
        [(200, {"symbols": {"JFM_BAYES_BACKEND_OK": {}}})],
        [(200, {"symbols": {}})],
        [ConnectionResetError()],
        [(500, {"error": "unavailable"})],
    ],
)
def test_race_probe_cannot_pass_without_a_trained_observation(monkeypatch, replies):
    with pytest.raises(AssertionError):
        run_probe(monkeypatch, replies)


def test_race_probe_rejects_an_inconsistent_signal_among_successful_scans(monkeypatch):
    replies = [
        (200, {"symbols": {"JFM_BAYES_BACKEND_OK": {}, "BAYES_SPAM": {}}}),
        (200, {"symbols": {"JFM_BAYES_BACKEND_OK": {}}}),
    ]
    with pytest.raises(AssertionError):
        run_probe(monkeypatch, replies)


def test_race_probe_counts_a_transient_transport_fault_but_requires_recovery(monkeypatch, caplog):
    with caplog.at_level("INFO"):
        run_probe(
            monkeypatch, [ConnectionResetError(), (200, {"symbols": {"JFM_BAYES_BACKEND_OK": {}, "BAYES_SPAM": {}}})]
        )
    check.assertIn("transport=ConnectionResetError", caplog.text)
    check.assertIn("signal=1 bayes=1", caplog.text)


def dns_query(name="pass.example.test"):
    return struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + dns_fixture.encode_name(name) + struct.pack("!HH", 1, 1)


def test_dns_responder_ignores_every_truncated_question_and_still_answers(tmp_path):
    zone = tmp_path / "zone.json"
    zone.write_text(json.dumps({"servfail": [], "records": {"pass.example.test": {"A": ["192.0.2.1"]}}}))
    query = dns_query()
    for length in range(len(query)):
        check.assertEqual(dns_fixture.answer(query[:length], zone), b"", length)
    response = dns_fixture.answer(query, zone)
    check.assertEqual(struct.unpack("!H", response[6:8])[0], 1)
    check.assertEqual(response[-4:], b"\xc0\x00\x02\x01")
    malformed = query[:12] + b"\xc0\x0c" + query[-4:]
    check.assertEqual(dns_fixture.answer(malformed, zone), b"")


def test_dns_readiness_waits_for_an_actual_response(monkeypatch):
    client = Mock()
    client.recvfrom.side_effect = [TimeoutError(), (dns_query()[:2] + b"\x85\x80" + b"\0" * 8, ("127.0.0.1", 53))]
    factory = Mock()
    factory.return_value.__enter__ = Mock(return_value=client)
    factory.return_value.__exit__ = Mock(return_value=False)
    monkeypatch.setattr(dns_fixture.socket, "socket", factory)
    dns_fixture.wait_ready()
    check.assertEqual(client.sendto.call_count, 2)


def test_projection_database_is_readable_but_not_executable(tmp_path, monkeypatch):
    monkeypatch.setattr(native_smtp, "PROJECTION", tmp_path)
    native_smtp.projection()
    check.assertEqual((tmp_path / "fixture").stat().st_mode & 0o777, 0o755)
    check.assertEqual((tmp_path / "fixture" / "policy.sqlite").stat().st_mode & 0o777, 0o644)


@pytest.mark.parametrize(
    ("mode", "handler", "arguments"),
    [
        ("outage", "unavailable", ()),
        ("train", "train", ()),
        ("learn-spam", "correct", ("/learnspam", "tenant2")),
        ("learn-ham", "correct", ("/learnham", "tenant2")),
        ("classes", "classes", ("tenant2",)),
    ],
)
def test_filter_dispatch_preserves_class_and_tenant_arguments(monkeypatch, mode, handler, arguments):
    called = Mock()
    monkeypatch.setattr(native_filter, handler, called)
    native_filter.main([mode, "tenant2"])
    called.assert_called_once_with(*arguments)


@pytest.mark.parametrize(
    "runner", ["filter_core/run-smtp-scan.sh", "filter_core/run-native-filter.sh", "mail_core/run-native-delivery.sh"]
)
def test_native_gate_rejects_unbudgeted_runs_before_using_docker(runner, monkeypatch):
    monkeypatch.delenv("JFM_RUN_LIMITED", raising=False)
    result = subprocess.run(  # noqa: S603 Only fixed repository runners from the parametrized allowlist.
        ["/usr/bin/bash", str(ROOT / "tests" / runner), "unused-image"],
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    check.assertEqual(result.returncode, 1)
    check.assertIn("tools/run-limited.sh", result.stderr)


@pytest.mark.parametrize(("train_result", "race_result", "expected"), [(0, 0, 0), (1, 0, 1), (0, 1, 1)])
def test_smtp_race_block_propagates_failures_without_waiting_for_the_daemon(train_result, race_result, expected):
    source = (ROOT / "tests/filter_core/run-smtp-scan.sh").read_text()
    block = source.split("\nrunuser -u jfm-filter -- python3 -B /tmp/native_filter.py train", 1)[1].split("\nBASH", 1)[
        0
    ]
    script = f"""
set -u -o pipefail
failed=0
runuser() {{
    if [[ "$*" == *' train'* ]]; then return {train_result}; fi
    return {race_result}
}}
sleep() {{ :; }}
ctl() {{ :; }}
/bin/sleep 60 &
daemon_pid=$!
trap 'kill "$daemon_pid" 2>/dev/null || true; wait "$daemon_pid" 2>/dev/null || true' EXIT
runuser -u jfm-filter -- python3 -B /tmp/native_filter.py train{block}
"""
    process = subprocess.Popen(
        ["/usr/bin/bash"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True
    )
    try:
        output, errors = process.communicate(script.encode(), timeout=5)
        check.assertEqual(process.returncode, expected, (output, errors))
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=5)
