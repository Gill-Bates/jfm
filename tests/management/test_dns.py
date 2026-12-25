#!/usr/bin/env python3
#
# tests/management/test_dns.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Native observation input, subprocess ownership and bounded result contracts."""

import json
import subprocess
import sys
import threading
from unittest import TestCase

import pytest

from app.manager import dns

check = TestCase()


def response():
    return {
        "protocol": 1,
        "domain": "example.test",
        "queries": [
            {
                "kind": "mx",
                "name": "example.test",
                "records": [{"name": "mail.example.test.", "priority": 10}],
                "error": "",
            },
            {"kind": "txt", "name": "example.test", "records": ["v=spf1 -all", "other TXT"], "error": ""},
        ],
    }


@pytest.fixture
def native(monkeypatch):
    original = subprocess.Popen
    processes, commands = [], []
    monkeypatch.setattr(dns.os, "geteuid", lambda: dns.MANAGER_UID)

    def install(code):
        def launch(command, **kwargs):
            commands.append((command, kwargs.copy()))
            process = original([sys.executable, "-I", "-B", "-c", code], **kwargs)
            processes.append(process)
            return process

        monkeypatch.setattr(dns.subprocess, "Popen", launch)
        return processes, commands

    return install


@pytest.mark.parametrize(
    "name,priority,expected",
    [
        ("mail.example.test.", 10, "mail.example.test"),
        ("", 0, "."),
        (".", 0, "."),
        ("Mail.Example.TEST.", 10, "mail.example.test"),
        ("Mail.Example.TEST", 10, "mail.example.test"),
    ],
)
def test_native_records_and_fixed_invocation(native, name, priority, expected):
    reply = response()
    reply["queries"][0]["records"][0].update(name=name, priority=priority)
    code = "import json,sys; request=json.load(sys.stdin); assert request == "
    code += repr({"protocol": 1, "domain": "example.test", "selectors": []})
    processes, commands = native(code + f"; print({json.dumps(json.dumps(reply))})")
    found = dns.observe("example.test")
    check.assertEqual(found[0].records, (dns.MxRecord(expected, priority),))
    check.assertEqual(found[1].records, ("v=spf1 -all", "other TXT"))
    command, kwargs = commands[0]
    check.assertEqual(command[:3], ["/usr/bin/rspamadm", "lua", "-b"])
    check.assertEqual(command[-1], dns.SCRIPT)
    check.assertEqual(len(command), 4)
    check.assertNotIn("shell", kwargs)
    check.assertEqual(kwargs["cwd"], "/")
    check.assertEqual(set(kwargs["env"]), {"PATH", "LANG", "HOME"})
    check.assertEqual(processes[0].returncode, 0)


@pytest.mark.parametrize(
    "error,state,reason",
    [
        ("requested record is not found", "missing", "nodata"),
        ("no records with this name", "missing", "nxdomain"),
        ("server fail", "unknown", "servfail"),
        ("query refused", "unknown", "refused"),
        ("query timed out", "unknown", "timeout"),
        ("request not scheduled", "unknown", "not_scheduled"),
        ("unexpected native diagnostic", "unknown", "native_error"),
    ],
)
def test_native_errors_do_not_become_positive_or_missing(native, error, state, reason):
    reply = response()
    reply["queries"][1].update(records=[], error=error)
    native(f"print({json.dumps(json.dumps(reply))})")
    found = dns.observe("example.test")
    check.assertEqual((found[1].state, found[1].reason, found[1].records), (state, reason, ()))
    check.assertEqual(found[0].state, "observed")


@pytest.mark.parametrize(
    "domain,selectors",
    [
        ("--help", ()),
        ("Example.test", ()),
        ("example.test;code", ()),
        ("example.test", ("../key",)),
        ("example.test", ("a", "a")),
        ("example.test", tuple("abcde")),
        ("example.test", ["a"]),
    ],
)
def test_invalid_input_never_launches(native, domain, selectors):
    processes, _ = native("raise RuntimeError('must not run')")
    with pytest.raises(ValueError):
        dns.observe(domain, selectors)
    check.assertEqual(processes, [])


@pytest.mark.parametrize(
    "fault",
    [
        "incomplete",
        "identity",
        "empty",
        "bool_priority",
        "mixed_error",
        "extra",
        "record_count",
        "txt_size",
        "nul",
        "mx_invalid",
        "mx_empty_label",
        "mx_non_ascii",
    ],
)
def test_invalid_batch_is_entirely_unknown(native, fault):
    reply = response()
    if fault == "incomplete":
        reply["queries"].pop()
    elif fault == "identity":
        reply["queries"][1]["name"] = "foreign.test"
    elif fault == "empty":
        reply["queries"][1]["records"] = []
    elif fault == "bool_priority":
        reply["queries"][0]["records"][0]["priority"] = True
    elif fault == "mixed_error":
        reply["queries"][1]["error"] = "server fail"
    elif fault == "record_count":
        reply["queries"][1]["records"] = ["TXT"] * (dns.MAX_RECORDS + 1)
    elif fault == "txt_size":
        reply["queries"][1]["records"] = ["a" * (dns.MAX_TXT_BYTES + 1)]
    elif fault == "nul":
        reply["queries"][1]["records"] = ["v=spf1\0 -all"]
    elif fault == "mx_invalid":
        reply["queries"][0]["records"][0]["name"] = "mail.example.test;command"
    elif fault == "mx_empty_label":
        reply["queries"][0]["records"][0]["name"] = "mail..example.test."
    elif fault == "mx_non_ascii":
        reply["queries"][0]["records"][0]["name"] = "\u212a.example.test."
    else:
        reply["extra"] = True
    native(f"print({json.dumps(json.dumps(reply))})")
    check.assertTrue(
        all(row.state == "unknown" and row.reason == "invalid_response" for row in dns.observe("example.test"))
    )


@pytest.mark.parametrize("output", ["", "not JSON", '{"protocol":1,"protocol":1}', '{"x":NaN}'])
def test_malformed_output_is_unknown(native, output):
    native(f"print({json.dumps(output)})")
    check.assertTrue(all(row.reason == "invalid_response" for row in dns.observe("example.test")))


@pytest.mark.parametrize("stream,limit", [("stdout", dns.MAX_STDOUT), ("stderr", dns.MAX_STDERR)])
def test_output_overflow_stops_and_reaps_the_child(native, stream, limit):
    processes, _ = native(f"import os; os.write({1 if stream == 'stdout' else 2}, b'x' * {limit + 1})")
    check.assertTrue(all(row.reason == "output_limit" for row in dns.observe("example.test")))
    check.assertIsNotNone(processes[0].returncode)


def test_nonzero_exit_invalidates_even_a_complete_reply(native):
    native(f"import sys; print({json.dumps(json.dumps(response()))}); sys.exit(2)")
    check.assertTrue(all(row.reason == "process_failed" for row in dns.observe("example.test")))


def test_timeout_reaps_before_a_later_observation(native):
    # A real child that ignores TERM exercises escalation and reaping, not DNS or elapsed-time assertions.
    processes, _ = native("import signal; signal.signal(signal.SIGTERM, signal.SIG_IGN); signal.pause()")
    check.assertTrue(all(row.reason == "timeout" for row in dns.observe("example.test", timeout=0.1)))
    check.assertIsNotNone(processes[0].returncode)
    native(f"print({json.dumps(json.dumps(response()))})")
    check.assertEqual(dns.observe("example.test")[0].state, "observed")


def test_single_slot_rejects_parallel_observation_without_launch(native, monkeypatch):
    entered, release = threading.Event(), threading.Event()
    processes, _ = native(f"print({json.dumps(json.dumps(response()))})")
    original = dns.subprocess.Popen

    def launch(*args, **kwargs):
        entered.set()
        if not release.wait(2):
            message = "Test did not release launch"
            raise RuntimeError(message)
        return original(*args, **kwargs)

    monkeypatch.setattr(dns.subprocess, "Popen", launch)
    result = []
    thread = threading.Thread(target=lambda: result.extend(dns.observe("example.test")))
    thread.start()
    try:
        check.assertTrue(entered.wait(2))
        check.assertTrue(all(row.reason == "busy" for row in dns.observe("example.test")))
        check.assertEqual(processes, [])
    finally:
        release.set()
        thread.join(3)
    check.assertFalse(thread.is_alive())
    check.assertEqual(result[0].state, "observed")


def test_wrong_caller_never_launches(native, monkeypatch):
    processes, _ = native("raise RuntimeError('must not run')")
    monkeypatch.setattr(dns.os, "geteuid", lambda: 0)
    check.assertTrue(all(row.reason == "caller_not_allowed" for row in dns.observe("example.test")))
    check.assertEqual(processes, [])


def test_selected_dkim_queries_keep_identity_and_record_boundaries(native):
    reply = response()
    reply["queries"].append(
        {"kind": "txt", "name": "key._domainkey.example.test", "records": ["v=DKIM1; p=" + "A" * 300], "error": ""}
    )
    native(f"print({json.dumps(json.dumps(reply))})")
    found = dns.observe("example.test", ("key",))
    check.assertEqual(found[2].name, "key._domainkey.example.test")
    check.assertEqual(found[2].records, ("v=DKIM1; p=" + "A" * 300,))


@pytest.mark.parametrize("timeout", [0, -1, True, float("nan"), float("inf"), dns.MAX_TIMEOUT_SECONDS + 1])
def test_invalid_deadline_never_launches(native, timeout):
    processes, _ = native("raise RuntimeError('must not run')")
    with pytest.raises(ValueError):
        dns.observe("example.test", timeout=timeout)
    check.assertEqual(processes, [])


def test_failed_process_creation_is_unknown_and_releases_slot(native, monkeypatch):
    native(f"print({json.dumps(json.dumps(response()))})")
    original = dns.subprocess.Popen

    def unavailable(*_args, **_kwargs):
        raise FileNotFoundError

    monkeypatch.setattr(dns.subprocess, "Popen", unavailable)
    check.assertTrue(all(row.reason == "process_failed" for row in dns.observe("example.test")))
    monkeypatch.setattr(dns.subprocess, "Popen", original)
    check.assertEqual(dns.observe("example.test")[0].state, "observed")
