#!/usr/bin/env python3
#
# tests/management/test_dns.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Native observation input, subprocess ownership and bounded result contracts."""

import ipaddress
import json
import subprocess
import sys
import threading
from unittest import TestCase
from unittest.mock import Mock

import pytest

from app.manager import dns, spf, tls_probe
from app.manager.access import SYSTEM
from app.manager.database import close_store, open_store
from app.manager.dns_monitor import DnsMonitor, additional, evaluate
from app.manager.store import AliasCommand, DomainCommand, MailboxCommand, SettingsChange, smtp_addresses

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


@pytest.fixture
def monitored(tmp_path):
    store = open_store(tmp_path / "management.sqlite").acting(SYSTEM)
    store.create_tenant("one", "One")
    store.add_domain(DomainCommand("one", "domain", "example.test", 0, "request"))
    yield store
    close_store(store)


def checks(state="wrong", reason="mx_missing"):
    return [
        {"kind": "mx", "selector": "", "state": state, "reason": reason, "found": [], "expected": "mail.example.test"}
    ]


def extra_observations(domain="example.test", host="mail.example.test", address="8.8.8.8"):

    return (
        dns.Observation("mx", domain, "observed", (dns.MxRecord(host, 10),)),
        dns.Observation("txt", domain, "observed", ("v=spf1 -all",)),
        dns.Observation("txt", "_dmarc." + domain, "observed", ("v=DMARC1; p=reject",)),
        dns.Observation("txt", host, "observed", ("v=spf1 -all",)),
        dns.Observation("a", host, "observed", (address,)),
        dns.Observation("aaaa", host, "missing", reason="nodata"),
        dns.Observation("ptr", ipaddress.ip_address(address).reverse_pointer, "observed", (host,)),
    )


def test_extended_native_protocol_retains_order_families_and_reverse_identity(native):
    observed = extra_observations()
    reply = {
        "protocol": 1,
        "domain": "example.test",
        "queries": [
            {
                "kind": row.kind,
                "name": row.name,
                "records": [
                    {"name": value.name, "priority": value.priority} if isinstance(value, dns.MxRecord) else value
                    for value in row.records
                ],
                "error": "requested record is not found" if row.state == "missing" else "",
            }
            for row in observed
        ],
    }
    native(f"print({json.dumps(json.dumps(reply))})")
    check.assertEqual(dns.observe("example.test", (), "mail.example.test", ("8.8.8.8",)), observed)


@pytest.mark.parametrize("addresses", [("fe80::1%eth0",), ("8.8.8.8", "8.8.8.8"), ("10.0.0.1",)])
def test_extended_dns_refuses_untrusted_address_inputs_before_launch(native, addresses):
    processes, _ = native("raise RuntimeError('must not run')")
    with pytest.raises(ValueError):
        dns.observe("example.test", (), "mail.example.test", addresses)
    check.assertEqual(processes, [])


@pytest.mark.parametrize(
    "disposition,state",
    [
        ("pass", "correct"),
        ("fail", "wrong"),
        ("softfail", "wrong"),
        ("neutral", "wrong"),
        ("none", "wrong"),
        ("permerror", "wrong"),
        ("temperror", "unknown"),
    ],
)
def test_spf_native_representation_has_exact_identity_and_error_contract(monkeypatch, disposition, state):
    monkeypatch.setattr(spf.os, "geteuid", lambda: dns.MANAGER_UID)
    rows = [
        {
            "address": "8.8.8.8",
            "sender": sender,
            "helo": "mail.example.test",
            "policy": policy,
            "disposition": disposition,
        }
        for sender, policy in (("postmaster@example.test", "example.test"), ("", "mail.example.test"))
    ]
    monkeypatch.setattr(
        "app.manager.spf.native_exchange",
        lambda *_args, **_kwargs: json.dumps({"protocol": 1, "queries": rows}).encode(),
    )
    observed = extra_observations()
    result = spf.observe("example.test", "mail.example.test", ("8.8.8.8",), (observed[1], observed[3]))
    check.assertEqual(result["state"], state)
    check.assertEqual(result["found"], rows)
    check.assertEqual(result["expected"]["scope"], "representative_postmaster_and_null_envelope")


def test_spf_multiple_records_never_invoke_native_first_record_choice(monkeypatch):
    monkeypatch.setattr(spf.os, "geteuid", lambda: dns.MANAGER_UID)

    def forbidden(*_args, **_kwargs):
        pytest.fail("Ambiguous policy reached native evaluator")

    monkeypatch.setattr("app.manager.spf.native_exchange", forbidden)
    ambiguous = dns.Observation("txt", "example.test", "observed", ("v=spf1 +all", "v=spf1 -all"))
    host = dns.Observation("txt", "mail.example.test", "observed", ("v=spf1 -all",))
    result = spf.observe("example.test", "mail.example.test", ("8.8.8.8",), (ambiguous, host))
    check.assertEqual((result["state"], result["reason"]), ("wrong", "multiple_spf_records"))


@pytest.mark.parametrize("fault", ["incomplete", "identity", "unhashable", "unknown", "malformed"])
def test_invalid_native_spf_batch_is_unknown(monkeypatch, fault):
    monkeypatch.setattr(spf.os, "geteuid", lambda: dns.MANAGER_UID)
    rows = [
        {"address": "8.8.8.8", "sender": sender, "helo": "mail.example.test", "policy": policy, "disposition": "pass"}
        for sender, policy in (("postmaster@example.test", "example.test"), ("", "mail.example.test"))
    ]
    if fault == "incomplete":
        rows.pop()
    elif fault == "identity":
        rows[0]["policy"] = "foreign.test"
    elif fault == "unhashable":
        rows[0]["disposition"] = []
    elif fault == "unknown":
        rows[0]["disposition"] = "unrecognized"
    data = b"invalid" if fault == "malformed" else json.dumps({"protocol": 1, "queries": rows}).encode()
    monkeypatch.setattr("app.manager.spf.native_exchange", lambda *_args, **_kwargs: data)
    observed = extra_observations()
    result = spf.observe("example.test", "mail.example.test", ("8.8.8.8",), (observed[1], observed[3]))
    check.assertEqual(result["state"], "unknown")


@pytest.mark.parametrize("family,value", [("a", "2606:4700:4700::1111"), ("aaaa", "8.8.8.8")])
def test_extended_native_address_family_mismatch_invalidates_batch(native, family, value):
    observed = extra_observations()
    reply = {
        "protocol": 1,
        "domain": "example.test",
        "queries": [
            {
                "kind": row.kind,
                "name": row.name,
                "records": [
                    {"name": value.name, "priority": value.priority} if isinstance(value, dns.MxRecord) else value
                    for value in row.records
                ],
                "error": "requested record is not found" if row.state == "missing" else "",
            }
            for row in observed
        ],
    }
    for row in reply["queries"]:
        if row["kind"] == family:
            row.update(records=[value], error="")
    native(f"print({json.dumps(json.dumps(reply))})")
    check.assertTrue(
        all(row.state == "unknown" for row in dns.observe("example.test", (), "mail.example.test", ("8.8.8.8",)))
    )


@pytest.mark.parametrize(
    "record,state",
    [
        ("v=DMARC1; p=reject", "correct"),
        ("v=DMARC1; p=invalid", "wrong"),
        ("v=DMARC1; p=none; p=reject", "wrong"),
        ("v=DMARC1; p=none; pct=101", "wrong"),
        ("v=DMARC1; p=none; rua=mailto:reports@example.test", "correct"),
        ("v=DMARC1; p=none; rua=invalid", "wrong"),
        ("v=DMARC1; p=none; fo=invalid", "wrong"),
        ("v=DMARC1; p=none; aspf=invalid", "wrong"),
        ("v = DMARC1; p = none", "correct"),
        ("v\t=\tDMARC1; p=reject; ri=4294967295", "correct"),
        ("v=DMARC1; p=none; ri=4294967296", "wrong"),
        ("v=DMARC1; rua=mailto:reports@example.test; p=reject", "wrong"),
        ("v=DMARC1;; p=none", "wrong"),
        ("v=DMARC1; p=none; rua=mailto:local..@example.test", "wrong"),
        ("v=DMARC1; p=none; rua=mailto:reports%ZZ@example.test", "wrong"),
        ("v=DMARC1; p=none; rua=mailto:reports@example.test!18446744073709551616", "wrong"),
        ("v=DMARC1; p=none; rua=mailto:reports@example.test!18446744073709551615m", "correct"),
        ("v=DMARC1; p=none; rua=mailto:reports%2Btag@example.test!50m", "correct"),
        ("v=DMARC1; p=none; rua=mailto:%22not%40me%22@example.test", "correct"),
        ("v=DMARC1; p=none; rua=mailto:reports%0D%0A@example.test", "wrong"),
        ("v=DMARC1; p=reject; rua=\x01mailto:reports@example.test", "wrong"),
        ("v=DMARC1; p=reject; rua=mailto:reports@example.test\x7f", "wrong"),
        ("v=DMARC1; p=reject; rua=\x0bmailto:reports@example.test", "wrong"),
    ],
)
def test_additional_checks_match_declared_addresses_and_strict_domain_dmarc(monkeypatch, record, state):
    monkeypatch.setattr("app.manager.dns_monitor.spf.observe", lambda *_args: checks("unknown")[0] | {"kind": "spf"})
    observed = list(extra_observations())
    observed[2] = dns.Observation("txt", "_dmarc.example.test", "observed", (record,))
    result = additional(tuple(observed), {"host_name": "mail.example.test"}, ("8.8.8.8",))
    check.assertEqual([row["state"] for row in result], [state, "correct", "unknown", "correct", "unknown"])


@pytest.mark.parametrize(
    "records",
    [
        ("v=DMARC1; p=none", "v = DMARC1; p=reject"),
        ("v=DMARC1; rua=mailto:reports@example.test; p=reject",),
        ("v=DMARC1; p=none; ri=4294967296",),
        ("v=DMARC1; p=none; rua=mailto:reports%ZZ@example.test",),
        ("v=DMARC1; p=none; rua=mailto:local..@example.test",),
        ("v=DMARC1; p=none; rua=mailto:reports@example.test!18446744073709551616",),
        ("v=DMARC1; p=reject; rua=\x01mailto:reports@example.test",),
        ("v=DMARC1; p=reject; rua=\x0bmailto:reports@example.test",),
    ],
)
def test_invalid_dmarc_cannot_clear_latched_alarm(monitored, monkeypatch, records):
    monkeypatch.setattr("app.manager.dns_monitor.spf.observe", lambda *_args: checks("unknown")[0] | {"kind": "spf"})
    initial = {
        "kind": "dmarc",
        "selector": "",
        "state": "wrong",
        "reason": "dmarc_missing_or_invalid",
        "found": [],
        "expected": None,
    }
    monitored.finish_dns_check(monitored.lease_dns_check(100), [initial], "one", 101)
    monitored.request_dns_check("domain")
    observed = list(extra_observations())
    observed[2] = dns.Observation("txt", "_dmarc.example.test", "observed", records)
    result = additional(tuple(observed), {"host_name": "mail.example.test"}, ("8.8.8.8",))[0]
    check.assertEqual(result["state"], "wrong")
    monitored.finish_dns_check(monitored.lease_dns_check(102), [result], "two", 103)
    published = next(row for row in monitored.dns_monitor_view("domain")["checks"] if row["kind"] == "dmarc")
    check.assertIsNotNone(published["alarm"])
    check.assertEqual(
        monitored.connection.execute("SELECT count(*) FROM audit WHERE kind='dns.finding_cleared'").fetchone()[0], 0
    )


def test_domain_add_schedules_without_monitoring_configuration_outbox(monitored):
    lease = monitored.lease_dns_check(100)
    check.assertEqual(lease["source"]["name"], "example.test")
    check.assertIsNone(monitored.lease_dns_check(100))
    check.assertEqual(monitored.connection.execute("SELECT count(*) FROM outbox_jobs").fetchone()[0], 1)
    check.assertEqual(monitored.dns_monitor_view("domain")["state"], "unknown")


@pytest.mark.parametrize(
    "addresses",
    [
        ["127.0.0.1"],
        ["::1"],
        ["10.0.0.1"],
        ["fc00::1"],
        ["0" + ".0" * 3],
        ["::"],
        ["224.0.0.1"],
        ["ff02::1"],
        ["192.0.2.1"],
        ["2001:db8::1"],
        ["8.8.8.8/32"],
        ["mail.example.test"],
        ["8.8.8.8:25"],
        ["fe80::1%eth0"],
        ["8.8.8.8", "8.8.8.8"],
        ["2606:4700:4700::1111", "2606:4700:4700:0:0:0:0:1111"],
        [False],
        "8.8.8.8",
        [f"8.8.8.{value}" for value in range(1, 10)],
    ],
)
def test_public_smtp_addresses_refuse_nonpublic_or_ambiguous_input(addresses):
    with pytest.raises(ValueError):
        smtp_addresses(addresses)


def test_public_smtp_address_limit_accepts_eight_canonical_global_values():
    values = [f"8.8.8.{number}" for number in range(1, 9)]
    check.assertEqual(smtp_addresses(list(reversed(values))), values)
    check.assertEqual(smtp_addresses([]), [])


def test_smtp_setting_revokes_all_leases_without_outbox_or_alarm_loss(monitored):
    monitored.add_domain(DomainCommand("one", "other", "other.example.test", 1, "other"))
    first = monitored.lease_dns_check(100)
    monitored.finish_dns_check(first, checks(), "one", 101)
    monitored.request_dns_check(first["domain_id"])
    lease = monitored.lease_dns_check(102)
    woke = []
    monitored.on_commit = lambda: woke.append(True)
    jobs = monitored.connection.execute("SELECT count(*) FROM outbox_jobs").fetchone()
    result = monitored.set_smtp_sending_addresses(["2606:4700:4700:0:0:0:0:1111", "8.8.8.8"], 0, "smtp")
    check.assertEqual(monitored.mail_settings()["smtp_sending_addresses"], '["8.8.8.8", "2606:4700:4700::1111"]')
    check.assertEqual(monitored.connection.execute("SELECT count(*) FROM outbox_jobs").fetchone(), jobs)
    check.assertEqual(
        monitored.connection.execute("SELECT due_at, lease_token FROM dns_monitor_jobs").fetchall(),
        [(0, None), (0, None)],
    )
    check.assertEqual(monitored.finish_dns_check(lease, checks("correct", "matches"), "old", 103), [])
    view = monitored.dns_monitor_view(first["domain_id"])
    check.assertEqual(view["checks"][0]["state"], "unknown")
    check.assertIsNotNone(view["checks"][0]["alarm"])
    new = monitored.lease_dns_check(104)
    check.assertEqual(new["source"]["smtp_sending_addresses"], ["8.8.8.8", "2606:4700:4700::1111"])
    check.assertEqual(monitored.set_smtp_sending_addresses(["8.8.8.8", "2606:4700:4700::1111"], 0, "smtp"), result)
    check.assertEqual(woke, [True])


def test_other_setting_change_and_same_addresses_do_not_invalidate_monitor(monitored):
    monitored.set_smtp_sending_addresses(["8.8.8.8"], 0, "smtp")
    monitored.finish_dns_check(monitored.lease_dns_check(100), checks("correct", "matches"), "one", 101)
    monitored.change_settings(SettingsChange("settings.session_lifetime", {"session_days": 2}, 1, "session"))
    monitored.set_smtp_sending_addresses(["8.8.8.8"], 2, "same")
    view = monitored.dns_monitor_view("domain")
    check.assertEqual((view["checks"][0]["state"], view["due_at"]), ("correct", 101 + 86400))


def test_monitor_coalesces_followup_and_rejects_expired_owner(monitored):
    lease = monitored.lease_dns_check(100, 5)
    monitored.request_dns_check("domain")
    monitored.request_dns_check("domain")
    check.assertEqual(monitored.connection.execute("SELECT requested FROM dns_monitor_jobs").fetchone()[0], 2)
    replacement = monitored.lease_dns_check(106)
    check.assertEqual(monitored.finish_dns_check(lease, checks(), "old", 106), [])
    check.assertEqual(monitored.dns_monitor_view("domain")["checks"][0]["state"], "unknown")
    monitored.finish_dns_check(replacement, checks(), "new", 107)
    check.assertEqual(monitored.dns_monitor_view("domain")["state"], "wrong")


def test_unknown_backoff_does_not_clear_alarm(monitored):
    lease = monitored.lease_dns_check(100)
    check.assertEqual(len(monitored.finish_dns_check(lease, checks(), "one", 101)), 1)
    check.assertEqual(monitored.dns_monitor_view("domain")["due_at"], 101 + 86400)
    monitored.request_dns_check("domain")
    lease = monitored.lease_dns_check(102)
    monitored.finish_dns_check(lease, checks("unknown", "servfail"), "two", 103)
    view = monitored.dns_monitor_view("domain")
    check.assertEqual((view["state"], view["due_at"]), ("unknown", 163))
    check.assertIsNotNone(view["checks"][0]["alarm"])
    lease = monitored.lease_dns_check(163)
    check.assertEqual(len(monitored.finish_dns_check(lease, checks("correct", "matches"), "three", 164)), 1)
    check.assertIsNone(monitored.dns_monitor_view("domain")["checks"][0]["alarm"])
    check.assertEqual(
        monitored.connection.execute("SELECT count(*) FROM audit WHERE kind LIKE 'dns.finding%'").fetchone()[0], 2
    )


def test_monitor_schedule_and_failures_survive_store_restart(tmp_path):
    path = tmp_path / "restart.sqlite"
    store = open_store(path).acting(SYSTEM)
    try:
        store.create_tenant("one", "One")
        store.add_domain(DomainCommand("one", "domain", "example.test", 0, "request"))
        store.finish_dns_check(store.lease_dns_check(100), checks("unknown", "servfail"), "one", 101)
    finally:
        close_store(store)
    store = open_store(path).acting(SYSTEM)
    try:
        check.assertIsNone(store.lease_dns_check(160))
        lease = store.lease_dns_check(161)
        store.finish_dns_check(lease, checks("unknown", "servfail"), "two", 162)
        check.assertEqual(store.dns_monitor_view("domain")["due_at"], 282)
    finally:
        close_store(store)


@pytest.mark.parametrize("changed", ["name", "signing_selector"])
def test_changed_local_input_discards_result_and_keeps_prior_alarm(monitored, changed):
    lease = monitored.lease_dns_check(100)
    monitored.finish_dns_check(lease, checks(), "one", 101)
    monitored.request_dns_check("domain")
    lease = monitored.lease_dns_check(102)
    with monitored.transaction() as connection:
        if changed == "name":
            connection.execute("UPDATE domains SET name = 'changed.example.test' WHERE id = 'domain'")
        else:
            connection.execute("UPDATE domains SET signing_selector = 'changed' WHERE id = 'domain'")
    monitored.finish_dns_check(lease, checks("correct", "matches"), "two", 103)
    view = monitored.dns_monitor_view("domain")
    check.assertEqual(view["checks"][0]["state"], "unknown")
    check.assertTrue(view["checks"][0]["historical"])
    check.assertIsNotNone(view["checks"][0]["alarm"])


def test_key_change_revokes_inflight_publication_and_retains_alarm(monitored):
    monitored.finish_dns_check(monitored.lease_dns_check(100), checks(), "one", 101)
    monitored.request_dns_check("domain")
    lease = monitored.lease_dns_check(102)
    monitored.request_dns_check("domain", invalidate=True)
    check.assertEqual(monitored.finish_dns_check(lease, checks("correct", "matches"), "old", 103), [])
    view = monitored.dns_monitor_view("domain")
    check.assertEqual(view["checks"][0]["state"], "unknown")
    check.assertIsNotNone(view["checks"][0]["alarm"])
    check.assertIsNotNone(monitored.lease_dns_check(104))


@pytest.mark.parametrize("target,state", [("mail.example.test", "correct"), (".", "wrong"), ("other.test", "wrong")])
@pytest.mark.parametrize(
    "record,key_state",
    [
        ("v=DKIM1; p=cHVibGlj", "correct"),
        ("v=DKIM1; p=cHVibGlj; p=cHVibGlj", "wrong"),
        ("v=DKIM1; p=cHVibGlj; t=y", "wrong"),
        ("v=DKIM1; p=cHVibGlj; h=", "wrong"),
        ("v=DKIM1; p=cHVibGlj; s=", "wrong"),
        ("v=DKIM1; p=cHVibGlj; h= \t; s=email", "wrong"),
        ("v=DKIM1; p=cHVibGlj; h=sha256; s=\r\n \t", "wrong"),
        ("v=DKIM1; p=cHVibGlj; h= sha1 \t: \r\n sha256 ; s=other :\r\n\temail", "correct"),
        ("v=DKIM1; p=cHVibGlj; s= \t* : other-service", "correct"),
        ("v=DKIM1; p=cHVibGlj; h=\r\n sha256\r\n \t; s=\r\n email\r\n \t", "correct"),
        ("v=DKIM1; p=cHVibGlj; h=sha256:", "wrong"),
        ("v=DKIM1; p=cHVibGlj; h=sha256:sha_1", "wrong"),
        ("v=DKIM1; p=cHVibGlj; s=email::other", "wrong"),
        ("v=DKIM1; p=cHVibGlj; s=email:\n other", "wrong"),
        ("v=DKIM1; p=cHVibGlj; h=sha256:\r\nother", "wrong"),
        ("v=DKIM1; p=cHVibGlj; s=email : other-", "wrong"),
    ],
)
def test_mx_and_dkim_evaluation_never_promotes_unimplemented_checks(target, state, record, key_state):
    key = "cHVibGlj"
    observations = (
        dns.Observation("mx", "example.test", "observed", (dns.MxRecord(target, 0),)),
        dns.Observation("txt", "example.test", "observed", ("v=spf1 -all",)),
        dns.Observation("txt", "s._domainkey.example.test", "observed", (record,)),
    )
    result = evaluate(observations, {"host_name": "mail.example.test", "keys": [{"selector": "s", "public_key": key}]})
    check.assertEqual([row["state"] for row in result], [state, "unknown", "unknown", key_state])


@pytest.mark.parametrize("restriction", ["h=", "s=", "h=sha256:", "s=email::other"])
def test_unusable_dkim_restrictions_do_not_clear_latched_alarm(monitored, restriction):
    inputs = {"host_name": "mail.example.test", "keys": [{"selector": "s", "public_key": "cHVibGlj"}]}

    def result(record):
        return evaluate(
            (
                dns.Observation("mx", "example.test", "observed", (dns.MxRecord("mail.example.test", 10),)),
                dns.Observation("txt", "example.test", "observed", ("v=spf1 -all",)),
                dns.Observation("txt", "s._domainkey.example.test", "observed", (record,)),
            ),
            inputs,
        )

    monitored.finish_dns_check(monitored.lease_dns_check(100), result("v=DKIM1; p=b3RoZXI="), "one", 101)
    monitored.request_dns_check("domain")
    transitions = monitored.finish_dns_check(
        monitored.lease_dns_check(102),
        result(f"v=DKIM1; p=cHVibGlj; {restriction}"),
        "two",
        103,
    )
    published = next(row for row in monitored.dns_monitor_view("domain")["checks"] if row["kind"] == "dkim")
    check.assertEqual(published["state"], "wrong")
    check.assertIsNotNone(published["alarm"])
    check.assertEqual(transitions, [])
    check.assertEqual(
        monitored.connection.execute("SELECT count(*) FROM audit WHERE kind = 'dns.finding_cleared'").fetchone()[0], 0
    )


@pytest.mark.parametrize("mutation", ["mailbox", "alias"])
@pytest.mark.parametrize("inflight", [False, True])
def test_unrelated_domain_content_preserves_completed_and_inflight_dns(monitored, mutation, inflight):
    if mutation == "alias":
        monitored.add_mailbox(MailboxCommand("one", "box", "domain", "user", 0, False, 1, "box"))
    monitored.finish_dns_check(monitored.lease_dns_check(100), checks("correct", "matches"), "one", 101)
    lease = None
    if inflight:
        monitored.request_dns_check("domain")
        lease = monitored.lease_dns_check(102)
    if mutation == "mailbox":
        monitored.add_mailbox(MailboxCommand("one", "box", "domain", "user", 0, False, 1, "box"))
    else:
        monitored.add_alias(AliasCommand("one", "alias", "domain", "team", ("user@example.test",), 2, "alias"))
    published = monitored.dns_monitor_view("domain")["checks"][0]
    check.assertEqual(published["state"], "correct")
    check.assertFalse(published["historical"])
    if lease is not None:
        monitored.finish_dns_check(lease, checks("correct", "matches"), "two", 103)
    view = monitored.dns_monitor_view("domain")
    check.assertEqual(view["checks"][0]["state"], "correct")
    check.assertFalse(view["checks"][0]["historical"])
    check.assertEqual(view["due_at"], (103 if inflight else 101) + 86400)


def test_monitor_joins_owned_attempt_before_releasing_store(monitored, monkeypatch):
    entered, release = threading.Event(), threading.Event()
    monkeypatch.setattr("app.manager.dns_monitor.replace", lambda broker, **_kwargs: broker)
    monkeypatch.setattr("app.manager.dns_monitor.snapshot", lambda *_args: None)

    def observe(*_args):
        check.assertTrue(monitored.lock.acquire(blocking=False))
        monitored.lock.release()
        entered.set()
        check.assertTrue(release.wait(3))
        return (dns.Observation("mx", "example.test", "unknown"), dns.Observation("txt", "example.test", "unknown"))

    monitor = DnsMonitor(monitored, Mock(), lambda: 100, observe)
    monitor.start()
    check.assertTrue(entered.wait(3))
    stopping = threading.Thread(target=monitor.stop)
    stopping.start()
    try:
        check.assertTrue(stopping.is_alive())
    finally:
        release.set()
        stopping.join(3)
    check.assertFalse(monitor.alive)


@pytest.mark.parametrize("state", ["correct", "wrong", "unknown"])
def test_monitor_publishes_served_certificate_and_keeps_alarm_on_unknown(monitored, monkeypatch, state):
    monkeypatch.setattr("app.manager.dns_monitor.replace", lambda broker, **_kwargs: broker)
    inputs = {"host_name": "mail.example.test", "revision": 1, "keys": []}
    monkeypatch.setattr("app.manager.dns_monitor.snapshot", lambda *_args: inputs)
    certificate = {
        "kind": "certificate",
        "selector": "",
        "state": "wrong",
        "reason": "local_wrong",
        "found": [],
        "expected": "mail.example.test",
    }
    monitored.finish_dns_check(monitored.lease_dns_check(100), [certificate], "one", 101)
    monitored.request_dns_check("domain")
    certificate = certificate | {"state": state, "reason": f"local_{state}"}
    monkeypatch.setattr("app.manager.dns_monitor.tls_probe.observe", lambda _host, _revision: certificate)

    def observe(*_args):
        return extra_observations()

    monitor = DnsMonitor(monitored, Mock(), lambda: 102, observe)
    monitor.cycle()
    published = next(row for row in monitored.dns_monitor_view("domain")["checks"] if row["kind"] == "certificate")
    check.assertEqual(published["state"], state)
    check.assertEqual(published["alarm"] is None, state == "correct")


def test_setup_change_during_certificate_probe_discards_stale_success(monitored, monkeypatch):
    monkeypatch.setattr("app.manager.dns_monitor.replace", lambda broker, **_kwargs: broker)
    snapshots = iter(
        [
            {"host_name": "mail.example.test", "revision": 1, "keys": []},
            {"host_name": "changed.example.test", "revision": 2, "keys": []},
        ]
    )
    monkeypatch.setattr("app.manager.dns_monitor.snapshot", lambda *_args: next(snapshots))
    monkeypatch.setattr(
        "app.manager.dns_monitor.tls_probe.observe",
        lambda *_args: {
            "kind": "certificate",
            "selector": "",
            "state": "correct",
            "reason": "local_correct",
            "found": [],
            "expected": None,
        },
    )

    def observe(*_args):
        return extra_observations()

    DnsMonitor(monitored, Mock(), lambda: 100, observe).cycle()
    check.assertEqual(monitored.connection.execute("SELECT count(*) FROM dns_monitor_results").fetchone()[0], 0)


@pytest.mark.parametrize("fault", ["expired", "san", "timestamp", "reason_type"])
def test_contradictory_tls_evidence_cannot_clear_certificate_alarm(monitored, monkeypatch, fault):
    monkeypatch.setattr("app.manager.dns_monitor.replace", lambda broker, **_kwargs: broker)
    monkeypatch.setattr(tls_probe.os, "geteuid", lambda: tls_probe.MANAGER_UID)
    monkeypatch.setattr(tls_probe.time, "time", lambda: 1700000000)
    inputs = {"host_name": "mail.example.test", "revision": 1, "keys": []}
    monkeypatch.setattr("app.manager.dns_monitor.snapshot", lambda *_args: inputs)
    certificate = {
        "kind": "certificate",
        "selector": "",
        "state": "wrong",
        "reason": "local_wrong",
        "found": [],
        "expected": "mail.example.test",
    }
    monitored.finish_dns_check(monitored.lease_dns_check(100), [certificate], "one", 101)
    monitored.request_dns_check("domain")
    endpoints = [
        {
            "port": port,
            "state": "correct",
            "reason": "local_valid",
            "sha256": "a" * 64,
            "names": ["mail.example.test"],
            "not_before": 1699000000,
            "not_after": 1710000000,
            "observed_at": 1700000000,
            "verified_chain_count": 2,
            "served_chain_count": 1,
        }
        for port in tls_probe.PORTS
    ]
    field, value = {
        "expired": ("not_after", 1699999999),
        "san": ("names", ["other.example.test"]),
        "timestamp": ("observed_at", 1700000001),
        "reason_type": ("reason", {}),
    }[fault]
    endpoints[0][field] = value
    body = json.dumps({"protocol": 1, "hostname": "mail.example.test", "revision": 1, "endpoints": endpoints}).encode()
    monkeypatch.setattr("app.manager.tls_probe._exchange", lambda *_args: body)

    def observe(*_args):
        return extra_observations()

    DnsMonitor(monitored, Mock(), lambda: 102, observe).cycle()
    result = next(row for row in monitored.dns_monitor_view("domain")["checks"] if row["kind"] == "certificate")
    check.assertEqual(result["state"], "unknown")
    check.assertIsNotNone(result["alarm"])
