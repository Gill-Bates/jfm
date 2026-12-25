#!/usr/bin/env python3
#
# tests/broker/test_dkim.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""dkim.generate, dkim.observe, dkim.retire and deletion with real keys from openssl."""

import base64
import json
import logging
import os
import stat
import subprocess
import threading
import uuid

import pytest
from conftest import check

from app.broker import dkim
from app.broker.journal import Journal
from app.manager.broker import BrokerClient

DAY = 86400
START = 1_800_000_000


class Killed(BaseException):
    """Stands for a killed broker: no handler of the broker catches it."""


@pytest.fixture
def killable(monkeypatch):
    """A simulated kill ends the handler thread; every other thread exception is still reported."""
    report = threading.excepthook

    def hook(args):
        if args.exc_type is not Killed:
            report(args)

    monkeypatch.setattr(threading, "excepthook", hook)


@pytest.fixture
def clock(monkeypatch):
    now = [START, 0]
    monkeypatch.setattr(dkim, "_now", lambda: now[0])
    # Running time follows the fixture only through age(), never through a jump of the wall clock.
    monkeypatch.setattr(dkim, "_monotonic", lambda: now[1])
    return now


def generate(broker, selector="s1", domain="example.test", key=None):
    return broker.call("dkim.generate", {"domain": domain, "selector": selector}, key)


def retire(broker, selector="s1", domain="example.test", key=None):
    return broker.call("dkim.retire", {"domain": domain, "selector": selector}, key)


def observe(broker, **params):
    return broker.call("dkim.observe", params)["result"]


def states(broker):
    return {entry["selector"]: entry["state"] for entry in observe(broker)["keys"]}


def error_of(reply):
    return reply["status"], reply["error"]["code"]


def private_path(broker, selector="s1", domain="example.test"):
    return broker.config.dkim_root / domain / selector / "private.key"


def install_signing(broker, selector, generation=1):
    entry = {"tenant_id": "t1", "domain": "example.test", "selector": selector}
    settings = {"signing": [entry] if selector else [], "add_header_score": 5, "reject_score": 15}
    params = broker.stage("rspamd", generation, {"settings.json": settings})
    check.assertEqual(broker.call("generation.install", params)["status"], "succeeded")


def age(broker, clock, days):
    """One sweep per day, as a running broker does."""
    for _ in range(days):
        clock[0] += DAY
        clock[1] += DAY
        broker.server.dispatcher.sweep_keys()


def test_reply_and_files_hold_the_private_key_only_in_the_key_file(broker, caplog):
    caplog.set_level(logging.DEBUG)
    result = generate(broker)["result"]
    check.assertEqual(set(result), {"domain", "selector", "key_type", "public_key"})
    path = private_path(broker)
    private = path.read_bytes()
    derived = subprocess.run(
        ["/usr/bin/openssl", "pkey", "-pubout", "-outform", "DER"], input=private, capture_output=True, check=True
    ).stdout
    check.assertEqual(base64.b64decode(result["public_key"]), derived)
    # SubjectPublicKeyInfo of a 2048 bit RSA key.
    check.assertEqual(len(derived), 294)
    modes = [stat.S_IMODE(p.stat().st_mode) for p in (path, path.parent, path.parent.parent, broker.config.dkim_root)]
    check.assertEqual(modes, [0o640, 0o750, 0o750, 0o750])
    body = private.splitlines()[5].decode()
    elsewhere = [p for p in broker.config.state_dir.rglob("*") if p.is_file()] + [path.with_name("record.json")]
    for other in elsewhere:
        check.assertNotIn(body, other.read_text())
    check.assertNotIn(body, json.dumps([result, observe(broker)]) + caplog.text)


def test_replay_returns_the_same_key_and_no_request_overwrites_it(broker):
    key = uuid.uuid4().hex
    first = generate(broker, key=key)["result"]
    private = private_path(broker).read_bytes()
    broker.restart()
    check.assertEqual(generate(broker, key=key)["result"], first)
    check.assertEqual(error_of(generate(broker)), ("rejected", "generation_conflict"))
    check.assertEqual(error_of(generate(broker, "s2", key=key)), ("rejected", "idempotency_conflict"))
    check.assertEqual(private_path(broker).read_bytes(), private)


@pytest.mark.usefixtures("killable")
@pytest.mark.parametrize(
    ("target", "completed"),
    [("write_new", False), ("Path.rename", False), ("fsync_dir", True), ("journal", True)],
)
def test_crash_between_the_steps_of_generate(broker, monkeypatch, target, completed):
    """A kill before the rename leaves no key; after it, recovery finds the key of that request."""
    dispatcher = broker.server.dispatcher
    dispatcher.sweep_keys()
    key = uuid.uuid4().hex
    real_fsync = dkim.fsync_dir

    def kill(*_args, **_kwargs):
        raise Killed

    def kill_after_publish(path):
        if (broker.config.dkim_root / "example.test" / "s1").exists():
            raise Killed
        real_fsync(path)

    with monkeypatch.context() as patch:
        if target == "Path.rename":
            patch.setattr("pathlib.Path.rename", kill)
        elif target == "journal":
            patch.setattr(Journal, "save", kill_once(Journal.save))
        else:
            patch.setattr(dkim, target, kill if target == "write_new" else kill_after_publish)
        check.assertEqual(generate(broker, key=key), {})
    broker.restart()
    check.assertEqual(states(broker), {"s1": "active"} if completed else {})
    check.assertEqual(list(broker.config.dkim_root.rglob(".tmp-*")), [])
    replay = generate(broker, key=key)
    if completed:
        check.assertEqual(replay["result"]["public_key"], observe(broker)["keys"][0]["public_key"])
    else:
        check.assertEqual(replay["error"]["code"], "outcome_unknown")
        check.assertEqual(generate(broker)["status"], "succeeded")


def kill_once(save):
    """Let the intent be stored and kill the broker when the outcome is."""
    calls = []

    def patched(*args):
        calls.append(args)
        if len(calls) > 1:
            raise Killed
        save(*args)

    return patched


def test_selector_limit_counts_retired_keys_and_total_limit_applies(broker, monkeypatch):
    for number in range(4):
        check.assertEqual(generate(broker, f"s{number}")["status"], "succeeded")
    retire(broker, "s0")
    check.assertEqual(error_of(generate(broker, "s4")), ("rejected", "validation_failed"))
    monkeypatch.setattr(dkim, "MAX_KEYS", 4)
    check.assertEqual(error_of(generate(broker, domain="other.test")), ("rejected", "validation_failed"))


def test_observe_pages_by_whole_domains(broker, monkeypatch):
    for domain in ("a.test", "b.test", "c.test"):
        generate(broker, "s1", domain)
        generate(broker, "s2", domain)
    monkeypatch.setattr(dkim, "PAGE_KEYS", 4)
    first = observe(broker)
    expected = ["a.test"] * 2 + ["b.test"] * 2
    check.assertEqual(([e["domain"] for e in first["keys"]], first["next"]), (expected, "b.test"))
    second = observe(broker, after=first["next"])
    check.assertEqual(([e["domain"] for e in second["keys"]], second["next"]), (["c.test"] * 2, None))


def test_a_referenced_key_is_neither_retired_nor_deleted(broker, clock):
    generate(broker)
    install_signing(broker, "s1")
    check.assertEqual(error_of(retire(broker)), ("rejected", "dependency_required"))
    install_signing(broker, None, 2)
    check.assertEqual(error_of(retire(broker)), ("rejected", "dependency_required"))
    install_signing(broker, None, 3)
    broker.restart()
    check.assertEqual(error_of(retire(broker)), ("rejected", "dependency_required"))
    install_signing(broker, None, 4)
    check.assertEqual(retire(broker)["result"]["state"], "retired")
    # A later generation must not resume signing with the retired key.
    settings = {
        "signing": [{"tenant_id": "t1", "domain": "example.test", "selector": "s1"}],
        "add_header_score": 5,
        "reject_score": 15,
    }
    params = broker.stage("rspamd", 5, {"settings.json": settings})
    check.assertEqual(error_of(broker.call("generation.install", params)), ("rejected", "validation_failed"))
    age(broker, clock, 40)
    check.assertEqual(states(broker), {})


def test_retirement_between_staging_and_activation_refuses_the_signing_generation(broker):
    generate(broker)
    settings = {
        "signing": [{"tenant_id": "t1", "domain": "example.test", "selector": "s1"}],
        "add_header_score": 5,
        "reject_score": 15,
    }
    params = broker.stage("rspamd", 1, {"settings.json": settings})
    check.assertEqual(retire(broker)["status"], "succeeded")
    check.assertEqual(error_of(broker.call("generation.install", params)), ("rejected", "validation_failed"))
    check.assertEqual(broker.call("generation.observe", {"engine": "rspamd"})["result"]["generation"], 0)


@pytest.mark.parametrize("damage", ["settings", "directory", "writable"])
def test_damaged_retained_generation_refuses_key_retirement(broker, damage):
    generate(broker)
    install_signing(broker, "s1")
    install_signing(broker, None, 2)
    retained = broker.config.projection_root / "rspamd/generations/1"
    if damage == "settings":
        (retained / "settings.json").write_bytes(b"{}")
    elif damage == "directory":
        retained.rename(retained.with_name("moved"))
        retained.symlink_to("moved")
    else:
        retained.chmod(0o770)
    check.assertEqual(retire(broker)["error"]["code"], "outcome_unknown")


def test_an_unconfirmed_next_generation_keeps_its_signing_key(broker):
    generate(broker)
    install_signing(broker, "s1")
    install_signing(broker, None, 2)
    generations = broker.config.projection_root / "rspamd/generations"
    # The next directory was published but its current-pointer switch was interrupted.
    (generations / "1").rename(generations / "3")
    check.assertEqual(error_of(retire(broker)), ("rejected", "dependency_required"))


def test_an_interrupted_first_generation_keeps_its_signing_key(broker):
    generate(broker)
    install_signing(broker, "s1")
    (broker.config.projection_root / "rspamd/current").unlink()
    check.assertEqual(error_of(retire(broker)), ("rejected", "dependency_required"))


def test_unreadable_active_generation_refuses_retire_and_postpones_deletion(broker, clock):
    generate(broker, "s1")
    generate(broker, "s2")
    retire(broker, "s2")
    install_signing(broker, None)
    (broker.config.projection_root / "rspamd/generations/1/settings.json").write_bytes(b"{}")
    check.assertEqual(retire(broker, "s1")["error"]["code"], "outcome_unknown")
    age(broker, clock, 40)
    check.assertEqual(states(broker), {"s1": "active", "s2": "retired"})


def test_deletion_waits_for_the_retention_period_and_frees_the_name(broker, clock):
    generate(broker)
    generate(broker, "s2")
    key = uuid.uuid4().hex
    first = retire(broker, key=key)["result"]
    check.assertEqual(first["retired_at"], "2027-01-15T08:00:00Z")
    age(broker, clock, 29)
    broker.restart()
    check.assertEqual(retire(broker, key=key)["result"], first)
    check.assertEqual(retire(broker)["result"], first)
    check.assertEqual(error_of(generate(broker)), ("rejected", "generation_conflict"))
    age(broker, clock, 1)
    check.assertEqual(states(broker), {"s2": "active"})
    check.assertFalse(private_path(broker).parent.exists())
    check.assertEqual(generate(broker)["status"], "succeeded")


@pytest.mark.parametrize("jump", [-400 * DAY, 400 * DAY])
def test_a_clock_jump_shortens_nothing(broker, clock, jump):
    generate(broker)
    retire(broker)
    clock[0] += jump
    broker.server.dispatcher.sweep_keys()
    broker.restart()
    clock[0] = START + 400 * DAY
    age(broker, clock, 29)
    check.assertEqual(states(broker), {"s1": "retired"})
    age(broker, clock, 2)
    check.assertEqual(states(broker), {})


@pytest.mark.usefixtures("killable")
def test_a_kill_while_a_domain_directory_is_made_blocks_nothing(broker, monkeypatch):
    broker.server.dispatcher.sweep_keys()

    def half_made(path, *_args):
        path.mkdir(mode=0o700)
        raise Killed

    with monkeypatch.context() as patch:
        patch.setattr(dkim, "make_dir", half_made)
        check.assertEqual(generate(broker), {})
    check.assertEqual(observe(broker), {"keys": [], "unreadable": [], "next": None})
    broker.restart()
    check.assertEqual(generate(broker, domain="other.test")["status"], "succeeded")
    check.assertEqual(generate(broker)["status"], "succeeded")


def test_a_damaged_domain_and_an_unreadable_generation_block_only_themselves(broker, clock):
    generate(broker, domain="bad.test")
    generate(broker)
    generate(broker, "s2")
    retire(broker, "s2")
    install_signing(broker, None)
    private_path(broker, domain="bad.test").chmod(0o644)
    check.assertEqual(observe(broker)["unreadable"], ["bad.test"])
    check.assertEqual(states(broker), {"s1": "active", "s2": "retired"})
    check.assertEqual(generate(broker, "s3")["status"], "succeeded")
    settings = broker.config.projection_root / "rspamd/generations/1/settings.json"
    settings.write_bytes(b"{}")
    leftover = broker.config.dkim_root / "example.test" / ".deleted-s9"
    leftover.mkdir()
    age(broker, clock, 31)
    check.assertEqual((leftover.exists(), states(broker)["s2"]), (False, "retired"))


@pytest.mark.parametrize(
    "content",
    [
        '["public_key","request","retired_at","waited"]',
        '{"public_key":1,"request":"","retired_at":null,"waited":0}',
        '{"public_key":"","request":"","retired_at":"x","waited":0}',
        "5",
        "[" * 3000,
    ],
)
def test_a_malformed_record_is_refused_and_the_broker_keeps_serving(broker, content):
    generate(broker)
    private_path(broker).with_name("record.json").write_text(content)
    broker.server.dispatcher.sweep_keys()
    check.assertEqual(error_of(retire(broker)), ("failed", "internal_error"))
    check.assertEqual(observe(broker)["unreadable"], ["example.test"])


@pytest.mark.parametrize("content", ["[]", '{"files": []}', '{"files": {}}'])
def test_a_malformed_active_generation_refuses_retire(broker, content):
    generate(broker)
    install_signing(broker, None)
    (broker.config.projection_root / "rspamd/generations/1/installed.json").write_text(content)
    check.assertEqual(retire(broker)["error"]["code"], "outcome_unknown")


def test_the_periodic_sweep_runs_off_the_accept_thread_and_cannot_end_it(broker, monkeypatch):
    swept = threading.Event()

    def failing(_self):
        swept.set()
        raise AttributeError

    monkeypatch.setattr(dkim.DkimKeys, "sweep", failing)
    monkeypatch.setattr("app.broker.server.SWEEP_INTERVAL", 0.01)
    broker.restart()
    check.assertTrue(swept.wait(5))
    check.assertEqual(broker.call("dkim.observe", {})["status"], "succeeded")


@pytest.mark.usefixtures("killable")
def test_crash_between_the_steps_of_retire_and_delete(broker, clock, monkeypatch):
    generate(broker)
    key = uuid.uuid4().hex

    def kill(*_args, **_kwargs):
        raise Killed

    with monkeypatch.context() as patch:
        patch.setattr(dkim, "write_atomic", kill)
        check.assertEqual(retire(broker, key=key), {})
    broker.restart()
    check.assertEqual(states(broker), {"s1": "active"})
    check.assertEqual(retire(broker, key=key)["error"]["code"], "outcome_unknown")
    check.assertEqual(retire(broker)["status"], "succeeded")
    age(broker, clock, 29)
    with monkeypatch.context() as patch:
        patch.setattr("shutil.rmtree", kill)
        clock[0] += DAY
        clock[1] += DAY
        with pytest.raises(Killed):
            broker.server.dispatcher.sweep_keys()
    broker.restart()
    check.assertEqual(observe(broker), {"keys": [], "unreadable": [], "next": None})
    check.assertEqual(list(broker.config.dkim_root.rglob("private.key")), [])


def _link_key(broker):
    path = private_path(broker)
    path.rename(path.with_name("moved"))
    path.symlink_to("moved")


@pytest.mark.parametrize(
    "damage",
    [
        _link_key,
        lambda broker: private_path(broker).with_name("foreign").write_text(""),
        lambda broker: private_path(broker).chmod(0o644),
        lambda broker: os.link(private_path(broker), private_path(broker).with_name("copy")),
        lambda broker: broker.config.dkim_root.chmod(0o755),
        lambda broker: (broker.config.dkim_root / "not a domain").mkdir(),
        lambda broker: private_path(broker).with_name("record.json").write_text("{}"),
    ],
)
def test_unexpected_content_is_refused_and_not_repaired(broker, damage):
    generate(broker)
    damage(broker)
    before = sorted((str(p), p.lstat().st_mode) for p in broker.config.dkim_root.rglob("*"))
    for reply in (retire(broker), generate(broker, "s9")):
        check.assertEqual(error_of(reply), ("failed", "internal_error"))
    reply = broker.call("dkim.observe", {})
    if reply["status"] == "succeeded":
        check.assertEqual((reply["result"]["keys"], reply["result"]["unreadable"]), ([], ["example.test"]))
    else:
        check.assertEqual(error_of(reply), ("failed", "internal_error"))
    broker.restart()
    check.assertEqual(sorted((str(p), p.lstat().st_mode) for p in broker.config.dkim_root.rglob("*")), before)


def test_a_linked_domain_is_reported_and_not_followed(broker):
    generate(broker)
    elsewhere = broker.config.dkim_root.parent / "elsewhere"
    elsewhere.mkdir(mode=0o750)
    (broker.config.dkim_root / "other.test").symlink_to(elsewhere)
    check.assertEqual(error_of(generate(broker, domain="other.test")), ("failed", "internal_error"))
    check.assertEqual(observe(broker)["unreadable"], ["other.test"])
    check.assertEqual(list(elsewhere.iterdir()), [])
    check.assertEqual(generate(broker, "s2")["status"], "succeeded")


def test_foreign_owner_and_group_are_refused(broker, monkeypatch):
    generate(broker)
    broker.restart(dkim_gid=os.getgid() + 1)
    check.assertEqual(error_of(broker.call("dkim.observe", {})), ("failed", "internal_error"))
    broker.restart(dkim_gid=-1)
    real = os.geteuid()
    with monkeypatch.context() as patch:
        patch.setattr("app.broker.dkim.os.geteuid", lambda: real + 1)
        check.assertEqual(error_of(broker.call("dkim.observe", {})), ("failed", "internal_error"))


def test_openssl_failure_leaves_nothing(broker):
    broker.restart(openssl="/bin/false")
    check.assertEqual(error_of(generate(broker)), ("failed", "internal_error"))
    check.assertEqual(list(broker.config.dkim_root.iterdir()), [])


def test_only_the_manager_may_use_dkim_operations(broker):
    uid = broker.config.manager_uid
    broker.restart(manager_uid=uid + 7, cert_uid=uid)
    for reply in (generate(broker), retire(broker), broker.call("dkim.observe", {})):
        check.assertEqual(error_of(reply), ("rejected", "forbidden_caller"))


def test_manager_client_methods(broker):
    client = BrokerClient(broker.config.socket_path, expected_uid=os.getuid())
    check.assertEqual(client.generate_dkim("example.test", "s1", "k1").result["selector"], "s1")
    check.assertEqual(client.retire_dkim("example.test", "s1", "k2").result["state"], "retired")
    check.assertEqual(client.observe_dkim().result["keys"][0]["state"], "retired")
    check.assertEqual(client.observe_dkim("example.test").result["keys"], [])
