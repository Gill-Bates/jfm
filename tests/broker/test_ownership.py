#!/usr/bin/env python3
#
# tests/broker/test_ownership.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Permanent root-owned installation claim, including crash and hostile-path boundaries."""

import os
import time
from concurrent.futures import ThreadPoolExecutor
from unittest import TestCase

import pytest

from app.broker import ownership
from app.broker.dispatch import Dispatcher
from app.broker.errors import BrokerError, Code, Status
from app.broker.ownership import Ownership, RepairRefusedError, initialize, repair
from app.broker.protocol import Operation, Request
from app.manager.access import SYSTEM
from app.manager.broker import BrokerClient, BrokerRequestError, BrokerUnavailableError
from app.manager.database import close_store, open_store
from app.manager.outbox import build_dispatcher
from app.manager.planner import Planner
from app.manager.store import DomainCommand

check = TestCase()


@pytest.fixture
def owner(tmp_path):
    root = tmp_path / "volume"
    initialize(root)
    return Ownership(root / "broker" / "ownership")


def test_bootstrap_issues_only_on_an_empty_volume_and_never_retains_token_after_claim(owner):
    token = (owner.directory / "issued-token").read_text()
    key = "claim-request"
    check.assertEqual(owner.consume(token, key), {"claim": "claimed"})
    check.assertFalse((owner.directory / "issued-token").exists())
    check.assertEqual(Ownership(owner.directory).consume(token, key), {"claim": "claimed"})
    initialize(owner.directory.parent.parent)
    check.assertEqual(owner.observe(), {"claim": "claimed", "available": True})
    with pytest.raises(BrokerError):
        owner.issue()
    check.assertNotIn(token, (owner.directory / "state.json").read_text())
    check.assertEqual((owner.directory / "verifier-key").stat().st_mode & 0o777, 0o600)


def test_wrong_expired_and_replayed_credentials_do_not_change_ownership(owner):
    token = owner.issue(now=100)
    for bad in ("", "wrong", "A" * 43):
        with pytest.raises(BrokerError) as error:
            owner.consume(bad, "request", now=101)
        check.assertEqual(error.value.code, Code.CLAIM_REFUSED)
    with pytest.raises(BrokerError):
        owner.consume(token, "request", now=3700)
    check.assertFalse((owner.directory / "issued-token").exists())
    token = owner.issue(now=3701)
    owner.consume(token, "winner", now=3702)
    with pytest.raises(BrokerError):
        owner.consume(token, "another-request", now=3703)


def test_two_racing_claimants_have_exactly_one_winner(owner):
    token = owner.issue(now=100)

    def claim(key):
        try:
            return owner.consume(token, key, now=101)
        except BrokerError:
            return None

    with ThreadPoolExecutor(max_workers=2) as workers:
        results = list(workers.map(claim, ("one", "two")))
    check.assertEqual(results.count({"claim": "claimed"}), 1)


@pytest.mark.parametrize("fault", ["missing-state", "bad-state", "missing-key", "public-key", "symlink-state"])
def test_missing_or_corrupt_ownership_never_reopens_installation(owner, fault):
    state = owner.directory / "state.json"
    key = owner.directory / "verifier-key"
    if fault == "missing-state":
        state.unlink()
    elif fault == "bad-state":
        state.write_text('{"claim":"unclaimed","verifier":true}')
    elif fault == "missing-key":
        key.unlink()
    elif fault == "public-key":
        key.chmod(0o644)
    else:
        state.unlink()
        state.symlink_to(key)
    initialize(owner.directory.parent.parent)
    check.assertEqual(owner.observe(), {"claim": "claimed", "available": False})
    with pytest.raises((BrokerError, OSError)):
        owner.issue()


def test_nonempty_volume_does_not_receive_a_new_claim(tmp_path):
    (tmp_path / "manager").mkdir()
    initialize(tmp_path)
    check.assertFalse((tmp_path / "broker").exists())


def test_real_broker_consumes_claim_without_token_in_journal(broker):
    root = broker.config.state_dir / "ownership"
    temporary = root.parent / "fixture-volume"
    initialize(temporary)
    (temporary / "broker" / "ownership").rename(root)
    token = (root / "issued-token").read_text()
    client = BrokerClient(broker.config.socket_path, expected_uid=os.getuid())
    reply = client.consume_claim(token, "owner-request")
    check.assertEqual(reply.status, Status.SUCCEEDED)
    check.assertLessEqual({"claim": "claimed", "available": True}.items(), client.ownership().result.items())
    broker.restart()
    check.assertEqual(client.consume_claim(token, "owner-request").status, Status.SUCCEEDED)
    check.assertEqual(client.consume_claim(token, "wrong-request").error_code, Code.CLAIM_REFUSED)
    for file in broker.config.state_dir.rglob("*.json"):
        check.assertNotIn(token, file.read_text())
    foreign = Dispatcher(broker.config)
    foreign.start()
    reply = foreign.handle(broker.config.cert_uid, Request("r", Operation.CLAIM_CONSUME, 1000, {"token": token}, "x"))
    check.assertEqual(reply.error.code, Code.FORBIDDEN_CALLER)


def test_client_does_not_send_to_an_untrusted_peer(broker):
    client = BrokerClient(broker.config.socket_path, expected_uid=os.getuid() + 1)
    with pytest.raises(BrokerUnavailableError):
        client.ownership()


def test_real_broker_generation_and_manager_outbox_complete_the_same_revision(broker, tmp_path):
    volume = tmp_path / "ownership-volume"
    initialize(volume)
    (volume / "broker" / "ownership").rename(broker.config.state_dir / "ownership")
    owner = Ownership(broker.config.state_dir / "ownership")
    client = BrokerClient(broker.config.socket_path, expected_uid=os.getuid())
    client.consume_claim((owner.directory / "issued-token").read_text(), "first-owner")
    store = open_store(tmp_path / "management.sqlite").acting(SYSTEM)
    try:
        store.create_tenant("one", "One")
        operation = store.add_domain(DomainCommand("one", "domain", "example.test", 0, "domain-request"))
        versions = {"dovecot": "test", "kumomta": "test", "rspamd": "test"}
        planner = Planner(store, versions, lambda: 100, staging=broker.staging)
        dispatcher = build_dispatcher(client, planner)
        completed = dispatcher.run_once()
        check.assertEqual(completed.operation_id, operation.operation_id)
        check.assertIsNone(dispatcher.run_once())
        broker.restart()
        check.assertEqual(client.observe_generation("kumomta").result["desired_revision"], operation.revision)
    finally:
        close_store(store)


def test_insecure_claim_directory_never_issues_or_consumes(owner):
    token = owner.issue()
    owner.directory.chmod(0o755)
    check.assertEqual(owner.observe(), {"claim": "claimed", "available": False})
    with pytest.raises(BrokerError):
        owner.consume(token, "request")


def test_bootstrap_rejects_a_linked_volume_without_touching_target(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    link = tmp_path / "volume"
    link.symlink_to(target)
    with pytest.raises(BrokerError):
        initialize(link)
    check.assertEqual(list(target.iterdir()), [])


def test_bootstrap_accepts_only_an_empty_staging_mountpoint(tmp_path):
    volume = tmp_path / "volume"
    volume.mkdir()
    (volume / "staging").mkdir()
    initialize(volume)
    check.assertEqual(Ownership(volume / "broker" / "ownership").observe()["claim"], "unclaimed")
    populated = tmp_path / "populated"
    (populated / "staging").mkdir(parents=True)
    (populated / "staging" / "preserved").write_text("existing data")
    initialize(populated)
    check.assertFalse((populated / "broker").exists())


@pytest.mark.parametrize("stop", ["verifier-key", "state.json", "claim", "issued-token"])
def test_partial_bootstrap_fails_closed_until_the_operator_acts(tmp_path, monkeypatch, stop):
    volume = tmp_path / "volume"
    writer = "write_new" if stop in ("verifier-key", "state.json") else "write_atomic"
    name = "state.json" if stop == "claim" else stop
    real = getattr(ownership, writer)

    def crash(path, *args):
        if path.name == name:
            raise OSError
        real(path, *args)

    with monkeypatch.context() as injected:
        injected.setattr(ownership, writer, crash)
        with pytest.raises(OSError):
            initialize(volume)
    initialize(volume)
    owner = Ownership(volume / "broker" / "ownership")
    check.assertFalse((owner.directory / "issued-token").exists())
    if stop in ("verifier-key", "state.json"):
        check.assertEqual(owner.observe(), {"claim": "claimed", "available": False})
        token = repair(volume)
    else:
        token = owner.issue()
    check.assertEqual(owner.consume(token, "request"), {"claim": "claimed"})


def snapshot(directory):
    return {path.name: (path.lstat().st_mode, path.read_bytes()) for path in directory.iterdir() if path.name != "lock"}


def test_repair_refuses_intact_state(owner):
    before = snapshot(owner.directory)
    with pytest.raises(RepairRefusedError):
        repair(owner.directory.parent.parent)
    check.assertEqual(snapshot(owner.directory), before)


@pytest.mark.parametrize("fault", ["group-writable", "hard-link", "read-error"])
def test_repair_never_judges_an_unreadable_claimed_state(owner, monkeypatch, fault):
    owner.consume(owner.issue(), "request")
    state = owner.directory / "state.json"
    if fault == "group-writable":
        state.chmod(0o664)
    elif fault == "hard-link":
        os.link(state, owner.directory / "second-link")
    else:

        def fail(*_args):
            raise OSError

        monkeypatch.setattr(ownership, "read_file", fail)
    before = snapshot(owner.directory)
    with pytest.raises(RepairRefusedError):
        repair(owner.directory.parent.parent)
    check.assertEqual(snapshot(owner.directory), before)


@pytest.mark.parametrize("fault", ["missing-key", "public-key", "damaged-record"])
def test_repair_restores_a_damaged_claimed_installation_as_claimed(owner, fault):
    token = owner.issue()
    owner.consume(token, "request")
    key = owner.directory / "verifier-key"
    if fault == "missing-key":
        key.unlink()
    elif fault == "public-key":
        key.chmod(0o644)
    else:
        (owner.directory / "state.json").write_text('{"claim":"claimed"}')
    check.assertIsNone(repair(owner.directory.parent.parent))
    check.assertEqual(owner.observe(), {"claim": "claimed", "available": True})
    with pytest.raises(BrokerError):
        owner.consume(token, "request")
    with pytest.raises(BrokerError):
        owner.issue()
    check.assertFalse((owner.directory / "issued-token").exists())


@pytest.mark.parametrize("fault", ["missing", "damaged"])
def test_expiry_removes_a_token_without_usable_state(owner, fault):
    state = owner.directory / "state.json"
    if fault == "missing":
        state.unlink()
    else:
        state.write_text("{")
    owner.expire()
    check.assertFalse((owner.directory / "issued-token").exists())


def test_expiry_keeps_the_token_on_a_read_error_and_warns_once(owner, monkeypatch, caplog):
    def fail(*_args):
        raise OSError

    for expected in (1, 2):
        with monkeypatch.context() as injected:
            injected.setattr(ownership, "read_file", fail)
            owner.expire()
            owner.expire()
        check.assertEqual(caplog.text.count("claim_expiry_failed"), expected)
        check.assertTrue((owner.directory / "issued-token").exists())
        owner.expire()


def test_locally_invalid_request_is_not_reported_as_an_uncertain_exchange(tmp_path):
    client = BrokerClient(tmp_path / "absent.sock")
    with pytest.raises(BrokerRequestError):
        client.consume_claim("malformed", "request")


def test_interrupted_consumption_is_uncertain_and_resolved_by_replay(owner, monkeypatch):
    token = owner.issue()

    def fail(_path):
        raise OSError

    with monkeypatch.context() as injected:
        injected.setattr("app.broker.fsutil.fsync_dir", fail)
        with pytest.raises(BrokerError) as error:
            owner.consume(token, "request")
    check.assertEqual(error.value.status, Status.UNCERTAIN)
    check.assertEqual(owner.consume(token, "request"), {"claim": "claimed"})
    check.assertFalse((owner.directory / "issued-token").exists())


def test_running_broker_removes_an_expired_token_without_a_caller(broker, monkeypatch):
    initialize(broker.config.state_dir.parent / "expiry-volume")
    root = broker.config.state_dir / "ownership"
    (broker.config.state_dir.parent / "expiry-volume" / "broker" / "ownership").rename(root)
    Ownership(root).issue(now=0)
    (root / ".issued-token.tmp").write_text("leftover")
    monkeypatch.setattr("app.broker.server.EXPIRY_INTERVAL", 0.0)
    broker.restart()
    deadline = time.monotonic() + 5
    while any(root.glob("*issued-token*")) and time.monotonic() < deadline:
        time.sleep(0.02)
    check.assertEqual(list(root.glob("*issued-token*")), [])


def test_replay_of_a_consumed_claim_ends_with_the_original_validity(owner):
    token = owner.issue(now=100)
    owner.consume(token, "request", now=101)
    check.assertEqual(owner.consume(token, "request", now=3699), {"claim": "claimed"})
    with pytest.raises(BrokerError):
        owner.consume(token, "request", now=3700)
    with owner.locked() as directory:
        check.assertEqual(owner.read_state(directory)["claim"], "claimed")
