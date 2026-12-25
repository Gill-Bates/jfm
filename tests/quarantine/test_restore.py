#!/usr/bin/env python3
#
# tests/quarantine/test_restore.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

import io
import multiprocessing
import os
import signal
import sqlite3
from contextlib import contextmanager
from dataclasses import replace

import pytest

from app.quarantine.models import Code, State, StoreError
from app.quarantine.release_models import ClaimRequest, ObjectRef, Outcome, Query, ReleaseReceipt, ReleaseRequest
from app.quarantine.restore import AnomalyKind, RestoreRequest
from tests.quarantine.test_disposal import ACTIONS, POLICY, refuse
from tests.quarantine.test_store import DATA, check, command, fixture_store


def identity(root):
    connection = sqlite3.connect(root / "metadata.sqlite")
    try:
        return connection.execute("SELECT identity FROM store_state").fetchone()[0]
    finally:
        connection.close()


def test_restore_mode_fences_before_validation_and_invalidates_claims(tmp_path):
    with fixture_store(tmp_path, actions=ACTIONS) as (store, session, *_):
        result = store.ingest(session, command("first", "second"), io.BytesIO(DATA))
        ref = ObjectRef("tenant", result.object_id, "first")
        request = store.request_release(session, ReleaseRequest(ref, "request"))
        claim = store.claim_release(session, ClaimRequest(ref, request.request_id, "claim"))
    (tmp_path / "store.sock").unlink()
    request = RestoreRequest("restore", identity(tmp_path / "store"))
    with fixture_store(tmp_path, actions=ACTIONS, restore_mode=True) as (store, session, *_):
        for call in (
            lambda: store.get(session, ref),
            lambda: store.ingest(session, command(), io.BytesIO(DATA)),
            lambda: store.open_claimed_original(session, claim),
        ):
            with pytest.raises(StoreError) as error:
                call()
            check(error.value.code == Code.RECOVERY)
        report = store.validate_restore(session, request)
        check(report.generation == 1 and report.fenced_holds == len(result.members) and not report.anomalies)
        check(store.validate_restore(session, request) == report)
        check(store.get(session, ref).state == State.ERROR)
        with pytest.raises(StoreError):
            store.settle_release(session, ReleaseReceipt(claim, "late", Outcome.ACCEPTED, "accepted"))
        with pytest.raises(StoreError) as error:
            store.validate_restore(session, replace(request, key="different"))
        check(error.value.code == Code.CONFLICT)
        check((tmp_path / "store/objects" / ref.object_id / "original.eml").read_bytes() == DATA)


@pytest.mark.parametrize("anomaly", ["missing", "orphan"])
def test_restore_inventory_anomalies_remain_fenced_and_preserve_data(tmp_path, anomaly):
    with fixture_store(tmp_path) as (store, session, *_):
        result = store.ingest(session, command(), io.BytesIO(DATA))
    (tmp_path / "store.sock").unlink()
    directory = tmp_path / "store/objects" / result.object_id
    if anomaly == "missing":
        (directory / "original.eml").unlink()
    else:
        orphan = tmp_path / "store/objects/orphan"
        orphan.mkdir(mode=0o700)
        (orphan / "original.eml").write_bytes(DATA)
        (orphan / "original.eml").chmod(0o600)
    request = RestoreRequest("restore", identity(tmp_path / "store"))
    with fixture_store(tmp_path, restore_mode=True) as (store, session, *_):
        report = store.validate_restore(session, request)
        check(report.anomalies[0].kind == (AnomalyKind.MISSING if anomaly == "missing" else AnomalyKind.ORPHAN))
        check(store.validate_restore(session, request) == report)
        with pytest.raises(StoreError) as error:
            store.ingest(session, command(queue="other"), io.BytesIO(DATA))
        check(error.value.code == Code.RECOVERY)
    if anomaly == "orphan":
        check((orphan / "original.eml").read_bytes() == DATA)


@pytest.mark.parametrize("damage", ["digest", "manifest", "foreign_key", "schema"])
def test_restore_invalid_staging_is_rejected_before_database_modification(tmp_path, damage):
    with fixture_store(tmp_path) as (store, session, *_):
        result = store.ingest(session, command(), io.BytesIO(DATA))
    (tmp_path / "store.sock").unlink()
    root = tmp_path / "store"
    store_id = identity(root)
    if damage == "digest":
        (root / "objects" / result.object_id / "original.eml").write_bytes(b"x" * len(DATA))
    elif damage == "manifest":
        (root / "objects" / result.object_id / "manifest.json").write_bytes(b"{}")
    else:
        connection = sqlite3.connect(root / "metadata.sqlite")
        if damage == "schema":
            connection.execute("CREATE TABLE foreign_table(value TEXT)")
        else:
            connection.execute("PRAGMA foreign_keys=OFF")
            connection.execute("UPDATE holds SET object_id='missing'")
        connection.commit()
        connection.close()
    before = (root / "metadata.sqlite").read_bytes()
    with pytest.raises(StoreError), fixture_store(tmp_path, restore_mode=True) as (store, session, *_):
        store.validate_restore(session, RestoreRequest("restore", store_id))
    check((root / "metadata.sqlite").read_bytes() == before)


def test_restore_keeps_verified_disposal_and_terminal_tombstones(tmp_path):
    with fixture_store(tmp_path, actions=ACTIONS, terminal_policy=POLICY) as (store, session, *_):
        result = store.ingest(session, command(), io.BytesIO(DATA))
        ref = ObjectRef("tenant", result.object_id, "recipient")
        refuse(store, session, ref)
        store.dispose(session, ref)
    (tmp_path / "store.sock").unlink()
    with fixture_store(tmp_path, actions=ACTIONS, restore_mode=True) as (store, session, *_):
        report = store.validate_restore(session, RestoreRequest("restore", identity(tmp_path / "store")))
        check(not report.anomalies)
        check(store.get(session, ref).state == State.REFUSED)
        check(store.reconcile(session) == ())
        check(not (tmp_path / "store/objects" / ref.object_id / "original.eml").exists())


def test_old_metadata_cannot_resurrect_newer_disposal_marker(tmp_path):
    with fixture_store(tmp_path, actions=ACTIONS, terminal_policy=POLICY) as (store, session, *_):
        result = store.ingest(session, command(), io.BytesIO(DATA))
        ref = ObjectRef("tenant", result.object_id, "recipient")
        snapshot = sqlite3.connect(":memory:")
        source = sqlite3.connect(tmp_path / "store/metadata.sqlite")
        source.backup(snapshot)
        source.close()
        refuse(store, session, ref)
        store.dispose(session, ref)
    (tmp_path / "store.sock").unlink()
    destination = sqlite3.connect(tmp_path / "store/metadata.sqlite")
    snapshot.backup(destination)
    snapshot.close()
    destination.close()
    with fixture_store(tmp_path, actions=ACTIONS, restore_mode=True) as (store, session, *_):
        report = store.validate_restore(session, RestoreRequest("restore", identity(tmp_path / "store")))
        check(report.anomalies[0].kind == AnomalyKind.TERMINAL_MISMATCH)
        with pytest.raises(StoreError):
            store.get(session, ref)
        check(not (tmp_path / "store/objects" / ref.object_id / "original.eml").exists())


def killed_restore(tmp_path, request, before_checkpoint=False):
    with fixture_store(tmp_path, restore_mode=True) as (store, session, *_):
        original = store.database.checkpoint

        def checkpoint(connection):
            if not before_checkpoint:
                original(connection)
            if connection.execute("SELECT count(*) FROM restore_runs").fetchone()[0]:
                os.kill(os.getpid(), signal.SIGKILL)

        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(store.database, "checkpoint", checkpoint)
            store.validate_restore(session, request)


@pytest.mark.parametrize("before_checkpoint", [False, True])
def test_restore_commit_kill_idempotently_fences_once(tmp_path, before_checkpoint):
    with fixture_store(tmp_path, actions=ACTIONS) as (store, session, *_):
        result = store.ingest(session, command(), io.BytesIO(DATA))
        ref = ObjectRef("tenant", result.object_id, "recipient")
        release_request = store.request_release(session, ReleaseRequest(ref, "request"))
        claim = store.claim_release(session, ClaimRequest(ref, release_request.request_id, "claim"))
    (tmp_path / "store.sock").unlink()
    request = RestoreRequest("restore", identity(tmp_path / "store"))
    process = multiprocessing.get_context("fork").Process(
        target=killed_restore, args=(tmp_path, request, before_checkpoint)
    )
    process.start()
    try:
        process.join(5)
        check(not process.is_alive() and process.exitcode == -signal.SIGKILL)
    finally:
        if process.is_alive():
            process.kill()
            process.join(2)
    (tmp_path / "store.sock").unlink()
    with fixture_store(tmp_path, actions=ACTIONS, restore_mode=True) as (store, session, *_):
        report = store.validate_restore(session, request)
        check(report.generation == 1)
        check(store.validate_restore(session, request) == report)
        check(store.get(session, ObjectRef("tenant", result.object_id, "recipient")).state == State.ERROR)
        with pytest.raises(StoreError):
            store.settle_release(session, ReleaseReceipt(claim, "late", Outcome.ACCEPTED, "accepted"))


def test_restore_requires_trusted_mode_and_maintenance_authority(tmp_path):
    with fixture_store(tmp_path) as (store, session, *_):
        store.ingest(session, command(), io.BytesIO(DATA))
        request = RestoreRequest("restore", identity(tmp_path / "store"))
        with pytest.raises(StoreError) as error:
            store.validate_restore(session, request)
        check(error.value.code == Code.DENIED)
    (tmp_path / "store.sock").unlink()
    with fixture_store(tmp_path, actions=frozenset({"read"}), restore_mode=True) as (store, session, *_):
        with pytest.raises(StoreError) as error:
            store.validate_restore(session, request)
        check(error.value.code == Code.DENIED)


def test_restore_missing_inventory_fence_survives_normal_reopen(tmp_path):
    with fixture_store(tmp_path) as (store, session, *_):
        result = store.ingest(session, command(), io.BytesIO(DATA))
    (tmp_path / "store.sock").unlink()
    (tmp_path / "store/objects" / result.object_id / "original.eml").unlink()
    with fixture_store(tmp_path, restore_mode=True) as (store, session, *_):
        store.validate_restore(session, RestoreRequest("restore", identity(tmp_path / "store")))
    (tmp_path / "store.sock").unlink()
    with fixture_store(tmp_path) as (store, session, *_):
        with pytest.raises(StoreError) as error:
            store.ingest(session, command(queue="new"), io.BytesIO(DATA))
        check(error.value.code == Code.RECOVERY)


@pytest.mark.parametrize("hostile", ["fifo", "hardlink", "mode", "symlink"])
def test_restore_hostile_original_rejects_before_fence_commit(tmp_path, hostile):
    with fixture_store(tmp_path) as (store, session, *_):
        result = store.ingest(session, command(), io.BytesIO(DATA))
    (tmp_path / "store.sock").unlink()
    root = tmp_path / "store"
    request = RestoreRequest("restore", identity(root))
    path = root / "objects" / result.object_id / "original.eml"
    if hostile == "fifo":
        path.unlink()
        os.mkfifo(path, 0o600)
    elif hostile == "hardlink":
        os.link(path, tmp_path / "link")
    elif hostile == "mode":
        path.chmod(0o644)
    else:
        path.unlink()
        path.symlink_to(tmp_path / "external")
    before = (root / "metadata.sqlite").read_bytes()
    with pytest.raises((StoreError, OSError)), fixture_store(tmp_path, restore_mode=True) as (store, session, *_):
        store.validate_restore(session, request)
    check((root / "metadata.sqlite").read_bytes() == before)


def test_restore_wrong_expected_identity_does_not_commit_fence(tmp_path):
    with fixture_store(tmp_path) as (store, session, *_):
        store.ingest(session, command(), io.BytesIO(DATA))
    (tmp_path / "store.sock").unlink()
    root = tmp_path / "store"
    before = (root / "metadata.sqlite").read_bytes()
    with fixture_store(tmp_path, restore_mode=True) as (store, session, *_):
        with pytest.raises(StoreError) as error:
            store.validate_restore(session, RestoreRequest("restore", "foreign"))
        check(error.value.code == Code.CONFLICT)
    check((root / "metadata.sqlite").read_bytes() == before)


def test_restore_invalid_claim_digest_is_rejected_before_fence(tmp_path):
    with fixture_store(tmp_path, actions=ACTIONS) as (store, session, *_):
        result = store.ingest(session, command(), io.BytesIO(DATA))
        ref = ObjectRef("tenant", result.object_id, "recipient")
        request = store.request_release(session, ReleaseRequest(ref, "request"))
        store.claim_release(session, ClaimRequest(ref, request.request_id, "claim"))
    (tmp_path / "store.sock").unlink()
    root = tmp_path / "store"
    connection = sqlite3.connect(root / "metadata.sqlite")
    connection.execute("UPDATE release_attempts SET digest=?", ("0" * 64,))
    connection.commit()
    connection.close()
    before = (root / "metadata.sqlite").read_bytes()
    with pytest.raises(StoreError) as error, fixture_store(tmp_path, restore_mode=True) as fixture:
        store, session, *_ = fixture
        store.validate_restore(session, RestoreRequest("restore", identity(root)))
    check(error.value.code == Code.INTEGRITY)
    check((root / "metadata.sqlite").read_bytes() == before)


def test_restore_metadata_limit_refusal_preserves_generation_and_bytes(tmp_path, monkeypatch):
    with fixture_store(tmp_path) as (store, session, *_):
        result = store.ingest(session, command(), io.BytesIO(DATA))
    (tmp_path / "store.sock").unlink()
    root = tmp_path / "store"
    request = RestoreRequest("restore", identity(root))

    def full(*args, **kwargs):
        del args, kwargs
        raise StoreError(Code.LIMIT)

    with fixture_store(tmp_path, restore_mode=True) as (store, session, *_):
        with monkeypatch.context() as patch:
            patch.setattr(store.database, "capacity", full)
            with pytest.raises(StoreError) as error:
                store.validate_restore(session, request)
            check(error.value.code == Code.LIMIT)
        connection = sqlite3.connect(root / "metadata.sqlite")
        check(connection.execute("SELECT generation FROM store_state").fetchone()[0] == 0)
        check(connection.execute("SELECT count(*) FROM restore_runs").fetchone()[0] == 0)
        connection.close()
        check((root / "objects" / result.object_id / "original.eml").read_bytes() == DATA)
        check(store.validate_restore(session, request).generation == 1)


def test_verified_released_recipient_survives_restore_without_releasing_another(tmp_path):
    with fixture_store(tmp_path, actions=ACTIONS) as (store, session, *_):
        result = store.ingest(session, command("first", "second"), io.BytesIO(DATA))
        ref = ObjectRef("tenant", result.object_id, "first")
        request = store.request_release(session, ReleaseRequest(ref, "request"))
        claim = store.claim_release(session, ClaimRequest(ref, request.request_id, "claim"))
        store.settle_release(session, ReleaseReceipt(claim, "accepted", Outcome.ACCEPTED, "accepted"))
    (tmp_path / "store.sock").unlink()
    with fixture_store(tmp_path, actions=ACTIONS, restore_mode=True) as (store, session, *_):
        report = store.validate_restore(session, RestoreRequest("restore", identity(tmp_path / "store")))
        check(report.fenced_holds == 1 and not report.anomalies)
        check(store.get(session, ref).state == State.RELEASED)
        check(store.get(session, replace(ref, recipient="second")).state == State.ERROR)
        with pytest.raises(StoreError):
            store.settle_release(session, ReleaseReceipt(claim, "accepted", Outcome.ACCEPTED, "accepted"))
        check((tmp_path / "store/objects" / ref.object_id / "original.eml").read_bytes() == DATA)


def test_restore_truncated_initial_batch_is_rejected_without_promotion(tmp_path):
    with fixture_store(tmp_path) as (store, session, *_):
        result = store.ingest(session, command("first", "second"), io.BytesIO(DATA))
    (tmp_path / "store.sock").unlink()
    root = tmp_path / "store"
    connection = sqlite3.connect(root / "metadata.sqlite")
    connection.execute("UPDATE ingest_batches SET members=?", ('["first"]',))
    connection.execute("DELETE FROM batch_members WHERE recipient='second'")
    connection.commit()
    connection.close()
    before = (root / "metadata.sqlite").read_bytes()
    with pytest.raises(StoreError) as error, fixture_store(tmp_path, restore_mode=True) as fixture:
        store, session, *_ = fixture
        store.validate_restore(session, RestoreRequest("restore", identity(root)))
    check(error.value.code == Code.INTEGRITY)
    check((root / "metadata.sqlite").read_bytes() == before)
    check((root / "objects" / result.object_id / "original.eml").read_bytes() == DATA)


def test_restore_unexpected_sqlitex_trigger_rejected_before_any_mutation(tmp_path):
    with fixture_store(tmp_path, actions=ACTIONS) as (store, session, *_):
        result = store.ingest(session, command(), io.BytesIO(DATA))
        ref = ObjectRef("tenant", result.object_id, "recipient")
        request = store.request_release(session, ReleaseRequest(ref, "request"))
        store.claim_release(session, ClaimRequest(ref, request.request_id, "claim"))
    (tmp_path / "store.sock").unlink()
    root = tmp_path / "store"
    store_id = identity(root)
    connection = sqlite3.connect(root / "metadata.sqlite")
    connection.execute("""CREATE TRIGGER sqliteXrestore AFTER INSERT ON restore_runs BEGIN
        UPDATE store_state SET generation=0; UPDATE holds SET state='held';
        UPDATE release_requests SET state='claimed'; UPDATE release_attempts SET outcome='live'; END""")
    connection.commit()
    before_rows = connection.execute("SELECT generation FROM store_state").fetchall()
    before_holds = connection.execute("SELECT * FROM holds").fetchall()
    before_claims = connection.execute("SELECT * FROM release_attempts").fetchall()
    connection.close()
    before = (root / "metadata.sqlite").read_bytes()
    with pytest.raises(StoreError) as error, fixture_store(tmp_path, restore_mode=True) as fixture:
        store, session, *_ = fixture
        store.validate_restore(session, RestoreRequest("restore", store_id))
    check(error.value.code == Code.SCHEMA)
    check((root / "metadata.sqlite").read_bytes() == before)
    connection = sqlite3.connect(root / "metadata.sqlite")
    check(connection.execute("SELECT generation FROM store_state").fetchall() == before_rows)
    check(connection.execute("SELECT * FROM holds").fetchall() == before_holds)
    check(connection.execute("SELECT * FROM release_attempts").fetchall() == before_claims)
    connection.close()
    check((root / "objects" / result.object_id / "original.eml").read_bytes() == DATA)


@pytest.mark.parametrize("leaf", ["manifest.json", "disposal.part"])
def test_restore_terminal_retained_leaf_limit_refuses_before_fence(tmp_path, leaf):
    with fixture_store(tmp_path, actions=ACTIONS, terminal_policy=POLICY) as (store, session, *_):
        result = store.ingest(session, command(), io.BytesIO(DATA))
        ref = ObjectRef("tenant", result.object_id, "recipient")
        refuse(store, session, ref)
        store.dispose(session, ref)
    (tmp_path / "store.sock").unlink()
    root = tmp_path / "store"
    path = root / "objects" / result.object_id / leaf
    path.write_bytes(b"x" * 65536)
    path.chmod(0o600)
    before = (root / "metadata.sqlite").read_bytes()
    request = RestoreRequest("restore", identity(root))
    with pytest.raises(StoreError) as error, fixture_store(tmp_path, restore_mode=True) as fixture:
        store, session, *_ = fixture
        store.validate_restore(session, request)
    check(error.value.code in (Code.LIMIT, Code.INTEGRITY))
    check((root / "metadata.sqlite").read_bytes() == before)
    check(path.stat().st_size == len(b"x" * 65536))


@pytest.mark.parametrize("anomaly", [False, True])
def test_empty_recipient_list_still_respects_restore_fence(tmp_path, anomaly):
    with fixture_store(tmp_path) as (store, session, *_):
        result = store.ingest(session, command(), io.BytesIO(DATA))
    (tmp_path / "store.sock").unlink()
    root = tmp_path / "store"
    if anomaly:
        (root / "objects" / result.object_id / "original.eml").unlink()
    with fixture_store(tmp_path, recipients=frozenset(), restore_mode=True) as (store, session, *_):
        with pytest.raises(StoreError) as error:
            store.list(session, Query("tenant"))
        check(error.value.code == Code.RECOVERY)
        store.validate_restore(session, RestoreRequest("restore", identity(root)))
        if anomaly:
            with pytest.raises(StoreError) as error:
                store.list(session, Query("tenant"))
            check(error.value.code == Code.RECOVERY)
        else:
            check(not store.list(session, Query("tenant")).holds)


def test_restore_midtransaction_failure_rolls_back_complete_fence(tmp_path, monkeypatch):
    with fixture_store(tmp_path, actions=ACTIONS) as (store, session, *_):
        result = store.ingest(session, command(), io.BytesIO(DATA))
        ref = ObjectRef("tenant", result.object_id, "recipient")
        request = store.request_release(session, ReleaseRequest(ref, "request"))
        claim = store.claim_release(session, ClaimRequest(ref, request.request_id, "claim"))
    (tmp_path / "store.sock").unlink()
    root = tmp_path / "store"
    statements = (
        "SELECT * FROM store_state",
        "SELECT * FROM holds",
        "SELECT * FROM release_requests",
        "SELECT * FROM release_attempts",
        "SELECT * FROM restore_runs",
        "SELECT * FROM objects",
    )
    connection = sqlite3.connect(root / "metadata.sqlite")
    before = [connection.execute(statement).fetchall() for statement in statements]
    connection.close()
    with fixture_store(tmp_path, actions=ACTIONS, restore_mode=True) as (store, session, *_):
        original = store.database.transaction
        failure = "Synthetic failure before restore commit"

        @contextmanager
        def rollback(connection):
            with original(connection):
                yield
                raise sqlite3.OperationalError(failure)

        with monkeypatch.context() as patch:
            patch.setattr(store.database, "transaction", rollback)
            with pytest.raises(StoreError) as error:
                store.validate_restore(session, RestoreRequest("restore", identity(root)))
            check(error.value.code == Code.UNAVAILABLE)
        connection = sqlite3.connect(root / "metadata.sqlite")
        check([connection.execute(statement).fetchall() for statement in statements] == before)
        connection.close()
        report = store.validate_restore(session, RestoreRequest("restore", identity(root)))
        check(report.generation == 1)
        with pytest.raises(StoreError):
            store.settle_release(session, ReleaseReceipt(claim, "accepted", Outcome.ACCEPTED, "accepted"))
    check((root / "objects" / result.object_id / "original.eml").read_bytes() == DATA)


@pytest.mark.parametrize("damage", ["combined_footprint", "manifest_identity", "missing_manifest"])
def test_terminal_restore_validates_all_retained_metadata_and_charges(tmp_path, damage):
    with fixture_store(tmp_path, actions=ACTIONS, terminal_policy=POLICY) as (store, session, *_):
        result = store.ingest(session, command(), io.BytesIO(DATA))
        ref = ObjectRef("tenant", result.object_id, "recipient")
        refuse(store, session, ref)
        store.dispose(session, ref)
    (tmp_path / "store.sock").unlink()
    root = tmp_path / "store"
    directory = root / "objects" / result.object_id
    if damage == "combined_footprint":
        manifest = directory / "manifest.json"
        manifest.write_bytes(manifest.read_bytes() + b" " * 12000)
        part = directory / "disposal.part"
        part.write_bytes(b"x" * 12000)
        part.chmod(0o600)
    elif damage == "manifest_identity":
        (directory / "manifest.json").write_bytes(b"{}")
    else:
        (directory / "manifest.json").unlink()
    before = (root / "metadata.sqlite").read_bytes()
    with pytest.raises(StoreError) as error, fixture_store(tmp_path, restore_mode=True) as fixture:
        store, session, *_ = fixture
        store.validate_restore(session, RestoreRequest("restore", identity(root)))
    check(error.value.code in (Code.INTEGRITY, Code.LIMIT, Code.UNAVAILABLE))
    check((root / "metadata.sqlite").read_bytes() == before)
    check((directory / "manifest.json").exists() == (damage != "missing_manifest"))
