#!/usr/bin/env python3
#
# tests/quarantine/test_disposal.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

import errno
import io
import multiprocessing
import os
import signal
import sqlite3
import threading
from contextlib import contextmanager
from dataclasses import replace

import pytest

from app.quarantine.models import Code, State, StoreError
from app.quarantine.release_models import ClaimRequest, ObjectRef, Outcome, Query, ReleaseReceipt, ReleaseRequest
from app.quarantine.terminal_models import DispositionRequest, ExpiryRequest, Reason, TerminalPolicy
from tests.quarantine.test_release import ACTIONS as RELEASE_ACTIONS
from tests.quarantine.test_store import DATA, check, command, fixture_store

ACTIONS = RELEASE_ACTIONS | {"terminal_decide", "dispose", "expire"}
POLICY = TerminalPolicy(refuse=True, delete=True, expire=True, dispose=True)


def hold(store, session, recipients=("recipient",)):
    result = store.ingest(session, command(*recipients), io.BytesIO(DATA))
    return ObjectRef("tenant", result.object_id, recipients[0])


def refuse(store, session, ref):
    return store.refuse(session, DispositionRequest(ref, "refusal", Reason.OPERATOR_REFUSAL))


def test_terminal_and_disposal_default_policy_denies(tmp_path):
    with fixture_store(tmp_path, actions=ACTIONS) as (store, session, *_):
        ref = hold(store, session)
        calls = (
            lambda: refuse(store, session, ref),
            lambda: store.delete(session, DispositionRequest(ref, "delete", Reason.OPERATOR_DELETE)),
            lambda: store.expire(session, ExpiryRequest("tenant")),
            lambda: store.dispose(session, ref),
        )
        for call in calls:
            with pytest.raises(StoreError) as error:
                call()
            check(error.value.code == Code.DENIED)
        check(store.get(session, ref).state == State.HELD)
        check((tmp_path / "store/objects" / ref.object_id / "original.eml").read_bytes() == DATA)


def test_terminal_tombstone_replay_and_disposal_releases_only_original_charge(tmp_path):
    with fixture_store(tmp_path, actions=ACTIONS, terminal_policy=POLICY) as (store, session, *_):
        ref = hold(store, session)
        decision = refuse(store, session, ref)
        check(refuse(store, session, ref) == decision)
        with pytest.raises(StoreError) as error:
            store.delete(session, DispositionRequest(ref, "delete", Reason.OPERATOR_DELETE))
        check(error.value.code == Code.CONFLICT)
        connection = sqlite3.connect(tmp_path / "store/metadata.sqlite")
        try:
            before = connection.execute("SELECT charged FROM objects").fetchone()[0]
            check(store.dispose(session, ref).deleted)
            check(store.dispose(session, ref).deleted)
            after = connection.execute("SELECT charged FROM objects").fetchone()[0]
            check(before - after == len(DATA) and after > 0)
            check(connection.execute("SELECT phase FROM disposals").fetchall() == [("complete",)])
            check(connection.execute("SELECT count(*) FROM terminal_decisions").fetchone()[0] == 1)
        finally:
            connection.close()
        directory = tmp_path / "store/objects" / ref.object_id
        check(not (directory / "original.eml").exists())
        check((directory / "disposal.json").is_file())
        check(store.get(session, ref).state == State.REFUSED)
        check(not store.ingest(session, command(), io.BytesIO(DATA)).held)
        with pytest.raises(StoreError):
            store.ingest(session, command("novel"), io.BytesIO(DATA))
        check(store.reconcile(session) == ())


def test_one_live_recipient_keeps_entire_original(tmp_path):
    with fixture_store(tmp_path, actions=ACTIONS, terminal_policy=POLICY) as (store, session, *_):
        ref = hold(store, session, ("first", "second"))
        refuse(store, session, ref)
        with pytest.raises(StoreError):
            store.dispose(session, ref)
        second = replace(ref, recipient="second")
        with store.open_original(session, second.tenant, second.object_id, second.recipient) as content:
            check(content.read() == DATA)
        refuse(store, session, second)
        check(store.dispose(session, ref).deleted)


def test_expiry_boundary_and_retention_retries_do_not_extend(tmp_path, monkeypatch):
    with fixture_store(tmp_path, actions=ACTIONS, terminal_policy=POLICY) as (store, session, *_):
        ref = hold(store, session)
        deadline = store.get(session, ref).expires
        store.ingest(session, command(), io.BytesIO(DATA))
        check(store.get(session, ref).expires == deadline)
        monkeypatch.setattr("app.quarantine.disposals.time.time", lambda: deadline - 1)
        check(store.expire(session, ExpiryRequest("tenant")) == ())
        monkeypatch.setattr("app.quarantine.disposals.time.time", lambda: deadline)
        results = store.expire(session, ExpiryRequest("tenant"))
        check(len(results) == 1 and results[0].state == State.EXPIRED)
        check(store.expire(session, ExpiryRequest("tenant")) == ())
        check(store.dispose(session, ref).deleted)


@pytest.mark.parametrize("unknown", [False, True])
def test_live_or_uncertain_claim_blocks_terminal_and_disposal(tmp_path, monkeypatch, unknown):
    with fixture_store(tmp_path, actions=ACTIONS, terminal_policy=POLICY) as (store, session, *_):
        ref = hold(store, session)
        request = store.request_release(session, ReleaseRequest(ref, "request"))
        claim = store.claim_release(session, ClaimRequest(ref, request.request_id, "claim"))
        if unknown:
            store.settle_release(session, ReleaseReceipt(claim, "unknown", Outcome.UNKNOWN))
        for call in (lambda: refuse(store, session, ref), lambda: store.dispose(session, ref)):
            with pytest.raises(StoreError):
                call()
        deadline = store.get(session, ref).expires
        monkeypatch.setattr("app.quarantine.disposals.time.time", lambda: deadline + 1)
        check(store.expire(session, ExpiryRequest("tenant")) == ())
        check(store.get(session, ref).state == State.ERROR)
        check((tmp_path / "store/objects" / ref.object_id / "original.eml").read_bytes() == DATA)


def test_released_original_requires_explicit_retention_disposal_policy(tmp_path):
    with fixture_store(tmp_path, actions=ACTIONS, terminal_policy=POLICY) as (store, session, *_):
        ref = hold(store, session)
        request = store.request_release(session, ReleaseRequest(ref, "request"))
        claim = store.claim_release(session, ClaimRequest(ref, request.request_id, "claim"))
        store.settle_release(session, ReleaseReceipt(claim, "accepted", Outcome.ACCEPTED, "acceptance"))
        with pytest.raises(StoreError):
            store.dispose(session, ref)
    (tmp_path / "store.sock").unlink()
    with fixture_store(tmp_path, actions=ACTIONS, terminal_policy=replace(POLICY, dispose_released=True)) as fixture:
        store, session, *_ = fixture
        check(store.dispose(session, ref).deleted)
        check(store.get(session, ref).state == State.RELEASED)


def killed_disposal(tmp_path, stage):
    with fixture_store(tmp_path, root="disposal", actions=ACTIONS, terminal_policy=POLICY) as (store, session, *_):
        ref = hold(store, session)
        refuse(store, session, ref)
        with pytest.MonkeyPatch.context() as patch:
            if stage in ("intent", "final"):
                original = store.database.checkpoint

                def checkpoint(connection):
                    original(connection)
                    result = connection.execute("SELECT phase FROM disposals").fetchone()
                    if result and result[0] == ("intent" if stage == "intent" else "complete"):
                        os.kill(os.getpid(), signal.SIGKILL)

                patch.setattr(store.database, "checkpoint", checkpoint)
            elif stage == "marker":
                original = os.rename

                def rename(*args, **kwargs):
                    original(*args, **kwargs)
                    if args[1] == "disposal.json":
                        os.kill(os.getpid(), signal.SIGKILL)

                patch.setattr(os, "rename", rename)
            else:
                original = os.unlink

                def unlink(*args, **kwargs):
                    original(*args, **kwargs)
                    if args[0] == "original.eml":
                        os.kill(os.getpid(), signal.SIGKILL)

                patch.setattr(os, "unlink", unlink)
            store.dispose(session, ref)


@pytest.mark.parametrize("stage", ["intent", "marker", "unlink", "final"])
def test_disposal_process_kill_resumes_durable_intent(tmp_path, stage):
    process = multiprocessing.get_context("fork").Process(target=killed_disposal, args=(tmp_path, stage))
    process.start()
    try:
        process.join(5)
        check(not process.is_alive() and process.exitcode == -signal.SIGKILL)
    finally:
        if process.is_alive():
            process.kill()
            process.join(2)
    (tmp_path / "disposal.sock").unlink()
    with fixture_store(tmp_path, root="disposal", actions=ACTIONS) as (store, session, *_):
        row = store.list(session, Query("tenant")).holds[0]
        check(row.state == State.REFUSED)
        check(not (tmp_path / "disposal/objects" / row.ref.object_id / "original.eml").exists())
        check(store.reconcile(session) == ())


@pytest.mark.parametrize("failure", ["marker", "unlink", "directory_sync"])
def test_disposal_io_failure_preserves_charges_and_terminal_intent(tmp_path, monkeypatch, failure):
    with fixture_store(tmp_path, actions=ACTIONS, terminal_policy=POLICY) as (store, session, *_):
        ref = hold(store, session)
        refuse(store, session, ref)
        connection = sqlite3.connect(tmp_path / "store/metadata.sqlite")
        before = connection.execute("SELECT charged FROM objects").fetchone()[0]
        original_write, original_unlink, original_sync = os.pwrite, os.unlink, os.fsync

        def write(descriptor, data, offset):
            if data.startswith(b'{"digest"'):
                raise OSError(errno.ENOSPC, "Synthetic full disk")
            return original_write(descriptor, data, offset)

        def unlink(name, **kwargs):
            if name == "original.eml":
                raise OSError(errno.EIO, "Synthetic unlink failure")
            return original_unlink(name, **kwargs)

        def sync(descriptor):
            path = str((tmp_path / f"/proc/self/fd/{descriptor}").readlink())
            if (
                path.endswith(ref.object_id)
                and not (tmp_path / "store/objects" / ref.object_id / "original.eml").exists()
            ):
                raise OSError(errno.EIO, "Synthetic sync failure")
            original_sync(descriptor)

        with monkeypatch.context() as patch:
            patch.setattr(
                os,
                {"marker": "pwrite", "unlink": "unlink", "directory_sync": "fsync"}[failure],
                {"marker": write, "unlink": unlink, "directory_sync": sync}[failure],
            )
            with pytest.raises(StoreError):
                store.dispose(session, ref)
        check(connection.execute("SELECT charged FROM objects").fetchone()[0] == before)
        connection.close()
        check(store.get(session, ref).state == State.REFUSED)
        check(store.reconcile(session) == ())
        check(not (tmp_path / "store/objects" / ref.object_id / "original.eml").exists())


def test_refusal_race_with_release_request_has_one_safe_order(tmp_path):
    with fixture_store(tmp_path, actions=ACTIONS, terminal_policy=POLICY) as (store, session, *_):
        ref = hold(store, session)
        barrier = threading.Barrier(2)
        errors = []

        def call(function):
            barrier.wait(timeout=2)
            try:
                function()
            except StoreError as error:
                errors.append(error.code)

        threads = [
            threading.Thread(target=call, args=(function,))
            for function in (
                lambda: refuse(store, session, ref),
                lambda: store.request_release(session, ReleaseRequest(ref, "request")),
            )
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(5)
            check(not thread.is_alive())
        check(store.get(session, ref).state == State.REFUSED)
        check(errors in ([], [Code.CONFLICT]))


def test_explicit_delete_records_tombstone_before_physical_disposal(tmp_path):
    with fixture_store(tmp_path, actions=ACTIONS, terminal_policy=POLICY) as (store, session, *_):
        ref = hold(store, session)
        request = DispositionRequest(ref, "delete", Reason.OPERATOR_DELETE)
        result = store.delete(session, request)
        check(result.state == State.DELETED)
        check(store.delete(session, request) == result)
        check((tmp_path / "store/objects" / ref.object_id / "original.eml").read_bytes() == DATA)
        check(store.dispose(session, ref).deleted)
        check(store.get(session, ref).state == State.DELETED)


def test_terminal_policy_does_not_grant_action_authority(tmp_path):
    with fixture_store(tmp_path, terminal_policy=POLICY) as (store, session, *_):
        ref = hold(store, session)
        for call in (
            lambda: refuse(store, session, ref),
            lambda: store.dispose(session, ref),
            lambda: store.expire(session, ExpiryRequest("tenant")),
        ):
            with pytest.raises(StoreError) as error:
                call()
            check(error.value.code == Code.DENIED)
        check(store.get(session, ref).state == State.HELD)


@pytest.mark.parametrize("hostile", ["fifo", "symlink", "hardlink", "mode", "content"])
def test_hostile_disposal_marker_never_unlinks_original(tmp_path, monkeypatch, hostile):
    with fixture_store(tmp_path, actions=ACTIONS, terminal_policy=POLICY) as (store, session, *_):
        ref = hold(store, session)
        refuse(store, session, ref)
        original_unlink = os.unlink

        def deny_unlink(name, **kwargs):
            if name == "original.eml":
                raise OSError(errno.EIO, "Synthetic unlink failure")
            return original_unlink(name, **kwargs)

        with monkeypatch.context() as patch:
            patch.setattr(os, "unlink", deny_unlink)
            with pytest.raises(StoreError):
                store.dispose(session, ref)
        directory = tmp_path / "store/objects" / ref.object_id
        marker = directory / "disposal.json"
        if hostile == "fifo":
            marker.unlink()
            os.mkfifo(marker, 0o600)
        elif hostile == "symlink":
            marker.unlink()
            marker.symlink_to(tmp_path / "outside")
        elif hostile == "hardlink":
            os.link(marker, tmp_path / "link")
        elif hostile == "mode":
            marker.chmod(0o644)
        else:
            marker.write_bytes(b"x" * marker.stat().st_size)
        with pytest.raises((StoreError, OSError)):
            store.reconcile(session)
        check((directory / "original.eml").read_bytes() == DATA)
        check(store.get(session, ref).state == State.REFUSED)


def test_recipient_scope_cannot_dispose_another_recipients_reference(tmp_path):
    with fixture_store(tmp_path, actions=ACTIONS, terminal_policy=POLICY) as (store, session, *_):
        ref = hold(store, session, ("first", "second"))
        refuse(store, session, ref)
        refuse(store, session, replace(ref, recipient="second"))
    (tmp_path / "store.sock").unlink()
    with fixture_store(tmp_path, actions=ACTIONS, recipients=frozenset({"first"}), terminal_policy=POLICY) as fixture:
        store, session, *_ = fixture
        with pytest.raises(StoreError) as error:
            store.dispose(session, ref)
        check(error.value.code == Code.DENIED)
        check((tmp_path / "store/objects" / ref.object_id / "original.eml").read_bytes() == DATA)


def test_expiry_clock_rollback_uses_highwater_without_extending_retention(tmp_path, monkeypatch):
    with fixture_store(tmp_path, actions=ACTIONS, terminal_policy=POLICY) as (store, session, *_):
        ref = hold(store, session)
        deadline = store.get(session, ref).expires
        connection = sqlite3.connect(tmp_path / "store/metadata.sqlite")
        connection.execute("UPDATE store_state SET clock=?", (deadline,))
        connection.commit()
        connection.close()
        monkeypatch.setattr("app.quarantine.disposals.time.time", lambda: 0)
        check(store.expire(session, ExpiryRequest("tenant"))[0].state == State.EXPIRED)
        check(store.get(session, ref).expires == deadline)


def test_interrupted_private_marker_write_resumes_from_durable_intent(tmp_path, monkeypatch):
    with fixture_store(tmp_path, actions=ACTIONS, terminal_policy=POLICY) as (store, session, *_):
        ref = hold(store, session)
        refuse(store, session, ref)
        original = os.pwrite
        prefix = b'{"diges'

        def partial(descriptor, data, offset):
            if data.startswith(b'{"digest"'):
                original(descriptor, data[: len(prefix)], offset)
                raise OSError(errno.ENOSPC, "Synthetic partial marker write")
            return original(descriptor, data, offset)

        with monkeypatch.context() as patch:
            patch.setattr(os, "pwrite", partial)
            with pytest.raises(StoreError):
                store.dispose(session, ref)
        directory = tmp_path / "store/objects" / ref.object_id
        check((directory / "original.eml").read_bytes() == DATA)
        check((directory / "disposal.part").stat().st_size == len(prefix))
        check(store.reconcile(session) == ())
        check(not (directory / "original.eml").exists())
        check((directory / "disposal.json").is_file())


def test_new_hold_after_clock_rollback_gets_full_highwater_retention(tmp_path, monkeypatch):
    with fixture_store(tmp_path, actions=ACTIONS, terminal_policy=POLICY) as (store, session, *_):
        first = hold(store, session)
        high = store.get(session, first).expires
        monkeypatch.setattr("app.quarantine.disposals.time.time", lambda: high)
        check(store.expire(session, ExpiryRequest("tenant"))[0].state == State.EXPIRED)
        monkeypatch.setattr("app.quarantine.store.time.time", lambda: high - 2 * store.limits.retention_seconds)
        result = store.ingest(session, command(queue="fresh"), io.BytesIO(DATA))
        ref = ObjectRef("tenant", result.object_id, "recipient")
        check(result.held and store.get(session, ref).expires == high + store.limits.retention_seconds)
        connection = sqlite3.connect(tmp_path / "store/metadata.sqlite")
        before = connection.execute("SELECT charged FROM objects WHERE id=?", (ref.object_id,)).fetchone()[0]
        check(store.expire(session, ExpiryRequest("tenant")) == ())
        with pytest.raises(StoreError):
            store.dispose(session, ref)
        check(store.get(session, ref).state == State.HELD)
        check(connection.execute("SELECT charged FROM objects WHERE id=?", (ref.object_id,)).fetchone()[0] == before)
        connection.close()
        check((tmp_path / "store/objects" / ref.object_id / "original.eml").read_bytes() == DATA)
        store.ingest(session, command(queue="fresh"), io.BytesIO(DATA))
        check(store.get(session, ref).expires == high + store.limits.retention_seconds)


@pytest.mark.parametrize("failure", ["transaction", "checkpoint", "value"])
def test_expiry_errors_are_typed_preserve_original_and_retry(tmp_path, monkeypatch, failure):
    with fixture_store(tmp_path, actions=ACTIONS, terminal_policy=POLICY) as (store, session, *_):
        ref = hold(store, session)
        deadline = store.get(session, ref).expires
        monkeypatch.setattr("app.quarantine.disposals.time.time", lambda: deadline)
        connection = sqlite3.connect(tmp_path / "store/metadata.sqlite")
        before = connection.execute("SELECT charged FROM objects").fetchall()
        transaction_failure = "Synthetic clock transaction failure"
        clock_failure = "Synthetic invalid clock"

        @contextmanager
        def transaction_error(*args, **kwargs):
            if args or kwargs:
                raise sqlite3.OperationalError(transaction_failure)
            yield

        def checkpoint_error(*args, **kwargs):
            del args, kwargs
            raise OSError(errno.EIO, "Synthetic checkpoint IO failure")

        def bad_clock():
            raise ValueError(clock_failure)

        with monkeypatch.context() as patch:
            if failure == "transaction":
                patch.setattr(store.database, "transaction", transaction_error)
            elif failure == "checkpoint":
                patch.setattr(store.database, "checkpoint", checkpoint_error)
            else:
                patch.setattr("app.quarantine.disposals.time.time", bad_clock)
            with pytest.raises(StoreError) as error:
                store.expire(session, ExpiryRequest("tenant"))
            check(error.value.code == Code.UNAVAILABLE)
        check(store.get(session, ref).state == State.HELD)
        check(connection.execute("SELECT charged FROM objects").fetchall() == before)
        check((tmp_path / "store/objects" / ref.object_id / "original.eml").read_bytes() == DATA)
        connection.close()
        check(store.expire(session, ExpiryRequest("tenant"))[0].state == State.EXPIRED)


def test_expiry_preserves_existing_store_error_code(tmp_path, monkeypatch):
    with fixture_store(tmp_path, actions=ACTIONS, terminal_policy=POLICY) as (store, session, *_):
        ref = hold(store, session)

        def busy(*args, **kwargs):
            del args, kwargs
            raise StoreError(Code.BUSY)

        with monkeypatch.context() as patch:
            patch.setattr(store.database, "capacity", busy)
            with pytest.raises(StoreError) as error:
                store.expire(session, ExpiryRequest("tenant"))
            check(error.value.code == Code.BUSY)
        check(store.get(session, ref).state == State.HELD)
