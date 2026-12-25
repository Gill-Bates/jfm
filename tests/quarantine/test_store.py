#!/usr/bin/env python3
#
# tests/quarantine/test_store.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

import errno
import hashlib
import io
import multiprocessing
import os
import signal
import socket
import sqlite3
import threading
from contextlib import contextmanager
from dataclasses import replace

import pytest

from app.quarantine import database
from app.quarantine import files as file_module
from app.quarantine.access import CallerPolicy, Grant
from app.quarantine.files import Files
from app.quarantine.models import Code, Ingest, Limits, QueueIdentity, StoreError
from app.quarantine.store import Store

DATA = b"From: sender@example.test\r\n\r\ncomplete original\x00bytes"


def check(condition):
    if not condition:
        pytest.fail("Quarantine contract assertion failed")


def command(*recipients, tenant="tenant", data=DATA, queue="queue"):
    return Ingest(
        tenant,
        tuple(recipients or ("recipient",)),
        QueueIdentity("producer", "epoch", queue),
        len(data),
        hashlib.sha256(data).hexdigest(),
    )


@contextmanager
def fixture_store(tmp_path, limits=None, *, root="store", actions=None, recipients=None, **options):
    with socket.socket(socket.AF_UNIX) as listener, socket.socket(socket.AF_UNIX) as client:
        listener.bind(str(tmp_path / f"{root}.sock"))
        listener.listen()
        client.connect(listener.getsockname())
        accepted, _ = listener.accept()
        with accepted:
            policy = CallerPolicy(
                (
                    Grant(
                        os.getuid(),
                        frozenset({"tenant"}),
                        actions or frozenset({"ingest", "read", "maintain"}),
                        recipients,
                    ),
                )
            )
            session = policy.register_accepted(listener, accepted)
            with Store(
                tmp_path / root,
                limits or Limits(),
                policy,
                options.get("terminal_policy"),
                restore_mode=options.get("restore_mode", False),
            ) as store:
                yield store, session, policy, listener, client


def test_complete_original_duplicate_and_new_recipient(tmp_path):
    with fixture_store(tmp_path) as (store, session, *_):
        held = store.ingest(session, command("first", "second"), io.BytesIO(DATA))
        check(held.held)
        check(store.ingest(session, command("second", "first"), io.BytesIO(DATA)).object_id == held.object_id)
        added = store.ingest(session, command("third"), io.BytesIO(DATA))
        check(added.held and added.object_id == held.object_id)
        with store.open_original(session, "tenant", held.object_id, "third") as content:
            check(content.read() == DATA)
            check(content.read() == b"")
            check(not hasattr(content, "fileno"))


def test_mixed_terminal_and_novel_never_admitted(tmp_path):
    with fixture_store(tmp_path) as (store, session, *_):
        held = store.ingest(session, command("first"), io.BytesIO(DATA))
        connection = sqlite3.connect(tmp_path / "store/metadata.sqlite")
        try:
            connection.execute("UPDATE holds SET state='refused'")
            connection.commit()
            with pytest.raises(StoreError) as error:
                store.ingest(session, command("first", "novel"), io.BytesIO(DATA))
            check(error.value.code == Code.CONFLICT)
            check(connection.execute("SELECT recipient FROM holds").fetchall() == [("first",)])
            result = store.ingest(session, command("first"), io.BytesIO(DATA))
            check(not result.held and result.object_id == held.object_id)
        finally:
            connection.close()


def test_quota_failure_reserves_nothing(tmp_path):
    with fixture_store(tmp_path, replace(Limits(), tenant_holds=1)) as (store, session, *_):
        with pytest.raises(StoreError) as error:
            store.ingest(session, command("first", "second"), io.BytesIO(DATA))
        check(error.value.code == Code.LIMIT)
        check(not list((tmp_path / "store/objects").iterdir()))
        check(store.ingest(session, command("first"), io.BytesIO(DATA)).held)


def test_foreign_caller_tenant_and_client_socket_denied(tmp_path):
    with fixture_store(tmp_path) as (store, session, policy, listener, client):
        for caller, request in ((object(), command()), (session, command(tenant="foreign"))):
            with pytest.raises(StoreError) as error:
                store.ingest(caller, request, io.BytesIO(DATA))
            check(error.value.code == Code.DENIED)
        with pytest.raises(StoreError) as error:
            policy.register_accepted(listener, client)
        check(error.value.code == Code.DENIED)


def test_wrong_bytes_preserve_unacknowledged_artifacts(tmp_path):
    with fixture_store(tmp_path) as (store, session, *_):
        with pytest.raises(StoreError) as error:
            store.ingest(session, command(), io.BytesIO(b"wrong"))
        check(error.value.code == Code.INTEGRITY)
        originals = list((tmp_path / "store/objects").glob("*/original.part"))
        check(len(originals) == 1 and originals[0].read_bytes() == b"wrong")
        check(len(store.reconcile(session)) == 1)


@pytest.mark.parametrize("leaf", ["original.eml", "manifest.json"])
def test_fifo_rejected_without_blocking(tmp_path, leaf):
    with fixture_store(tmp_path) as (store, session, *_):
        result = store.ingest(session, command(), io.BytesIO(DATA))
        path = tmp_path / "store/objects" / result.object_id / leaf
        path.unlink()
        os.mkfifo(path, 0o600)
        outcome = []
        worker = threading.Thread(target=lambda: outcome.append(store.reconcile(session)))
        worker.start()
        worker.join(2)
        check(not worker.is_alive())
        check(outcome == [(result.object_id,)])


@pytest.mark.parametrize("hostile", ["symlink", "hardlink", "mode"])
def test_hostile_original_fails_read(tmp_path, hostile):
    with fixture_store(tmp_path) as (store, session, *_):
        result = store.ingest(session, command(), io.BytesIO(DATA))
        path = tmp_path / "store/objects" / result.object_id / "original.eml"
        if hostile == "mode":
            path.chmod(0o644)
        elif hostile == "hardlink":
            os.link(path, tmp_path / "other")
        else:
            path.unlink()
            path.symlink_to(tmp_path / "foreign")
        with pytest.raises((StoreError, OSError)):
            store.open_original(session, "tenant", result.object_id, "recipient")


def test_abandoned_handle_expires_and_releases_mutation(tmp_path):
    with fixture_store(tmp_path, replace(Limits(), read_seconds=0.05)) as (store, session, *_):
        result = store.ingest(session, command(), io.BytesIO(DATA))
        content = store.open_original(session, "tenant", result.object_id, "recipient")
        content.join()
        with pytest.raises(StoreError) as error:
            content.read()
        check(error.value.code == Code.EXPIRED)
        check(store.ingest(session, command("new"), io.BytesIO(DATA)).held)


def test_reader_limit_and_no_live_sqlite_read(tmp_path):
    with fixture_store(tmp_path, replace(Limits(), readers=1)) as (store, session, *_):
        result = store.ingest(session, command(), io.BytesIO(DATA))
        with store.open_original(session, "tenant", result.object_id, "recipient"):
            with pytest.raises(StoreError) as error:
                store.open_original(session, "tenant", result.object_id, "recipient")
            check(error.value.code == Code.BUSY)
            connection = sqlite3.connect(tmp_path / "store/metadata.sqlite")
            try:
                check(connection.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0] == 0)
            finally:
                connection.close()


def test_schema_refusal_does_not_modify_nonempty_database(tmp_path):
    root = tmp_path / "store"
    root.mkdir(mode=0o700)
    path = root / "metadata.sqlite"
    connection = sqlite3.connect(path)
    connection.execute("CREATE TABLE foreign_table(value TEXT)")
    connection.close()
    path.chmod(0o600)
    original = path.read_bytes()
    with pytest.raises(StoreError) as error, fixture_store(tmp_path):
        pass
    check(error.value.code == Code.SCHEMA)
    check(path.read_bytes() == original)


@pytest.mark.parametrize("leaf", ["metadata.sqlite", "metadata.sqlite-wal", "metadata.sqlite-shm"])
def test_fifo_database_rejected_before_toolkit_open(tmp_path, leaf):
    root = tmp_path / "store"
    root.mkdir(mode=0o700)
    os.mkfifo(root / leaf, 0o600)
    with pytest.raises(StoreError) as error, fixture_store(tmp_path):
        pass
    check(error.value.code == Code.INTEGRITY)


def test_busy_checkpoint_preserves_quota_and_original(tmp_path):
    with fixture_store(tmp_path) as (store, session, *_):
        result = store.ingest(session, command(), io.BytesIO(DATA))
        reader = sqlite3.connect(tmp_path / "store/metadata.sqlite", isolation_level=None)
        writer = sqlite3.connect(tmp_path / "store/metadata.sqlite")
        try:
            reader.execute("BEGIN")
            reader.execute("SELECT * FROM holds").fetchall()
            writer.execute("UPDATE holds SET expires=expires+1")
            writer.commit()
            with pytest.raises(StoreError) as error:
                store.ingest(session, command("novel"), io.BytesIO(DATA))
            check(error.value.code == Code.BUSY)
            check(writer.execute("SELECT count(*) FROM holds").fetchone()[0] == 1)
            check((tmp_path / "store/objects" / result.object_id / "original.eml").read_bytes() == DATA)
        finally:
            reader.close()
            writer.close()


def test_metadata_terminal_headroom_refuses_growth(tmp_path):
    limits = replace(Limits(), metadata_pages=96, lifecycle_bytes=65536)
    with fixture_store(tmp_path, limits) as (store, session, *_):
        with pytest.raises(StoreError) as error:
            store.ingest(session, command("a", "b", "c", "d"), io.BytesIO(DATA))
        check(error.value.code == Code.LIMIT)
        check(store.ingest(session, command("a"), io.BytesIO(DATA)).held)


def killed_ingest(tmp_path, phase):
    original = os.fsync
    original_rename = os.rename
    with fixture_store(tmp_path, root="killed") as (store, session, *_):
        if phase == "published":

            def rename(*args, **kwargs):
                original_rename(*args, **kwargs)
                os.kill(os.getpid(), signal.SIGKILL)

            os.rename = rename
        else:

            def sync(descriptor):
                original(descriptor)
                if str((tmp_path / f"/proc/self/fd/{descriptor}").readlink()).endswith("original.part"):
                    os.kill(os.getpid(), signal.SIGKILL)

            os.fsync = sync
        store.ingest(session, command("first", "second"), io.BytesIO(DATA))


@pytest.mark.parametrize("phase", ["part_synced", "published"])
def test_process_kill_preserves_copy_and_batch_membership(tmp_path, phase):
    process = multiprocessing.get_context("fork").Process(target=killed_ingest, args=(tmp_path, phase))
    process.start()
    try:
        process.join(5)
        if process.is_alive():
            process.kill()
            process.join(2)
            pytest.fail("ingest did not reach its bounded crash checkpoint")
        check(process.exitcode == -signal.SIGKILL)
    finally:
        if process.is_alive():
            process.kill()
            process.join(2)
    (tmp_path / "killed.sock").unlink()
    originals = list((tmp_path / "killed/objects").glob("*/original.*"))
    check(len(originals) == 1 and originals[0].read_bytes() == DATA)
    with fixture_store(tmp_path, root="killed") as (store, session, *_):
        if phase == "published":
            check(store.ingest(session, command("first", "second"), io.BytesIO(DATA)).held)
        else:
            with pytest.raises(StoreError) as error:
                store.ingest(session, command("first", "second"), io.BytesIO(DATA))
            check(error.value.code == Code.RECOVERY)


def test_restored_path_identity_never_opens_external_directory(tmp_path):
    with fixture_store(tmp_path) as (store, session, *_):
        result = store.ingest(session, command(), io.BytesIO(DATA))
    (tmp_path / "store.sock").unlink()
    external = tmp_path / "external"
    external.mkdir(mode=0o700)
    (external / "original.eml").write_bytes(DATA)
    connection = sqlite3.connect(tmp_path / "store/metadata.sqlite")
    try:
        connection.execute("PRAGMA foreign_keys=OFF")
        connection.execute("UPDATE objects SET id=?", (str(external),))
        connection.commit()
    finally:
        connection.close()
    with pytest.raises(StoreError), fixture_store(tmp_path):
        pass
    check((external / "original.eml").read_bytes() == DATA)
    check((tmp_path / "store/objects" / result.object_id / "original.eml").read_bytes() == DATA)


@pytest.mark.parametrize("corruption", ["missing_member", "truncated_batch", "foreign_owner"])
def test_recovery_refuses_incomplete_batch_membership(tmp_path, corruption):
    process = multiprocessing.get_context("fork").Process(target=killed_ingest, args=(tmp_path, "published"))
    process.start()
    try:
        process.join(5)
        check(not process.is_alive() and process.exitcode == -signal.SIGKILL)
    finally:
        if process.is_alive():
            process.kill()
            process.join(2)
    (tmp_path / "killed.sock").unlink()
    connection = sqlite3.connect(tmp_path / "killed/metadata.sqlite")
    try:
        charged = connection.execute("SELECT charged FROM objects").fetchall()
        connection.execute("DELETE FROM batch_members WHERE recipient='second'")
        if corruption == "truncated_batch":
            connection.execute("UPDATE ingest_batches SET members=?", ('["first"]',))
        elif corruption == "foreign_owner":
            object_id = connection.execute("SELECT id FROM objects").fetchone()[0]
            connection.execute("INSERT INTO ingest_batches VALUES('other',?,?,'preparing')", (object_id, '["second"]'))
            connection.execute("INSERT INTO batch_members VALUES('other',?,'second',1)", (object_id,))
        connection.commit()
        with pytest.raises(StoreError) as error, fixture_store(tmp_path, root="killed"):
            pass
        check(error.value.code == Code.RECOVERY)
        check(connection.execute("SELECT DISTINCT state FROM holds").fetchall() == [("preparing",)])
        check(connection.execute("SELECT charged FROM objects").fetchall() == charged)
        check(connection.execute("SELECT phase FROM objects").fetchall() == [("preparing",)])
    finally:
        connection.close()
    check(next((tmp_path / "killed/objects").glob("*/original.eml")).read_bytes() == DATA)


def test_fsync_failure_preserves_complete_only_copy(tmp_path, monkeypatch):
    with fixture_store(tmp_path) as (store, session, *_):
        original_sync = os.fsync

        def fail_sync(descriptor):
            if str((tmp_path / f"/proc/self/fd/{descriptor}").readlink()).endswith("original.part"):
                raise OSError(errno.ENOSPC, "Synthetic full disk")
            original_sync(descriptor)

        with monkeypatch.context() as patch:
            patch.setattr(os, "fsync", fail_sync)
            with pytest.raises(StoreError) as error:
                store.ingest(session, command(), io.BytesIO(DATA))
            check(error.value.code == Code.UNAVAILABLE)
        check(next((tmp_path / "store/objects").glob("*/original.part")).read_bytes() == DATA)
        check(len(store.reconcile(session)) == 1)


def test_bad_original_digest_is_never_returned(tmp_path):
    with fixture_store(tmp_path) as (store, session, *_):
        result = store.ingest(session, command(), io.BytesIO(DATA))
        path = tmp_path / "store/objects" / result.object_id / "original.eml"
        path.write_bytes(b"x" * len(DATA))
        with pytest.raises(StoreError) as error:
            store.open_original(session, "tenant", result.object_id, "recipient")
        check(error.value.code == Code.INTEGRITY)
        check(len(store.reconcile(session)) == 1)


def test_repeated_error_reconciliation_preserves_original_phase(tmp_path):
    with fixture_store(tmp_path) as (store, session, *_):
        result = store.ingest(session, command(), io.BytesIO(DATA))
        path = tmp_path / "store/objects" / result.object_id / "original.eml"
        path.unlink()
        check(store.reconcile(session) == (result.object_id,))
        check(store.reconcile(session) == (result.object_id,))
        connection = sqlite3.connect(tmp_path / "store/metadata.sqlite")
        try:
            check(connection.execute("SELECT prior_state FROM holds").fetchall() == [("held",)])
        finally:
            connection.close()


def test_lowered_restored_usage_refuses_new_intake(tmp_path):
    with fixture_store(tmp_path) as (store, session, *_):
        store.ingest(session, command(), io.BytesIO(DATA))
        connection = sqlite3.connect(tmp_path / "store/metadata.sqlite")
        try:
            connection.execute("UPDATE objects SET charged=0")
            connection.commit()
            with pytest.raises(StoreError) as error:
                store.ingest(session, command("novel"), io.BytesIO(DATA))
            check(error.value.code == Code.RECOVERY)
            check(connection.execute("SELECT count(*) FROM holds").fetchone()[0] == 1)
        finally:
            connection.close()


def test_physical_wal_peak_stays_within_reserved_allowance(tmp_path, monkeypatch):
    with fixture_store(tmp_path) as (store, session, *_):
        peaks = []
        original_checkpoint = database.checkpoint_truncate

        def measured_checkpoint(connection):
            path = tmp_path / "store/metadata.sqlite-wal"
            peaks.append(path.stat().st_size if path.exists() else 0)
            return original_checkpoint(connection)

        monkeypatch.setattr(database, "checkpoint_truncate", measured_checkpoint)
        check(store.ingest(session, command("first", "second"), io.BytesIO(DATA)).held)
        check(any(peaks) and max(peaks) <= Limits().wal_bytes)
        connection = sqlite3.connect(tmp_path / "store/metadata.sqlite")
        try:
            check(connection.execute("PRAGMA foreign_key_check").fetchall() == [])
            check(connection.execute("PRAGMA integrity_check").fetchall() == [("ok",)])
        finally:
            connection.close()


def test_two_store_writers_share_quota_and_original(tmp_path):
    limits = replace(Limits(), tenant_holds=1)
    with fixture_store(tmp_path, limits) as fixture:
        store, session, policy, *_ = fixture
        other = Store(tmp_path / "store", limits, policy)
        start = threading.Barrier(2)
        outcomes = []

        def ingest_one(target, recipient):
            start.wait(timeout=2)
            try:
                outcomes.append(target.ingest(session, command(recipient), io.BytesIO(DATA)).held)
            except StoreError as error:
                outcomes.append(error.code)

        threads = [
            threading.Thread(target=ingest_one, args=(target, recipient))
            for target, recipient in ((store, "first"), (other, "second"))
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(5)
            check(not thread.is_alive())
        check(outcomes.count(True) == 1 and outcomes.count(Code.LIMIT) == 1)
        other.close()
        check(next((tmp_path / "store/objects").glob("*/original.eml")).read_bytes() == DATA)


def test_invalid_session_body_and_revoked_session_denied(tmp_path):
    with fixture_store(tmp_path) as (store, session, policy, *_):
        for value in ({"uid": os.getuid()}, session):
            if value is session:
                policy.revoke(session)
            with pytest.raises(StoreError) as error:
                store.ingest(value, command(), io.BytesIO(DATA))
            check(error.value.code == Code.DENIED)


def test_same_root_instances_enforce_combined_reader_limit(tmp_path):
    limits = replace(Limits(), readers=1)
    with fixture_store(tmp_path, limits) as (store, session, policy, *_):
        result = store.ingest(session, command(), io.BytesIO(DATA))
        with Store(tmp_path / "store", limits, policy) as other:
            with store.open_original(session, "tenant", result.object_id, "recipient"):
                with pytest.raises(StoreError) as error:
                    other.open_original(session, "tenant", result.object_id, "recipient")
                check(error.value.code == Code.BUSY)
            with other.open_original(session, "tenant", result.object_id, "recipient") as content:
                check(content.read() == DATA)


def test_same_root_waiting_writer_fences_sibling_readers(tmp_path, monkeypatch):
    with fixture_store(tmp_path) as (store, session, policy, *_):
        result = store.ingest(session, command(), io.BytesIO(DATA))
        with Store(tmp_path / "store", Limits(), policy) as other:
            content = other.open_original(session, "tenant", result.object_id, "recipient")
            waiting = threading.Event()
            original_lock = Files.lock
            outcomes = []

            def observed_lock(files, *, shared, seconds):
                if not shared:
                    waiting.set()
                return original_lock(files, shared=shared, seconds=seconds)

            monkeypatch.setattr(Files, "lock", observed_lock)

            def write_new_recipient():
                try:
                    outcomes.append(store.ingest(session, command("new"), io.BytesIO(DATA)).held)
                except StoreError as error:
                    outcomes.append(error.code)

            worker = threading.Thread(target=write_new_recipient)
            worker.start()
            try:
                check(waiting.wait(2))
                with pytest.raises(StoreError) as error:
                    other.open_original(session, "tenant", result.object_id, "recipient")
                check(error.value.code == Code.BUSY)
            finally:
                content.close()
                content.join()
                worker.join(5)
            check(not worker.is_alive() and outcomes == [True])


def test_sibling_reader_expiry_allows_waiting_writer(tmp_path, monkeypatch):
    limits = replace(Limits(), read_seconds=0.05)
    with fixture_store(tmp_path, limits) as (store, session, policy, *_):
        result = store.ingest(session, command(), io.BytesIO(DATA))
        with Store(tmp_path / "store", limits, policy) as other:
            content = other.open_original(session, "tenant", result.object_id, "recipient")
            waiting = threading.Event()
            original_lock = Files.lock

            def observed_lock(files, *, shared, seconds):
                if not shared:
                    waiting.set()
                return original_lock(files, shared=shared, seconds=seconds)

            monkeypatch.setattr(Files, "lock", observed_lock)
            result_box = []
            worker = threading.Thread(
                target=lambda: result_box.append(store.ingest(session, command("new"), io.BytesIO(DATA)).held)
            )
            worker.start()
            try:
                check(waiting.wait(2))
                content.join()
                worker.join(5)
                check(not worker.is_alive() and result_box == [True])
                with pytest.raises(StoreError) as error:
                    content.read()
                check(error.value.code == Code.EXPIRED)
            finally:
                content.close()
                worker.join(5)


@pytest.mark.parametrize("artifact", ["fifo", "symlink", "hardlink", "mode", "owner", "unknown"])
def test_root_journal_rejected_before_any_sqlite_access(tmp_path, monkeypatch, artifact):
    root = tmp_path / "store"
    root.mkdir(mode=0o700)
    database_path = root / "metadata.sqlite"
    connection = sqlite3.connect(database_path)
    connection.execute("CREATE TABLE foreign_data(value TEXT)")
    connection.close()
    database_path.chmod(0o600)
    original_database = database_path.read_bytes()
    external = tmp_path / "external"
    external.write_bytes(b"external unchanged")
    external.chmod(0o600)
    journal = root / ("unknown" if artifact == "unknown" else "metadata.sqlite-journal")
    if artifact == "fifo":
        os.mkfifo(journal, 0o600)
    elif artifact == "symlink":
        journal.symlink_to(external)
    elif artifact == "hardlink":
        os.link(external, journal)
    else:
        journal.write_bytes(b"not a supported journal")
        journal.chmod(0o644 if artifact == "mode" else 0o600)
        if artifact == "owner" and os.getuid() == 0:
            os.chown(journal, 65534, 65534)
    opened = []

    def forbidden_connect(*args, **kwargs):
        opened.append((args, kwargs))
        pytest.fail("SQLite must not open an unknown root artifact")

    monkeypatch.setattr(database, "connect", forbidden_connect)
    errors = []

    def open_store():
        try:
            with fixture_store(tmp_path):
                pytest.fail("Unsupported journal accepted")
        except StoreError as error:
            errors.append(error.code)

    worker = threading.Thread(target=open_store)
    worker.start()
    worker.join(2)
    check(not worker.is_alive() and errors == [Code.RECOVERY] and not opened)
    check(database_path.read_bytes() == original_database)
    check(external.read_bytes() == b"external unchanged")


def killed_recipient_addition(tmp_path):
    with fixture_store(tmp_path, root="addition") as (store, session, *_):
        store.ingest(session, command("first", "second"), io.BytesIO(DATA))

        def kill_before_finish(*args, **kwargs):
            del args, kwargs
            os.kill(os.getpid(), signal.SIGKILL)

        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(Store, "_finish", kill_before_finish)
            store.ingest(session, command("first", "third"), io.BytesIO(DATA))


def test_later_recipient_batch_recovers_without_initial_manifest_authority(tmp_path):
    process = multiprocessing.get_context("fork").Process(target=killed_recipient_addition, args=(tmp_path,))
    process.start()
    try:
        process.join(5)
        check(not process.is_alive() and process.exitcode == -signal.SIGKILL)
    finally:
        if process.is_alive():
            process.kill()
            process.join(2)
    (tmp_path / "addition.sock").unlink()
    with fixture_store(tmp_path, root="addition") as (store, session, *_):
        result = store.ingest(session, command("first", "second", "third"), io.BytesIO(DATA))
        check(result.held)
        with store.open_original(session, "tenant", result.object_id, "third") as content:
            check(content.read() == DATA)


def admission_child(tmp_path, limits, channel):
    with socket.socket(socket.AF_UNIX) as listener, socket.socket(socket.AF_UNIX) as client:
        listener.bind(str(tmp_path / f"{multiprocessing.current_process().name}.sock"))
        listener.listen()
        client.connect(listener.getsockname())
        accepted, _ = listener.accept()
        with accepted:
            policy = CallerPolicy(
                (Grant(os.getuid(), frozenset({"tenant"}), frozenset({"ingest", "read", "maintain"})),)
            )
            session = policy.register_accepted(listener, accepted)
            with Store(tmp_path / "store", limits, policy) as store:
                channel.send("ready")
                action, object_id = channel.recv()
                if action == "gate_reader":
                    original = file_module.record_lock

                    def paused_reader(descriptor, kind, start, length=1):
                        acquired = (
                            original(descriptor, kind, start, length)
                            if length != 1
                            else original(descriptor, kind, start)
                        )
                        if (
                            acquired
                            and kind == file_module.fcntl.F_UNLCK
                            and start == file_module.INTENT_START
                            and length == file_module.WRITER_SLOTS
                        ):
                            channel.send("reader_gate_held")
                            channel.recv()
                        return acquired

                    with pytest.MonkeyPatch.context() as patch:
                        patch.setattr(file_module, "record_lock", paused_reader)
                        with store.open_original(session, "tenant", object_id, "recipient"):
                            channel.send("reading")
                            channel.recv()
                elif action == "reader":
                    with store.open_original(session, "tenant", object_id, "recipient"):
                        channel.send("reading")
                        channel.recv()
                else:
                    original = file_module.record_lock

                    notified = False

                    def observed(descriptor, kind, start, length=1):
                        nonlocal notified
                        acquired = (
                            original(descriptor, kind, start, length)
                            if length != 1
                            else original(descriptor, kind, start)
                        )
                        if (
                            action == "waiting_writer"
                            and not notified
                            and not acquired
                            and kind == (file_module.fcntl.F_WRLCK)
                            and start == 0
                        ):
                            notified = True
                            channel.send("writer_pending_before_gate")
                        if acquired and kind == file_module.fcntl.F_WRLCK and start == 0 and action != "waiting_writer":
                            channel.send("writer_announced")
                        return acquired

                    with pytest.MonkeyPatch.context() as patch:
                        patch.setattr(file_module, "record_lock", observed)
                        result = store.ingest(session, command("new"), io.BytesIO(DATA))
                        channel.send(result.held)
                channel.send("finished")


@contextmanager
def admission_process(tmp_path, limits, name="child"):
    context = multiprocessing.get_context("spawn")
    parent, child = context.Pipe()
    process = context.Process(target=admission_child, args=(tmp_path, limits, child), name=name)
    process.start()
    child.close()
    try:
        check(parent.poll(5) and parent.recv() == "ready")
        yield process, parent
    finally:
        if process.is_alive():
            process.kill()
        process.join(5)
        parent.close()


def test_cross_process_reader_ceiling_and_kill_release(tmp_path):
    limits = replace(Limits(), readers=1)
    with fixture_store(tmp_path, limits) as (store, session, *_):
        result = store.ingest(session, command(), io.BytesIO(DATA))
        with admission_process(tmp_path, limits) as (process, channel):
            channel.send(("reader", result.object_id))
            check(channel.poll(5) and channel.recv() == "reading")
            with pytest.raises(StoreError) as error:
                store.open_original(session, "tenant", result.object_id, "recipient")
            check(error.value.code == Code.BUSY)
            process.kill()
            process.join(5)
            check(process.exitcode == -signal.SIGKILL)
            with store.open_original(session, "tenant", result.object_id, "recipient") as content:
                check(content.read() == DATA)


@pytest.mark.parametrize("finish", ["close", "expiry", "kill_writer"])
def test_cross_process_waiting_writer_fence_and_release(tmp_path, finish):
    limits = replace(Limits(), readers=2, read_seconds=0.5 if finish == "expiry" else 30.0)
    with fixture_store(tmp_path, limits) as (store, session, *_):
        result = store.ingest(session, command(), io.BytesIO(DATA))
        with admission_process(tmp_path, limits) as (process, channel):
            content = store.open_original(session, "tenant", result.object_id, "recipient")
            try:
                channel.send(("writer", result.object_id))
                check(channel.poll(5) and channel.recv() == "writer_announced")
                with pytest.raises(StoreError) as error:
                    store.open_original(session, "tenant", result.object_id, "recipient")
                check(error.value.code == Code.BUSY)
                if finish == "kill_writer":
                    process.kill()
                    process.join(5)
                    check(process.exitcode == -signal.SIGKILL)
                    with store.open_original(session, "tenant", result.object_id, "recipient") as again:
                        check(again.read() == DATA)
                else:
                    if finish == "expiry":
                        content.join()
                        with pytest.raises(StoreError) as error:
                            content.read()
                        check(error.value.code == Code.EXPIRED)
                    else:
                        content.close()
                    check(channel.poll(5) and channel.recv() is True)
                    check(channel.poll(5) and channel.recv() == "finished")
                    process.join(5)
                    check(process.exitcode == 0)
            finally:
                content.close()
                content.join()


def test_reader_configuration_is_persisted_and_not_overwritten(tmp_path):
    limits = replace(Limits(), readers=1)
    with fixture_store(tmp_path, limits) as (store, session, policy, *_):
        original = (tmp_path / "store/store.lock").read_bytes()
        with pytest.raises(StoreError) as error:
            Store(tmp_path / "store", replace(limits, readers=2), policy)
        check(error.value.code == Code.CONFLICT)
        check((tmp_path / "store/store.lock").read_bytes() == original)
        check(store.ingest(session, command(), io.BytesIO(DATA)).held)


def test_content_admission_repeated_close_does_not_leak_descriptors(tmp_path):
    limits = replace(Limits(), readers=1)
    with fixture_store(tmp_path, limits) as (store, session, *_):
        result = store.ingest(session, command(), io.BytesIO(DATA))
        with admission_process(tmp_path, limits) as (process, channel):
            before = len(list((tmp_path / "/proc/self/fd").iterdir()))
            for _ in range(5):
                with store.open_original(session, "tenant", result.object_id, "recipient") as content:
                    check(content.read() == DATA)
            check(len(list((tmp_path / "/proc/self/fd").iterdir())) == before)
            channel.send(("reader", result.object_id))
            check(channel.poll(5) and channel.recv() == "reading")
            channel.send("close")
            check(channel.poll(5) and channel.recv() == "finished")
            process.join(5)
            check(process.exitcode == 0)
            with store.open_original(session, "tenant", result.object_id, "recipient") as content:
                check(content.read() == DATA)


def test_closing_unrelated_lock_descriptor_does_not_release_reader_slot(tmp_path):
    limits = replace(Limits(), readers=1)
    with fixture_store(tmp_path, limits) as (store, session, *_):
        result = store.ingest(session, command(), io.BytesIO(DATA))
        with store.open_original(session, "tenant", result.object_id, "recipient"):
            with store.files.leaf(store.files.root, "store.lock"):
                pass
            with pytest.raises(StoreError) as error:
                store.files.lock(shared=True, seconds=limits.lock_seconds)
            check(error.value.code == Code.BUSY)


@pytest.mark.parametrize("finish", ["complete", "kill_waiting_writer"])
def test_pending_writer_fences_third_process_before_exclusive_gate(tmp_path, finish):
    limits = replace(Limits(), readers=3)
    with fixture_store(tmp_path, limits) as (store, session, *_):
        result = store.ingest(session, command(), io.BytesIO(DATA))
        with (
            admission_process(tmp_path, limits, "reader") as (reader, reader_channel),
            admission_process(tmp_path, limits, "writer") as (writer, writer_channel),
        ):
            reader_channel.send(("gate_reader", result.object_id))
            check(reader_channel.poll(5) and reader_channel.recv() == "reader_gate_held")
            writer_channel.send(("waiting_writer", result.object_id))
            check(writer_channel.poll(5) and writer_channel.recv() == "writer_pending_before_gate")
            with pytest.raises(StoreError) as error:
                store.open_original(session, "tenant", result.object_id, "recipient")
            check(error.value.code == Code.BUSY)
            if finish == "kill_waiting_writer":
                writer.kill()
                writer.join(5)
                check(writer.exitcode == -signal.SIGKILL)
                with store.open_original(session, "tenant", result.object_id, "recipient") as again:
                    check(again.read() == DATA)
            reader_channel.send("finish_admission")
            check(reader_channel.poll(5) and reader_channel.recv() == "reading")
            reader_channel.send("close")
            check(reader_channel.poll(5) and reader_channel.recv() == "finished")
            reader.join(5)
            check(reader.exitcode == 0)
            if finish == "complete":
                check(writer_channel.poll(5) and writer_channel.recv() is True)
                check(writer_channel.poll(5) and writer_channel.recv() == "finished")
                writer.join(5)
                check(writer.exitcode == 0)


def test_full_writer_intent_capacity_is_bounded_and_released(tmp_path):
    limits = replace(Limits(), lock_seconds=0.01)
    with fixture_store(tmp_path, limits) as (store, session, *_):
        with store.files.leaf(store.files.root, "store.lock", create=True) as descriptor:
            check(
                file_module.record_lock(
                    descriptor, file_module.fcntl.F_WRLCK, file_module.INTENT_START, file_module.WRITER_SLOTS
                )
            )
            with pytest.raises(StoreError) as error:
                store.ingest(session, command(), io.BytesIO(DATA))
            check(error.value.code == Code.BUSY)
        check(store.ingest(session, command(), io.BytesIO(DATA)).held)


def test_older_admission_record_is_rejected_without_replacement(tmp_path):
    with fixture_store(tmp_path) as (store, session, policy, *_):
        check(store.ingest(session, command(), io.BytesIO(DATA)).held)
        lock_file = tmp_path / "store/store.lock"
        older = b"quarantine-admission-v1:8\n"
        lock_file.write_bytes(older)
        with pytest.raises(StoreError) as error:
            Store(tmp_path / "store", Limits(), policy)
        check(error.value.code == Code.CONFLICT)
        check(lock_file.read_bytes() == older)
