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

from app.quarantine.access import CallerPolicy, Grant
from app.quarantine.models import Code, Ingest, Limits, QueueIdentity, StoreError
from app.quarantine.store import Store

DATA = b"From: sender@example.test\r\n\r\ncomplete original\x00bytes"


def check(condition):
    if not condition:
        pytest.fail("Quarantine contract assertion failed")


def command(*recipients, tenant="tenant", data=DATA, queue="queue"):
    return Ingest(tenant, tuple(recipients or ("recipient",)), QueueIdentity("producer", "epoch", queue),
                  len(data), hashlib.sha256(data).hexdigest())


@contextmanager
def fixture_store(tmp_path, limits=None, *, root="store"):
    with socket.socket(socket.AF_UNIX) as listener, socket.socket(socket.AF_UNIX) as client:
        listener.bind(str(tmp_path / f"{root}.sock"))
        listener.listen()
        client.connect(listener.getsockname())
        accepted, _ = listener.accept()
        with accepted:
            policy = CallerPolicy((Grant(os.getuid(), frozenset({"tenant"}),
                                        frozenset({"ingest", "read", "maintain"})),))
            session = policy.register_accepted(listener, accepted)
            with Store(tmp_path / root, limits or Limits(), policy) as store:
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
    limits = replace(Limits(), metadata_pages=64, lifecycle_bytes=65536)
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
