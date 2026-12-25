#!/usr/bin/env python3
#
# tests/quarantine/test_crashes.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

import errno
import io
import multiprocessing
import os
import signal
import sqlite3
import stat
from contextlib import contextmanager, suppress
from dataclasses import replace
from pathlib import Path

import pytest

from app.quarantine.files import Files
from app.quarantine.models import Code, Limits, StoreError
from app.quarantine.store import Store
from tests.quarantine.test_store import DATA, check, command, fixture_store

STAGES = (
    "reservation_before",
    "reservation_after",
    "directory_before",
    "directory_after",
    "write_before",
    "partial_write_after",
    "write_after",
    "eof_before",
    "eof_after",
    "original_sync_before",
    "original_sync_after",
    "manifest_write_before",
    "manifest_write_after",
    "manifest_sync_before",
    "manifest_sync_after",
    "rename_before",
    "rename_after",
    "publication_sync_before",
    "publication_sync_after",
    "parent_sync_before",
    "parent_sync_after",
    "hold_commit_before",
    "hold_commit_after",
    "reply_after",
    "reservation_precommit",
    "reservation_checkpoint_before",
    "reservation_checkpoint_after",
    "hold_precommit",
    "hold_checkpoint_before",
    "hold_checkpoint_after",
    "manifest_open_before",
    "manifest_open_after",
)


def kill_now():
    os.kill(os.getpid(), signal.SIGKILL)


def path_of(descriptor):
    return str(Path(f"/proc/self/fd/{descriptor}").readlink())


def phase_wrapper(stage, kind, original):
    def call(*args, **kwargs):
        if stage == kind + "_before":
            kill_now()
        result = original(*args, **kwargs)
        if stage == kind + "_after":
            kill_now()
        return result

    return call


def crash_hooks(stage):
    reserve_name, finish_name = "_reserve", "_finish"
    reserve, directory, write, sync, rename, finish = (
        getattr(Store, reserve_name),
        Files.directory,
        os.write,
        os.fsync,
        os.rename,
        getattr(Store, finish_name),
    )
    published = [False]

    def object_directory(files, parent, name, **kwargs):
        target = parent == files.objects and kwargs.get("create")
        if target and stage == "directory_before":
            kill_now()
        result = directory(files, parent, name, **kwargs)
        if target and stage == "directory_after":
            kill_now()
        return result

    def file_write(descriptor, data):
        path = path_of(descriptor)
        kind = (
            "manifest_write"
            if path.endswith("manifest.json")
            else "write"
            if path.endswith("original.part")
            else "other"
        )
        if stage == kind + "_before":
            kill_now()
        if kind == "write" and stage == "partial_write_after":
            write(descriptor, data[:7])
            kill_now()
        result = write(descriptor, data)
        if stage == kind + "_after":
            kill_now()
        return result

    def file_sync(descriptor):
        path = path_of(descriptor)
        if path.endswith("original.part"):
            kind = "original_sync"
        elif path.endswith("manifest.json"):
            kind = "manifest_sync"
        elif published[0]:
            kind = "parent_sync" if path.endswith("/objects") else "publication_sync"
        else:
            kind = "other"
        if stage == kind + "_before":
            kill_now()
        result = sync(descriptor)
        if stage == kind + "_after":
            kill_now()
        return result

    def publication(*args, **kwargs):
        if stage == "rename_before":
            kill_now()
        result = rename(*args, **kwargs)
        published[0] = True
        if stage == "rename_after":
            kill_now()
        return result

    return (
        (Store, reserve_name, phase_wrapper(stage, "reservation", reserve)),
        (Files, "directory", object_directory),
        (os, "write", file_write),
        (os, "fsync", file_sync),
        (os, "rename", publication),
        (Store, finish_name, phase_wrapper(stage, "hold_commit", finish)),
    )


def crash_ingest(tmp_path, stage):
    with fixture_store(tmp_path, root="crash") as (store, session, *_), pytest.MonkeyPatch.context() as patch:

        class Original(io.BytesIO):
            def read(self, size=-1):
                if self.tell() == len(DATA) and stage == "eof_before":
                    kill_now()
                data = super().read(size)
                if not data and stage == "eof_after":
                    kill_now()
                return data

        for target, name, replacement in crash_hooks(stage):
            patch.setattr(target, name, replacement)
        original_transaction = store.database.transaction
        original_checkpoint = store.database.checkpoint
        original_open = os.open

        @contextmanager
        def transaction(connection):
            with original_transaction(connection):
                yield
                row = connection.execute("SELECT phase FROM objects").fetchone()
                kind = "hold" if row and row[0] == "ready" else "reservation"
                if stage == kind + "_precommit":
                    kill_now()

        def checkpoint(connection):
            row = connection.execute("SELECT phase FROM objects").fetchone()
            kind = "hold" if row and row[0] == "ready" else "reservation"
            if stage == kind + "_checkpoint_before":
                kill_now()
            result = original_checkpoint(connection)
            if stage == kind + "_checkpoint_after":
                kill_now()
            return result

        def open_file(name, *args, **kwargs):
            if name == "manifest.json" and stage == "manifest_open_before":
                kill_now()
            result = original_open(name, *args, **kwargs)
            if name == "manifest.json" and stage == "manifest_open_after":
                kill_now()
            return result

        patch.setattr(store.database, "transaction", transaction)
        patch.setattr(store.database, "checkpoint", checkpoint)
        patch.setattr(os, "open", open_file)
        result = store.ingest(session, command("first", "second"), Original(DATA))
        if stage == "reply_after" and result.held:
            kill_now()


@pytest.mark.parametrize("stage", STAGES)
def test_ingest_process_kill_at_every_durable_boundary(tmp_path, stage):
    process = multiprocessing.get_context("spawn").Process(target=crash_ingest, args=(tmp_path, stage))
    process.start()
    try:
        process.join(8)
        check(not process.is_alive() and process.exitcode == -signal.SIGKILL)
    finally:
        if process.is_alive():
            process.kill()
            process.join(2)
    (tmp_path / "crash.sock").unlink()
    root = tmp_path / "crash"
    connection = sqlite3.connect(root / "metadata.sqlite")
    before = connection.execute("SELECT charged FROM objects").fetchall()
    connection.close()
    originals = {path: path.read_bytes() for path in (root / "objects").glob("*/original.*")}
    complete = any(path.name == "original.eml" for path in originals)
    with fixture_store(tmp_path, root="crash") as (store, session, *_):
        if complete or not before:
            result = store.ingest(session, command("first", "second"), io.BytesIO(DATA))
            check(result.held and len(result.members) == len(("first", "second")))
            with store.open_original(session, "tenant", result.object_id, "first") as content:
                check(content.read() == DATA)
        else:
            with pytest.raises(StoreError) as error:
                store.ingest(session, command("first", "second"), io.BytesIO(DATA))
            check(error.value.code == Code.RECOVERY)
        if before:
            connection = sqlite3.connect(root / "metadata.sqlite")
            check(connection.execute("SELECT charged FROM objects").fetchall() == before)
            check(connection.execute("SELECT count(*) FROM holds").fetchone()[0] == len(("first", "second")))
            check(
                connection.execute("SELECT DISTINCT state FROM holds").fetchall()
                == [("held" if complete else "error",)]
            )
            connection.close()
    for path, data in originals.items():
        check(path.read_bytes() == data)
    if stage == "write_before":
        check(list(originals.values()) == [b""])
    elif stage == "partial_write_after":
        check(list(originals.values()) == [DATA[:7]])
    elif originals:
        check(all(data == DATA for data in originals.values()))


def io_hooks(tmp_path, store, failure):
    original_write, original_sync = os.write, os.fsync
    original_transaction = store.database.transaction
    original_checkpoint = store.database.checkpoint
    error_message = "Synthetic ingest durability failure"

    def write(descriptor, data):
        if path_of(descriptor).endswith("original.part"):
            original_write(descriptor, data[:7])
            raise OSError(errno.ENOSPC, error_message)
        return original_write(descriptor, data)

    def sync(descriptor):
        path = path_of(descriptor)
        target = (
            (failure == "original_sync" and path.endswith("original.part"))
            or (failure == "manifest_sync" and path.endswith("manifest.json"))
            or (
                failure == "publication_sync"
                and stat.S_ISDIR(os.fstat(descriptor).st_mode)
                and any((tmp_path / "store/objects").glob("*/original.eml"))
            )
        )
        if target:
            raise OSError(errno.EIO, error_message)
        return original_sync(descriptor)

    def rename(*args, **kwargs):
        del args, kwargs
        raise OSError(errno.EIO, error_message)

    @contextmanager
    def transaction(connection):
        with original_transaction(connection):
            yield
            state = connection.execute("SELECT phase FROM objects").fetchone()[0]
            if state == ("ready" if failure == "hold_commit" else "preparing"):
                raise sqlite3.OperationalError(error_message)

    def checkpoint(connection):
        row = connection.execute("SELECT phase FROM objects").fetchone()
        if row and row[0] == "ready":
            raise OSError(errno.EIO, error_message)
        return original_checkpoint(connection)

    if failure == "write":
        return os, "write", write
    if failure == "rename":
        return os, "rename", rename
    if failure.endswith("commit"):
        return store.database, "transaction", transaction
    if failure == "hold_checkpoint":
        return store.database, "checkpoint", checkpoint
    return os, "fsync", sync


@pytest.mark.parametrize(
    "failure",
    [
        "write",
        "original_sync",
        "manifest_sync",
        "rename",
        "publication_sync",
        "reservation_commit",
        "hold_commit",
        "hold_checkpoint",
    ],
)
def test_ingest_io_failures_never_acknowledge_or_destroy_complete_copy(tmp_path, monkeypatch, failure):
    with fixture_store(tmp_path) as (store, session, *_):
        with monkeypatch.context() as patch:
            patch.setattr(*io_hooks(tmp_path, store, failure))
            with pytest.raises(StoreError) as error:
                store.ingest(session, command(), io.BytesIO(DATA))
            check(error.value.code == Code.UNAVAILABLE)
        snapshots = {path: path.read_bytes() for path in (tmp_path / "store/objects").glob("*/original.*")}
        connection = sqlite3.connect(tmp_path / "store/metadata.sqlite")
        charged = connection.execute("SELECT charged FROM objects").fetchall()
        connection.close()
        store.reconcile(session)
        if failure in ("publication_sync", "hold_commit", "hold_checkpoint", "reservation_commit"):
            check(store.ingest(session, command(), io.BytesIO(DATA)).held)
        else:
            with pytest.raises(StoreError):
                store.ingest(session, command(), io.BytesIO(DATA))
        for path, data in snapshots.items():
            check(path.read_bytes() == data)
        if charged:
            connection = sqlite3.connect(tmp_path / "store/metadata.sqlite")
            check(connection.execute("SELECT charged FROM objects").fetchall() == charged)
            connection.close()


@pytest.mark.parametrize("hostile", ["fifo", "symlink", "hardlink", "mode"])
def test_incomplete_original_reconciliation_preserves_hostile_artifacts_without_read(tmp_path, hostile):
    with fixture_store(tmp_path) as (store, session, *_):
        with pytest.raises(StoreError):
            store.ingest(session, command(), io.BytesIO(b"partial"))
        path = next((tmp_path / "store/objects").glob("*/original.part"))
        if hostile == "fifo":
            path.unlink()
            os.mkfifo(path, 0o600)
        elif hostile == "symlink":
            path.unlink()
            path.symlink_to(tmp_path / "outside")
        elif hostile == "hardlink":
            os.link(path, tmp_path / "link")
        else:
            path.chmod(0o644)
        check(store.reconcile(session) == (path.parent.name,))
        check(path.is_symlink() or path.exists())
        with pytest.raises(StoreError) as error:
            store.open_original(session, "tenant", path.parent.name, "recipient")
        check(error.value.code == Code.DENIED)


def test_short_writes_are_completed_before_hold_acknowledgement(tmp_path, monkeypatch):
    original_write = os.write

    def short_write(descriptor, data):
        return original_write(descriptor, data[:3])

    with fixture_store(tmp_path) as (store, session, *_), monkeypatch.context() as patch:
        patch.setattr(os, "write", short_write)
        result = store.ingest(session, command(), io.BytesIO(DATA))
        check(result.held)
        with store.open_original(session, "tenant", result.object_id, "recipient") as content:
            check(content.read() == DATA)


def test_metadata_leaf_creation_sync_failure_closes_descriptor_and_preserves_original(tmp_path, monkeypatch):
    original_sync = os.fsync
    failure = "Synthetic metadata creation directory sync failure"
    with fixture_store(tmp_path) as (store, session, *_):
        before = len(list(Path("/proc/self/fd").iterdir()))

        def directory_sync(descriptor):
            if stat.S_ISDIR(os.fstat(descriptor).st_mode):
                directory = Path(path_of(descriptor))
                if (directory / "manifest.json").exists() and (directory / "original.part").exists():
                    raise OSError(errno.EIO, failure)
            original_sync(descriptor)

        with monkeypatch.context() as patch:
            patch.setattr(os, "fsync", directory_sync)
            with pytest.raises(StoreError) as error:
                store.ingest(session, command(), io.BytesIO(DATA))
            check(error.value.code == Code.UNAVAILABLE)
        check(len(list(Path("/proc/self/fd").iterdir())) == before)
        check(next((tmp_path / "store/objects").glob("*/original.part")).read_bytes() == DATA)
        check(len(store.reconcile(session)) == 1)


@pytest.mark.parametrize("target", ["child", "parent"])
@pytest.mark.parametrize("interrupted", [False, True])
def test_directory_validation_failure_closes_descriptor_and_preserves_bytes(tmp_path, monkeypatch, target, interrupted):
    root = tmp_path / "store"
    root.mkdir(mode=0o700)
    files = Files(root)
    child = root / "objects" / "held"
    child.mkdir(mode=0o700)
    original = child / "original.part"
    original.write_bytes(DATA)
    fstat = os.fstat
    failure = SystemExit(0) if interrupted else OSError(errno.EIO, "Synthetic directory validation failure")
    opened = []

    def validation(descriptor):
        if path_of(descriptor) == str(child):
            opened.append(descriptor)
            if target == "child":
                raise failure
        if descriptor == files.objects and target == "parent":
            raise failure
        return fstat(descriptor)

    try:
        before = len(list(Path("/proc/self/fd").iterdir()))
        with monkeypatch.context() as patch:
            patch.setattr(os, "fstat", validation)
            with pytest.raises(type(failure)) as error:
                files.directory(files.objects, child.name)
            check(error.value is failure)
        check(len(list(Path("/proc/self/fd").iterdir())) == before)
        check(original.read_bytes() == DATA)
        with pytest.raises(OSError) as error:
            fstat(opened[0])
        check(error.value.errno == errno.EBADF)
    finally:
        for descriptor in opened:
            with suppress(OSError):
                os.close(descriptor)
        files.close()


@pytest.mark.parametrize("limit", ["holds", "inodes", "message"])
def test_admission_resource_limits_refuse_before_file_growth(tmp_path, limit):
    limits = replace(
        Limits(),
        **(
            {"holds": 1}
            if limit == "holds"
            else {"inodes": 12}
            if limit == "inodes"
            else {"message_bytes": len(DATA) - 1}
        ),
    )
    with fixture_store(tmp_path, limits) as (store, session, *_):
        with pytest.raises(StoreError) as error:
            store.ingest(session, command("first", "second"), io.BytesIO(DATA))
        check(error.value.code == (Code.INVALID if limit == "message" else Code.LIMIT))
        check(not list((tmp_path / "store/objects").iterdir()))
        connection = sqlite3.connect(tmp_path / "store/metadata.sqlite")
        check(connection.execute("SELECT count(*) FROM objects").fetchone()[0] == 0)
        connection.close()
