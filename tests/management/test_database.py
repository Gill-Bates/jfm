#!/usr/bin/env python3
#
# tests/management/test_database.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Private toolkit connection, exact-schema refusal and FastAPI database lifespan."""

import asyncio
import os
import secrets
import shutil
import sqlite3
import stat
import threading
import unittest
from contextlib import closing
from pathlib import Path

import pytest
from gillbates_sqlite_toolkit import BackupVerificationError, InsecurePathError, keyed_digest, verify_keyed_digest

from app.manager import database as database_module
from app.manager.access import SYSTEM
from app.manager.app import create_app
from app.manager.database import close_store, manager_snapshot, open_store, validate_manager_snapshot
from app.manager.schema import STATEMENTS, SchemaMismatchError
from app.manager.store import DomainCommand

check = unittest.TestCase()


def test_toolkit_creates_private_database_with_required_connection_settings(tmp_path):
    path = tmp_path / "management.sqlite"
    store = open_store(path).acting(SYSTEM)
    try:
        check.assertEqual(path.stat().st_mode & 0o777, 0o600)
        check.assertEqual(store.connection.execute("PRAGMA foreign_keys").fetchone()[0], 1)
        check.assertEqual(store.connection.execute("PRAGMA synchronous").fetchone()[0], 2)
        check.assertEqual(store.connection.execute("PRAGMA journal_mode").fetchone()[0], "wal")
        store.create_tenant("one", "One")
        store.add_domain(DomainCommand("one", "domain", "example.test", 0, "request"))
    finally:
        close_store(store)
    reopened = open_store(path).acting(SYSTEM)
    try:
        check.assertEqual(reopened.domains("one"), [{"id": "domain", "name": "example.test"}])
    finally:
        close_store(reopened)


def test_existing_foreign_schema_is_refused_without_file_modification(tmp_path):
    path = tmp_path / "foreign.sqlite"
    with closing(sqlite3.connect(path)) as database:
        database.execute("CREATE TABLE foreign_state(value TEXT)")
        database.execute("INSERT INTO foreign_state VALUES ('retained')")
        database.commit()
    path.chmod(0o600)
    before = path.read_bytes()
    with pytest.raises(SchemaMismatchError):
        open_store(path)
    check.assertEqual(path.read_bytes(), before)
    check.assertFalse(path.with_name(path.name + "-wal").exists())


def test_symlink_database_is_refused_without_touching_target(tmp_path):
    target = tmp_path / "target"
    target.write_bytes(b"preserved")
    path = tmp_path / "management.sqlite"
    path.symlink_to(target)
    with pytest.raises(InsecurePathError):
        open_store(path)
    check.assertEqual(target.read_bytes(), b"preserved")


def test_lifespan_opens_manager_store_and_closes_after_shutdown(tmp_path):
    app = create_app(tmp_path / "management.sqlite")

    async def exercise():
        async with app.router.lifespan_context(app):
            store = app.state.store.acting(SYSTEM)
            await asyncio.to_thread(store.create_tenant, "one", "One")
            check.assertEqual(store.domains("one"), [])
        with pytest.raises(sqlite3.ProgrammingError, match="closed"):
            store.domains("one")
        check.assertFalse(hasattr(app.state, "store"))

    asyncio.run(exercise())


def test_toolkit_verifier_is_purpose_bound_and_rejects_wrong_value():
    key = b"synthetic verifier key material!!"
    token = secrets.token_urlsafe(32)
    digest = keyed_digest(key, "jfm.session.v1:owner-one", token)
    check.assertTrue(verify_keyed_digest(key, "jfm.session.v1:owner-one", token, digest))
    check.assertFalse(verify_keyed_digest(key, "jfm.api.v1:owner-one", token, digest))
    check.assertFalse(verify_keyed_digest(key, "jfm.session.v1:owner-two", token, digest))
    check.assertFalse(verify_keyed_digest(key, "jfm.session.v1:owner-one", "different-token", digest))
    check.assertNotIn(token, digest)


@pytest.fixture
def snapshot_store(tmp_path):
    store = open_store(tmp_path / "management.sqlite").acting(SYSTEM)
    try:
        store.connection.execute("PRAGMA wal_autocheckpoint = 0")
        yield store
    finally:
        close_store(store)


@pytest.fixture
def staging_parent(tmp_path):
    parent = tmp_path / "staging"
    parent.mkdir(mode=0o700)
    return parent


def test_manager_snapshot_contains_committed_wal_and_stays_independent(snapshot_store, staging_parent, tmp_path):
    snapshot_store.create_tenant("one", "One")
    snapshot_store.add_domain(DomainCommand("one", "domain", "example.test", 0, "request"))
    snapshot_store.set_smtp_sending_addresses(["8.8.8.8", "2606:4700:4700::1111"], 0, "smtp")
    source = tmp_path / "management.sqlite"
    before = source.read_bytes()
    check.assertGreater(source.with_name(source.name + "-wal").stat().st_size, 0)
    with manager_snapshot(snapshot_store, staging_parent, max_bytes=2**20, timeout_seconds=5) as path:
        check.assertEqual(path.stat().st_mode & 0o777, 0o600)
        check.assertEqual(path.parent.stat().st_mode & 0o777, 0o700)
        check.assertEqual(sorted(member.name for member in path.parent.iterdir()), ["management.sqlite"])
        check.assertEqual(source.read_bytes(), before)
        snapshot_store.create_tenant("two", "Two")
        with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)) as candidate:
            check.assertEqual(candidate.execute("SELECT id FROM tenants").fetchall(), [("one",)])
            check.assertEqual(candidate.execute("SELECT count(*) FROM operations").fetchone(), (2,))
            check.assertEqual(candidate.execute("SELECT count(*) FROM outbox_jobs").fetchone(), (1,))
            check.assertEqual(
                candidate.execute("SELECT smtp_sending_addresses FROM settings").fetchone(),
                ('["8.8.8.8", "2606:4700:4700::1111"]',),
            )
            check.assertEqual(candidate.execute("PRAGMA journal_mode").fetchone(), ("delete",))
    check.assertFalse(path.exists())
    check.assertEqual(list(staging_parent.iterdir()), [])
    check.assertEqual(snapshot_store.connection.execute("PRAGMA journal_mode").fetchone(), ("wal",))
    check.assertFalse(snapshot_store.connection.in_transaction)
    check.assertEqual(snapshot_store.domains("one"), [{"id": "domain", "name": "example.test"}])


@pytest.mark.parametrize("schema", ["empty", "foreign", "changed-check", "changed-collation", "wal"])
def test_snapshot_validation_rejects_incompatible_schema_unchanged(staging_parent, schema, monkeypatch):
    path = staging_parent / "candidate.sqlite"
    with closing(sqlite3.connect(path)) as candidate:
        if schema == "wal":
            candidate.execute("PRAGMA journal_mode = WAL")
        if schema == "foreign":
            candidate.execute("CREATE TABLE foreign_state(value TEXT)")
        elif schema in ("changed-check", "changed-collation", "wal"):
            for statement in STATEMENTS:
                if schema == "changed-check":
                    rendered = statement.replace("length(name) BETWEEN 1 AND 200", "length(name) BETWEEN 1 AND 201")
                elif schema == "changed-collation":
                    rendered = statement.replace("name TEXT NOT NULL CHECK", "name TEXT NOT NULL COLLATE NOCASE CHECK")
                else:
                    rendered = statement
                candidate.execute(rendered)
    path.chmod(0o600)
    before = path.read_bytes()
    entries = sorted(member.name for member in staging_parent.iterdir())
    if schema == "wal":
        check.assertEqual(before[18:20], b"\x02\x02")
        check.assertEqual(entries, [path.name])

        def refuse_open(*_args, **_kwargs):
            pytest.fail("WAL candidate reached SQLite open")

        monkeypatch.setattr(database_module, "connect", refuse_open)
    error = BackupVerificationError if schema == "wal" else SchemaMismatchError
    with pytest.raises(error):
        validate_manager_snapshot(path, max_bytes=2**20, timeout_seconds=5)
    check.assertEqual(path.read_bytes(), before)
    check.assertEqual(sorted(member.name for member in staging_parent.iterdir()), entries)
    check.assertFalse(path.with_name(path.name + "-wal").exists())


def test_snapshot_validation_rejects_corrupt_file_without_mutation(staging_parent):
    path = staging_parent / "candidate.sqlite"
    path.write_bytes(b"not an SQLite database")
    path.chmod(0o600)
    with pytest.raises(sqlite3.DatabaseError):
        validate_manager_snapshot(path, max_bytes=2**20, timeout_seconds=5)
    check.assertEqual(path.read_bytes(), b"not an SQLite database")


def test_snapshot_validation_rejects_foreign_key_violation(staging_parent):
    path = staging_parent / "candidate.sqlite"
    with closing(sqlite3.connect(path)) as candidate:
        for statement in STATEMENTS:
            candidate.execute(statement)
        candidate.execute("INSERT INTO admin_tenants VALUES ('missing-admin', 'missing-tenant')")
        candidate.commit()
    path.chmod(0o600)
    before = path.read_bytes()
    with pytest.raises(BackupVerificationError):
        validate_manager_snapshot(path, max_bytes=2**20, timeout_seconds=5)
    check.assertEqual(path.read_bytes(), before)


@pytest.mark.parametrize("unsafe", ["symlink", "shared"])
def test_manager_snapshot_rejects_unsafe_staging_without_repair(snapshot_store, staging_parent, tmp_path, unsafe):
    parent = staging_parent
    if unsafe == "symlink":
        parent = tmp_path / "linked-staging"
        parent.symlink_to(staging_parent, target_is_directory=True)
    else:
        parent.chmod(0o777)
    before = parent.lstat()
    with pytest.raises(InsecurePathError), manager_snapshot(snapshot_store, parent, max_bytes=2**20, timeout_seconds=5):
        pytest.fail("Unsafe staging was exposed")
    check.assertEqual(parent.lstat().st_mode, before.st_mode)
    check.assertEqual(list(staging_parent.iterdir()), [])


def test_manager_snapshot_byte_limit_and_active_transaction_leave_source_usable(snapshot_store, staging_parent):
    snapshot_store.create_tenant("one", "One")
    with (
        pytest.raises(ValueError, match="byte limit"),
        manager_snapshot(snapshot_store, staging_parent, max_bytes=1, timeout_seconds=5),
    ):
        pytest.fail("Oversized snapshot was exposed")
    snapshot_store.connection.execute("BEGIN")
    try:
        with (
            pytest.raises(ValueError, match="idle"),
            manager_snapshot(snapshot_store, staging_parent, max_bytes=2**20, timeout_seconds=5),
        ):
            pytest.fail("Active source transaction was accepted")
        check.assertTrue(snapshot_store.connection.in_transaction)
    finally:
        snapshot_store.connection.execute("ROLLBACK")
    snapshot_store.create_tenant("two", "Two")
    check.assertEqual(list(staging_parent.iterdir()), [])


def test_manager_snapshot_cancelled_copy_cleans_staging(snapshot_store, staging_parent, monkeypatch):
    cancel = threading.Event()
    backup = database_module.backup_to

    def cancel_copy(source, destination, **options):
        cancel.set()
        return backup(source, destination, **options)

    monkeypatch.setattr(database_module, "backup_to", cancel_copy)
    with (
        pytest.raises(InterruptedError),
        manager_snapshot(snapshot_store, staging_parent, max_bytes=2**20, timeout_seconds=5, cancel=cancel),
    ):
        pytest.fail("Cancelled snapshot was exposed")
    check.assertEqual(list(staging_parent.iterdir()), [])
    check.assertFalse(snapshot_store.connection.in_transaction)
    snapshot_store.create_tenant("one", "One")


def test_manager_snapshot_lock_wait_expires_without_releasing_foreign_lock(snapshot_store, staging_parent, monkeypatch):
    clock = [0.0]

    def monotonic():
        clock[0] += 1
        return clock[0]

    monkeypatch.setattr(database_module.time, "monotonic", monotonic)
    snapshot_store.lock.acquire()
    try:
        with (
            pytest.raises(TimeoutError),
            manager_snapshot(snapshot_store, staging_parent, max_bytes=2**20, timeout_seconds=6),
        ):
            pytest.fail("Expired lock acquisition succeeded")
        check.assertTrue(snapshot_store.lock.locked())
    finally:
        snapshot_store.lock.release()
    check.assertEqual(list(staging_parent.iterdir()), [])


def test_snapshot_validation_deadline_interrupts_sqlite_without_mutation(staging_parent, monkeypatch):
    path = staging_parent / "candidate.sqlite"
    with closing(sqlite3.connect(path)) as candidate:
        for statement in STATEMENTS:
            candidate.execute(statement)
        candidate.executemany(
            "INSERT INTO tenants(id, name) VALUES (?, ?)", [(str(index), "One") for index in range(200)]
        )
        candidate.commit()
    path.chmod(0o600)
    before = path.read_bytes()
    integrity_started = []
    findings = []
    validate = database_module.check_connection

    def monotonic():
        return 10.0 if integrity_started else 0.0

    def check_integrity(connection):
        def trace(statement):
            if statement.upper().startswith("PRAGMA INTEGRITY_CHECK"):
                integrity_started.append(statement)

        connection.set_trace_callback(trace)
        try:
            result = validate(connection)
            findings.extend(result.integrity_errors)
            return result
        finally:
            connection.set_trace_callback(None)

    monkeypatch.setattr(database_module.time, "monotonic", monotonic)
    monkeypatch.setattr(database_module, "check_connection", check_integrity)
    with pytest.raises(TimeoutError):
        validate_manager_snapshot(path, max_bytes=2**20, timeout_seconds=3)
    check.assertEqual(path.read_bytes(), before)
    check.assertTrue(integrity_started)
    check.assertEqual(findings, ["OperationalError: interrupted"])


def test_manager_snapshot_cancelled_validation_never_exposes_candidate(snapshot_store, staging_parent, monkeypatch):
    cancel = threading.Event()
    validate = database_module.check_connection

    def cancel_validation(connection):
        result = validate(connection)
        cancel.set()
        return result

    monkeypatch.setattr(database_module, "check_connection", cancel_validation)
    with (
        pytest.raises(InterruptedError),
        manager_snapshot(snapshot_store, staging_parent, max_bytes=2**20, timeout_seconds=5, cancel=cancel),
    ):
        pytest.fail("Cancelled validation exposed a snapshot")
    check.assertEqual(list(staging_parent.iterdir()), [])
    snapshot_store.create_tenant("one", "One")


@pytest.mark.parametrize("directory", [False, True])
def test_manager_snapshot_sync_failure_never_exposes_candidate(snapshot_store, staging_parent, monkeypatch, directory):
    sync = os.fsync

    def fail_sync(descriptor):
        if stat.S_ISDIR(os.fstat(descriptor).st_mode) == directory:
            message = "Synthetic sync failure"
            raise OSError(message)
        sync(descriptor)

    monkeypatch.setattr(database_module.os, "fsync", fail_sync)
    with (
        pytest.raises(OSError, match="Synthetic sync failure"),
        manager_snapshot(snapshot_store, staging_parent, max_bytes=2**20, timeout_seconds=5),
    ):
        pytest.fail("Unsynced snapshot was exposed")
    check.assertEqual(list(staging_parent.iterdir()), [])
    snapshot_store.create_tenant("one", "One")


def test_manager_snapshot_caller_failure_cleans_only_owned_directory(snapshot_store, staging_parent):
    sentinel = staging_parent / "retained"
    sentinel.write_bytes(b"caller-owned")
    with (
        pytest.raises(RuntimeError, match="Synthetic caller failure"),
        manager_snapshot(snapshot_store, staging_parent, max_bytes=2**20, timeout_seconds=5) as path,
    ):
        check.assertTrue(path.exists())
        message = "Synthetic caller failure"
        raise RuntimeError(message)
    check.assertEqual(list(staging_parent.iterdir()), [sentinel])
    check.assertEqual(sentinel.read_bytes(), b"caller-owned")


def test_manager_snapshot_cleanup_failure_preserves_both_errors(snapshot_store, staging_parent, monkeypatch):
    remove = shutil.rmtree
    owned = []

    def fail_cleanup(path):
        owned.append(Path(path))
        message = "Synthetic cleanup failure"
        raise OSError(message)

    with monkeypatch.context() as patch:
        patch.setattr(database_module.shutil, "rmtree", fail_cleanup)
        with (
            pytest.raises(ExceptionGroup) as failure,
            manager_snapshot(snapshot_store, staging_parent, max_bytes=2**20, timeout_seconds=5),
        ):
            message = "Synthetic caller failure"
            raise RuntimeError(message)
    try:
        check.assertEqual(
            [str(error) for error in failure.value.exceptions],
            ["Synthetic caller failure", "Synthetic cleanup failure"],
        )
        check.assertEqual(len(owned), 1)
        check.assertTrue(owned[0].is_dir())
    finally:
        for path in owned:
            remove(path)
