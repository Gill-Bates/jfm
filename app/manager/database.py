#!/usr/bin/env python3
#
# app/manager/database.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Private manager database lifecycle; connections use the approved SQLite toolkit."""

import math
import os
import shutil
import sqlite3
import stat
import tempfile
import threading
import time
from collections.abc import Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path

from gillbates_sqlite_toolkit import (
    BackupVerificationError,
    InsecurePathError,
    backup_to,
    check_connection,
    checkpoint_truncate,
    connect,
)

from .schema import SchemaMismatchError, expected_schema, require_compatible, schema_objects
from .store import ManagementStore

DATABASE = Path("/var/lib/jfm/manager/management.sqlite")
SQLITE_WAL_FORMAT_VERSION = 2


@dataclass(frozen=True)
class _SnapshotBudget:
    max_bytes: int
    deadline: float
    cancel: threading.Event | None

    def check(self) -> None:
        if self.cancel is not None and self.cancel.is_set():
            message = "Manager snapshot cancelled"
            raise InterruptedError(message)
        if time.monotonic() >= self.deadline:
            message = "Manager snapshot deadline exceeded"
            raise TimeoutError(message)

    def check_size(self, size: int) -> None:
        self.check()
        if size > self.max_bytes:
            message = "Manager snapshot exceeds its byte limit"
            raise ValueError(message)


def _snapshot_budget(max_bytes: int, timeout_seconds: float, cancel: threading.Event | None) -> _SnapshotBudget:
    if type(max_bytes) is not int or not 0 < max_bytes <= 2**63 - 1:
        message = "Manager snapshot requires a positive bounded byte limit"
        raise ValueError(message)
    if (
        isinstance(timeout_seconds, bool)
        or not isinstance(timeout_seconds, (int, float))
        or not 0 < timeout_seconds <= threading.TIMEOUT_MAX
        or not math.isfinite(timeout_seconds)
    ):
        message = "Manager snapshot requires a finite positive timeout"
        raise ValueError(message)
    return _SnapshotBudget(max_bytes, time.monotonic() + timeout_seconds, cancel)


def _private_staging_parent(parent: Path) -> None:
    if not parent.is_absolute() or ".." in parent.parts:
        message = "Manager snapshot staging requires an absolute trusted directory"
        raise InsecurePathError(message)
    for directory in (*reversed(parent.parents), parent):
        info = directory.lstat()
        sticky_root = info.st_uid == 0 and bool(info.st_mode & stat.S_ISVTX) and directory != parent
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid not in (0, os.geteuid())
            or (info.st_mode & 0o022 and not sticky_root)
            or (directory == parent and (info.st_uid != os.geteuid() or info.st_mode & 0o077))
        ):
            message = "Manager snapshot staging directory is not trusted and private"
            raise InsecurePathError(message)


def _require_rollback_header(path: Path, info: os.stat_result, budget: _SnapshotBudget) -> None:
    budget.check()
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        opened = os.fstat(descriptor)
        if (
            not stat.S_ISREG(opened.st_mode)
            or (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino)
            or opened.st_uid != os.geteuid()
            or opened.st_mode & 0o077
            or opened.st_nlink != 1
        ):
            message = "Manager snapshot requires an unchanged private regular file"
            raise InsecurePathError(message)
        budget.check_size(opened.st_size)
        header = os.read(descriptor, 20)
    finally:
        os.close(descriptor)
    budget.check()
    # SQLite read-only opens can create WAL side files; header bytes 18 and 19 identify WAL mode.
    if header[:16] == b"SQLite format 3\x00" and SQLITE_WAL_FORMAT_VERSION in header[18:20]:
        message = "Manager snapshot must use standalone rollback-journal mode"
        raise BackupVerificationError(message)


def _check_snapshot(path: Path, budget: _SnapshotBudget) -> None:
    budget.check()
    _private_staging_parent(path.parent)
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        message = "Manager snapshot requires a private regular single-link file"
        raise InsecurePathError(message)
    budget.check_size(info.st_size)
    if any(path.with_name(path.name + suffix).exists() for suffix in ("-wal", "-shm", "-journal")):
        message = "Manager snapshot must be a standalone database without side files"
        raise BackupVerificationError(message)
    _require_rollback_header(path, info, budget)
    with closing(
        connect(
            path,
            read_only=True,
            journal_mode=None,
            synchronous=None,
            row_factory=None,
            busy_timeout_ms=min(100, max(1, math.ceil((budget.deadline - time.monotonic()) * 1000))),
            lock_retry_seconds=0,
        )
    ) as candidate:
        candidate.setconfig(sqlite3.SQLITE_DBCONFIG_DEFENSIVE, True)
        candidate.setconfig(sqlite3.SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION, False)
        candidate.execute("PRAGMA query_only = ON")

        def progress() -> int:
            return int((budget.cancel is not None and budget.cancel.is_set()) or time.monotonic() >= budget.deadline)

        candidate.set_progress_handler(progress, 1000)
        try:
            budget.check()
            if candidate.execute("PRAGMA journal_mode").fetchone()[0] != "delete":
                message = "Manager snapshot must use standalone rollback-journal mode"
                raise BackupVerificationError(message)
            if schema_objects(candidate) != expected_schema():
                message = "Manager snapshot schema is incompatible with the current schema"
                raise SchemaMismatchError(message)
            result = check_connection(candidate)
            budget.check()
            if not result.ok:
                message = "Manager snapshot failed integrity or foreign-key validation"
                raise BackupVerificationError(message)
        except sqlite3.Error:
            budget.check()
            raise
        finally:
            candidate.set_progress_handler(None, 0)
    budget.check_size(path.stat().st_size)


def validate_manager_snapshot(
    path: Path, *, max_bytes: int, timeout_seconds: float, cancel: threading.Event | None = None
) -> None:
    """Validate an owner-private standalone candidate without initialization, repair or live replacement."""
    _check_snapshot(path, _snapshot_budget(max_bytes, timeout_seconds, cancel))


def _sync_snapshot(path: Path, budget: _SnapshotBudget) -> None:
    budget.check()
    with path.open("rb") as snapshot:
        os.fsync(snapshot.fileno())
    budget.check()
    descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    budget.check()


@contextmanager
def manager_snapshot(
    store: ManagementStore,
    staging_parent: Path,
    *,
    max_bytes: int,
    timeout_seconds: float,
    cancel: threading.Event | None = None,
) -> Iterator[Path]:
    """Yield a private manager-only staging prerequisite, never a shipped or encrypted product backup.

    The deadline is cooperative and cannot interrupt blocked filesystem I/O or caller work.
    The caller must use the path inside this scope; only its generated directory is removed.
    """
    budget = _snapshot_budget(max_bytes, timeout_seconds, cancel)
    budget.check()
    _private_staging_parent(staging_parent)
    work = None
    try:
        budget.check()
        work = Path(tempfile.mkdtemp(prefix="manager-snapshot-", dir=staging_parent))
        _private_staging_parent(work)
        destination = work / "management.sqlite"
        acquired = False
        try:
            while not acquired:
                budget.check()
                acquired = store.lock.acquire(timeout=min(0.05, max(0, budget.deadline - time.monotonic())))
            budget.check()
            if store.connection.in_transaction:
                message = "Manager snapshot requires an idle source connection"
                raise ValueError(message)
            page_size = store.connection.execute("PRAGMA page_size").fetchone()[0]
            budget.check_size(page_size * store.connection.execute("PRAGMA page_count").fetchone()[0])

            def progress(_status: int, _remaining: int, total: int) -> None:
                budget.check_size(page_size * total)

            # Exact acceptance and cancellable integrity checks run before this private candidate is exposed.
            backup_to(
                store.connection,
                destination,
                verify=False,
                pages=min(128, max_bytes // page_size),
                progress=progress,
                path_policy="strict",
            )
        finally:
            if acquired:
                store.lock.release()
        _check_snapshot(destination, budget)
        _sync_snapshot(destination, budget)
        yield destination
    except BaseException as error:
        if work is not None:
            try:
                shutil.rmtree(work)
            except OSError as cleanup_error:
                message = "Manager snapshot failed and private staging cleanup failed"
                raise BaseExceptionGroup(message, [error, cleanup_error]) from None
        raise
    else:
        if work is not None:
            shutil.rmtree(work)


def open_store(path: Path = DATABASE) -> ManagementStore:
    """Inspect an existing file without changing its journal mode before opening the writer."""
    if path.exists() or path.is_symlink():
        with closing(connect(path, read_only=True, journal_mode=None, synchronous=None, row_factory=None)) as existing:
            require_compatible(schema_objects(existing), expected_schema())
    connection = connect(path, synchronous="FULL", journal_mode="WAL", row_factory=None)
    try:
        return ManagementStore(connection)
    except BaseException:
        connection.close()
        raise


def close_store(store: ManagementStore) -> None:
    """Serialize shutdown with commands and close even when a checkpoint fails."""
    with store.lock:
        try:
            checkpoint_truncate(store.connection)
        finally:
            store.connection.close()
