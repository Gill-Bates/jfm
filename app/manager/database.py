#!/usr/bin/env python3
#
# app/manager/database.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Private manager database lifecycle; connections use the approved SQLite toolkit."""

from contextlib import closing
from pathlib import Path

from gillbates_sqlite_toolkit import checkpoint_truncate, connect

from .schema import expected_schema, require_compatible, schema_objects
from .store import ManagementStore

DATABASE = Path("/var/lib/jfm/manager/management.sqlite")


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
