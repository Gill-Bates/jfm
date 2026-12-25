#!/usr/bin/env python3
#
# app/quarantine/database.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

import math
import os
import sqlite3
from contextlib import contextmanager

from gillbates_sqlite_toolkit import checkpoint_truncate, connect

from .files import Files
from .models import Code, Limits, StoreError

STATEMENTS = (
    """CREATE TABLE store_state(id INTEGER PRIMARY KEY CHECK(id=1), identity TEXT NOT NULL,
        generation INTEGER NOT NULL CHECK(generation>=0), clock INTEGER NOT NULL CHECK(clock>=0)) STRICT""",
    """CREATE TABLE objects(
        id TEXT PRIMARY KEY, tenant TEXT NOT NULL, producer TEXT NOT NULL, epoch TEXT NOT NULL, queue_id TEXT NOT NULL,
        length INTEGER NOT NULL CHECK(length>=0), digest TEXT NOT NULL CHECK(length(digest)=64),
        phase TEXT NOT NULL CHECK(phase IN ('preparing','ready','error','deleting','deleted')),
        charged INTEGER NOT NULL CHECK(charged>=0), UNIQUE(tenant,producer,epoch,queue_id), UNIQUE(tenant,id)
    ) STRICT""",
    """CREATE TABLE holds(
        tenant TEXT NOT NULL, object_id TEXT NOT NULL, recipient TEXT NOT NULL,
        state TEXT NOT NULL CHECK(state IN
        ('preparing','held','release_requested','released','refused','expired','deleted','error')),
        expires INTEGER NOT NULL CHECK(expires>=0), prior_state TEXT, PRIMARY KEY(object_id,recipient),
        FOREIGN KEY(tenant,object_id) REFERENCES objects(tenant,id)
    ) STRICT""",
    """CREATE TABLE ingest_batches(
        id TEXT PRIMARY KEY, object_id TEXT NOT NULL REFERENCES objects(id), members TEXT NOT NULL,
        phase TEXT NOT NULL CHECK(phase IN ('preparing','completed','error')), UNIQUE(object_id,members)
    ) STRICT""",
    """CREATE TABLE batch_members(
        batch_id TEXT NOT NULL REFERENCES ingest_batches(id), object_id TEXT NOT NULL, recipient TEXT NOT NULL,
        novel INTEGER NOT NULL CHECK(novel IN (0,1)), PRIMARY KEY(batch_id,recipient),
        FOREIGN KEY(object_id,recipient) REFERENCES holds(object_id,recipient)
    ) STRICT""",
    "CREATE INDEX holds_tenant ON holds(tenant)",
    "CREATE INDEX holds_expiry ON holds(state,expires)",
    "CREATE INDEX batches_object ON ingest_batches(object_id)",
    "CREATE INDEX members_hold ON batch_members(object_id,recipient)",
    """CREATE TABLE release_requests(
        id TEXT PRIMARY KEY, tenant TEXT NOT NULL, object_id TEXT NOT NULL, recipient TEXT NOT NULL,
        request_key TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN
        ('requested','claimed','negative','uncertain','released')), UNIQUE(object_id,recipient,request_key),
        FOREIGN KEY(tenant,object_id) REFERENCES objects(tenant,id),
        FOREIGN KEY(object_id,recipient) REFERENCES holds(object_id,recipient)) STRICT""",
    """CREATE TABLE release_attempts(
        id TEXT PRIMARY KEY, request_id TEXT NOT NULL REFERENCES release_requests(id), object_id TEXT NOT NULL,
        recipient TEXT NOT NULL, claim_key TEXT NOT NULL, store_id TEXT NOT NULL,
        generation INTEGER NOT NULL CHECK(generation>=0), digest TEXT NOT NULL CHECK(length(digest)=64),
        owner TEXT NOT NULL, nonce TEXT NOT NULL CHECK(length(nonce)=64), deadline INTEGER NOT NULL CHECK(deadline>=0),
        seconds INTEGER NOT NULL CHECK(seconds>0 AND seconds<=300),
        outcome TEXT NOT NULL CHECK(outcome IN ('live','negative','uncertain','positive')),
        UNIQUE(request_id,claim_key), FOREIGN KEY(object_id,recipient) REFERENCES holds(object_id,recipient)) STRICT""",
    """CREATE UNIQUE INDEX release_live ON release_attempts(object_id,recipient)
        WHERE outcome IN ('live','uncertain')""",
    "CREATE INDEX release_request_hold ON release_requests(object_id,recipient)",
    "CREATE UNIQUE INDEX release_active_request ON release_requests(object_id,recipient) WHERE state<>'negative'",
    "CREATE INDEX release_attempt_request ON release_attempts(request_id)",
    """CREATE TABLE release_receipts(
        attempt_id TEXT NOT NULL REFERENCES release_attempts(id), receipt_id TEXT NOT NULL,
        outcome TEXT NOT NULL CHECK(outcome IN ('accepted','rejected','cancelled_before_send','unknown')),
        acceptance_id TEXT, PRIMARY KEY(attempt_id,receipt_id)) STRICT""",
    """CREATE TABLE terminal_decisions(
        object_id TEXT NOT NULL, recipient TEXT NOT NULL, decision_key TEXT NOT NULL,
        target TEXT NOT NULL CHECK(target IN ('refused','deleted','expired')), reason TEXT NOT NULL,
        PRIMARY KEY(object_id,recipient), FOREIGN KEY(object_id,recipient) REFERENCES holds(object_id,recipient)
    ) STRICT""",
    """CREATE TABLE disposals(object_id TEXT PRIMARY KEY REFERENCES objects(id),
        manifest TEXT NOT NULL, phase TEXT NOT NULL CHECK(phase IN ('intent','complete'))) STRICT""",
    """CREATE TABLE restore_runs(id INTEGER PRIMARY KEY CHECK(id=1),
        request_key TEXT NOT NULL UNIQUE, report TEXT NOT NULL) STRICT""",
)
PAGE_SIZE = 4096


def schema(connection: sqlite3.Connection) -> tuple:
    return tuple(
        connection.execute(
            "SELECT type,name,tbl_name,sql FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*' ORDER BY type,name"
        )
    )


def expected_schema() -> tuple:
    connection = sqlite3.connect(":memory:")
    try:
        for statement in STATEMENTS:
            connection.execute(statement)
        return schema(connection)
    finally:
        connection.close()


class Database:
    def __init__(self, files: Files, limits: Limits):
        self.files = files
        self.limits = limits
        self.path = files.path / "metadata.sqlite"

    def initialize(self, identity: str) -> None:
        self.files.validate_database()
        exists = os.path.lexists(self.path)
        if exists:
            connection = connect(self.path, read_only=True, journal_mode=None, synchronous=None, row_factory=None)
            try:
                actual = schema(connection)
                if actual and actual != expected_schema():
                    raise StoreError(Code.SCHEMA)
                if actual:
                    if connection.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
                        raise StoreError(Code.INTEGRITY)
                    if connection.execute("PRAGMA foreign_key_check").fetchone():
                        raise StoreError(Code.INTEGRITY)
                    return
            finally:
                connection.close()
        if self.files.names(self.files.objects, self.limits.objects):
            raise StoreError(Code.RECOVERY)
        connection = connect(self.path, row_factory=None)
        try:
            connection.execute("BEGIN IMMEDIATE")
            for statement in STATEMENTS:
                connection.execute(statement)
            connection.execute("INSERT INTO store_state VALUES(1,?,0,0)", (identity,))
            connection.commit()
            checkpoint_truncate(connection)
        finally:
            connection.close()
        os.fsync(self.files.root)

    @staticmethod
    def integrity(connection) -> None:
        if connection.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
            raise StoreError(Code.INTEGRITY)
        if connection.execute("PRAGMA foreign_key_check").fetchone():
            raise StoreError(Code.INTEGRITY)

    @contextmanager
    def opened(self, *, read_only: bool = False):
        self.files.validate_database()
        connection = connect(
            self.path,
            row_factory=None,
            busy_timeout_ms=100,
            lock_retry_seconds=0,
            read_only=read_only,
            journal_mode=None if read_only else "WAL",
            synchronous=None if read_only else "FULL",
        )
        try:
            if schema(connection) != expected_schema():
                raise StoreError(Code.SCHEMA)
            if not read_only:
                connection.execute("PRAGMA cache_spill=OFF")
                connection.execute("PRAGMA temp_store=MEMORY")
                connection.execute("PRAGMA wal_autocheckpoint=0")
                page_size = connection.execute("PRAGMA page_size").fetchone()[0]
                maximum = connection.execute(f"PRAGMA max_page_count={self.limits.metadata_pages}").fetchone()[0]
                if page_size != PAGE_SIZE or maximum != self.limits.metadata_pages:
                    raise StoreError(Code.LIMIT)
            yield connection
        finally:
            connection.close()

    def checkpoint(self, connection: sqlite3.Connection) -> None:
        result = checkpoint_truncate(connection)
        if result.busy or result.wal_frames != 0 or result.checkpointed_frames != 0:
            raise StoreError(Code.BUSY)

    def capacity(
        self, connection: sqlite3.Connection, *, new_holds: int = 0, new_batches: int = 0, new_records: int = 0
    ) -> None:
        self.checkpoint(connection)
        count = connection.execute("SELECT count(*) FROM holds").fetchone()[0] + new_holds
        batches = connection.execute("SELECT count(*) FROM ingest_batches").fetchone()[0] + new_batches
        pages = connection.execute("PRAGMA page_count").fetchone()[0]
        releases = connection.execute(
            "SELECT (SELECT count(*) FROM release_requests)+(SELECT count(*) FROM release_attempts)"
        ).fetchone()[0]
        reserve = math.ceil((count + releases + new_records) * self.limits.lifecycle_bytes / 4096)
        if (
            pages + reserve + 16 + (new_batches + new_records) * 4 >= self.limits.metadata_pages
            or batches > self.limits.batches
        ):
            raise StoreError(Code.LIMIT)
        main = 0
        for name in ("metadata.sqlite", "metadata.sqlite-wal", "metadata.sqlite-shm"):
            try:
                with self.files.leaf(self.files.root, name) as descriptor:
                    main += os.fstat(descriptor).st_size
            except FileNotFoundError:
                continue
        if main + 2 * self.limits.wal_bytes + 65536 > self.limits.metadata_bytes:
            raise StoreError(Code.LIMIT)

    @contextmanager
    def transaction(self, connection: sqlite3.Connection):
        connection.execute("BEGIN IMMEDIATE")
        try:
            yield
            connection.commit()
        except BaseException:
            connection.rollback()
            raise
        self.checkpoint(connection)
