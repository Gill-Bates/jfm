#!/usr/bin/env python3
#
# app/broker/journal.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Durable operation records per caller UID: idempotency, operation.get and crash recovery."""

import hashlib
import json
import secrets
from collections.abc import Iterator
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from .errors import BrokerError, Code, Reason, Status
from .fsutil import fsync_dir, make_dir, write_atomic
from .protocol import Request

MAX_RECORDS_PER_UID = 1000


@dataclass
class Record:
    operation_id: str
    key: str
    operation: str
    params: dict[str, Any]
    # Creation order per caller; recovery rewrites old files, so their times say nothing.
    sequence: int
    status: str | None = None
    result: dict[str, Any] | None = None
    error: dict[str, str] | None = None


class Journal:
    def __init__(self, state_dir: Path) -> None:
        self._root = state_dir / "operations"
        make_dir(self._root, 0o700)
        # Per caller: path to (sequence, pending), read once and kept by save().
        self._indexes: dict[int, dict[Path, tuple[int, bool]]] = {}

    def _path(self, uid: int, key: str) -> Path:
        # Keys are caller input; the digest keeps them out of the file system namespace.
        return self._root / str(uid) / f"{hashlib.sha256(key.encode()).hexdigest()}.json"

    def lookup(self, uid: int, request: Request) -> Record | None:
        try:
            data = self._path(uid, request.idempotency_key or "").read_bytes()
        except FileNotFoundError:
            return None
        record = Record(**json.loads(data))
        if record.operation != request.operation or record.params != request.params:
            raise BrokerError(Reason.KEY_WAS_USED_WITH_OTHER_PARAMETERS)
        return record

    def start(self, uid: int, request: Request) -> Record:
        """Persist the intent before the operation changes anything; evict only once it is stored."""
        directory = self._root / str(uid)
        make_dir(directory, 0o700)
        fsync_dir(self._root)
        index = self._index(uid)
        key = request.idempotency_key or ""
        full = len(index) >= MAX_RECORDS_PER_UID and all(pending for _, pending in index.values())
        # A recorded key replaces its own record and needs no room.
        if full and self._path(uid, key) not in index:
            raise BrokerError(Reason.OPERATION_JOURNAL_IS_FULL, retry="after_observe")
        sequence = max((number for number, _ in index.values()), default=0) + 1
        record = Record(secrets.token_hex(16), key, request.operation, request.params, sequence)
        self.save(uid, record)
        self._evict(uid, keep=self._path(uid, key))
        return record

    def save(self, uid: int, record: Record) -> None:
        path = self._path(uid, record.key)
        write_atomic(path, json.dumps(asdict(record)).encode())
        self._index(uid)[path] = (record.sequence, self._pending(record))

    @staticmethod
    def _pending(record: Record) -> bool:
        return record.status in (None, Status.ACCEPTED, Status.UNCERTAIN)

    def _index(self, uid: int) -> dict[Path, tuple[int, bool]]:
        if uid not in self._indexes:
            self._indexes[uid] = {
                self._path(uid, record.key): (record.sequence, self._pending(record)) for _, record in self.records(uid)
            }
        return self._indexes[uid]

    def _evict(self, uid: int, *, keep: Path) -> None:
        """Remove oldest completed records above the limit; unresolved outcomes are never candidates."""
        index = self._index(uid)
        finished = sorted((number, path) for path, (number, pending) in index.items() if not pending and path != keep)
        for _, path in finished[: max(len(index) - MAX_RECORDS_PER_UID, 0)]:
            try:
                path.unlink()
                fsync_dir(path.parent)
            except OSError:
                return  # the new operation is recorded; the next start tries again
            del index[path]

    def records(self, uid: int | None = None) -> Iterator[tuple[int, Record]]:
        pattern = "*/*.json" if uid is None else f"{uid}/*.json"
        for path in self._root.glob(pattern):
            if path.name.startswith("."):
                continue
            try:
                data = path.read_bytes()
            except FileNotFoundError:
                continue  # evicted by a concurrent change; operation.get reads without the lock
            yield int(path.parent.name), Record(**json.loads(data))

    def find(self, uid: int | None, operation_id: str) -> Record:
        return self.locate(uid, operation_id)[1]

    def locate(self, uid: int | None, operation_id: str) -> tuple[int, Record]:
        """Like `find`, with the UID that owns the record."""
        for owner, record in self.records(uid):
            if record.operation_id == operation_id:
                return owner, record
        raise BrokerError(Reason.NO_SUCH_OPERATION)

    @staticmethod
    def interrupted(record: Record, status: Status) -> None:
        record.status = status
        record.error = {
            "code": Code.OUTCOME_UNKNOWN,
            "message": "the operation was interrupted; observe before retrying",
            "retry": "after_observe",
        }
