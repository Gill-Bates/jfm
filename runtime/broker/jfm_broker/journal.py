#!/usr/bin/env python3
#
# runtime/broker/jfm_broker/journal.py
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
    status: str | None = None
    result: dict[str, Any] | None = None
    error: dict[str, str] | None = None


class Journal:
    def __init__(self, state_dir: Path) -> None:
        self._root = state_dir / "operations"
        make_dir(self._root, 0o700)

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
        """Persist the intent before the operation changes anything."""
        key = request.idempotency_key or ""
        record = Record(secrets.token_hex(16), key, request.operation, request.params)
        make_dir(self._root / str(uid), 0o700)
        fsync_dir(self._root)
        self._require_capacity(uid)
        self.save(uid, record)
        return record

    def save(self, uid: int, record: Record) -> None:
        write_atomic(self._path(uid, record.key), json.dumps(asdict(record)).encode())

    def records(self, uid: int | None = None) -> Iterator[tuple[int, Record]]:
        pattern = "*/*.json" if uid is None else f"{uid}/*.json"
        for path in self._root.glob(pattern):
            if not path.name.startswith("."):
                yield int(path.parent.name), Record(**json.loads(path.read_bytes()))

    def find(self, uid: int | None, operation_id: str) -> Record:
        return self.locate(uid, operation_id)[1]

    def locate(self, uid: int | None, operation_id: str) -> tuple[int, Record]:
        """Like `find`, with the UID that owns the record."""
        for owner, record in self.records(uid):
            if record.operation_id == operation_id:
                return owner, record
        raise BrokerError(Reason.NO_SUCH_OPERATION)

    def _require_capacity(self, uid: int) -> None:
        # No expiry contract exists: removing even a finished key would permit silent replay.
        for count, _ in enumerate((self._root / str(uid)).glob("*.json"), start=1):
            if count >= MAX_RECORDS_PER_UID:
                raise BrokerError(Reason.OPERATION_JOURNAL_IS_FULL, retry="after_observe")

    @staticmethod
    def interrupted(record: Record, status: Status) -> None:
        record.status = status
        record.error = {
            "code": Code.OUTCOME_UNKNOWN,
            "message": "the operation was interrupted; observe before retrying",
            "retry": "after_observe",
        }
