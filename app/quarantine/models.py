#!/usr/bin/env python3
#
# app/quarantine/models.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

import re
from dataclasses import dataclass
from enum import StrEnum

ID = re.compile(r"[A-Za-z0-9_-]{1,128}\Z", re.ASCII)
DIGEST = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)
CHUNK = 65536
MAX_RECIPIENTS = 100
MIN_METADATA_PAGES = 64
MIN_LIFECYCLE_BYTES = 16384
MAX_SECONDS = 300
MAX_READERS = 256


class Code(StrEnum):
    INVALID = "invalid_input"
    DENIED = "denied"
    CONFLICT = "conflict"
    LIMIT = "limit_exceeded"
    BUSY = "busy"
    UNAVAILABLE = "unavailable"
    INTEGRITY = "integrity_error"
    SCHEMA = "schema_mismatch"
    RECOVERY = "recovery_required"
    EXPIRED = "expired"
    RELEASE_UNCERTAIN = "release_uncertain"


class StoreError(Exception):
    def __init__(self, code: Code):
        super().__init__(code.value)
        self.code = code


class State(StrEnum):
    PREPARING = "preparing"
    HELD = "held"
    RELEASE_REQUESTED = "release_requested"
    RELEASED = "released"
    REFUSED = "refused"
    EXPIRED = "expired"
    DELETED = "deleted"
    ERROR = "error"


def identifier(value: str) -> None:
    if not isinstance(value, str) or ID.fullmatch(value) is None:
        raise StoreError(Code.INVALID)


@dataclass(frozen=True)
class QueueIdentity:
    producer: str
    epoch: str
    queue_id: str

    def __post_init__(self):
        for value in (self.producer, self.epoch, self.queue_id):
            identifier(value)


@dataclass(frozen=True)
class Ingest:
    tenant: str
    recipients: tuple[str, ...]
    queue: QueueIdentity
    length: int
    digest: str

    def __post_init__(self):
        identifier(self.tenant)
        if (
            type(self.recipients) is not tuple
            or not self.recipients
            or len(self.recipients) > MAX_RECIPIENTS
            or not isinstance(self.queue, QueueIdentity)
            or type(self.length) is not int
            or not 0 <= self.length <= 2**40
            or not isinstance(self.digest, str)
            or DIGEST.fullmatch(self.digest) is None
        ):
            raise StoreError(Code.INVALID)
        for recipient in self.recipients:
            identifier(recipient)
        if len(set(self.recipients)) != len(self.recipients):
            raise StoreError(Code.INVALID)


@dataclass(frozen=True)
class Disposition:
    recipient: str
    state: State


@dataclass(frozen=True)
class BatchResult:
    object_id: str
    members: tuple[Disposition, ...]

    @property
    def held(self) -> bool:
        return bool(self.members) and all(member.state == State.HELD for member in self.members)


@dataclass(frozen=True)
class Limits:
    global_bytes: int = 10 * 1024**3
    tenant_bytes: int = 2 * 1024**3
    message_bytes: int = 25 * 1024**2
    objects: int = 10000
    holds: int = 100000
    tenant_holds: int = 10000
    inodes: int = 500000
    batches: int = 100000
    metadata_pages: int = 256
    lifecycle_bytes: int = 16384
    retention_seconds: int = 30 * 86400
    readers: int = 8
    read_seconds: float = 30.0
    lock_seconds: float = 5.0

    def __post_init__(self):
        integers = (
            self.global_bytes,
            self.tenant_bytes,
            self.message_bytes,
            self.objects,
            self.holds,
            self.tenant_holds,
            self.inodes,
            self.batches,
            self.metadata_pages,
            self.lifecycle_bytes,
            self.retention_seconds,
            self.readers,
        )
        if any(type(value) is not int or not 0 < value <= 2**40 for value in integers):
            raise StoreError(Code.INVALID)
        if self.metadata_pages < MIN_METADATA_PAGES or self.lifecycle_bytes < MIN_LIFECYCLE_BYTES:
            raise StoreError(Code.INVALID)
        if self.readers > MAX_READERS:
            raise StoreError(Code.INVALID)
        if any(
            type(value) not in (float, int) or not 0 < value <= MAX_SECONDS
            for value in (self.read_seconds, self.lock_seconds)
        ):
            raise StoreError(Code.INVALID)

    @property
    def wal_bytes(self) -> int:
        return 32 + 4120 * self.metadata_pages

    @property
    def metadata_bytes(self) -> int:
        return self.metadata_pages * 4096 + 2 * self.wal_bytes + 65536
