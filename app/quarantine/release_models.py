#!/usr/bin/env python3
#
# app/quarantine/release_models.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

from dataclasses import dataclass, field
from enum import StrEnum

from .models import DIGEST, MAX_SECONDS, Code, State, StoreError, identifier

MAX_PAGE = 100
MAX_RELEASE_ATTEMPTS = 8
MAX_RECEIPTS = 3
CURSOR_FIELDS = 2


@dataclass(frozen=True)
class ObjectRef:
    tenant: str
    object_id: str
    recipient: str

    def __post_init__(self):
        for value in (self.tenant, self.object_id, self.recipient):
            identifier(value)


@dataclass(frozen=True)
class Query:
    tenant: str
    limit: int = 100
    after: tuple[str, str] | None = None
    state: State | None = None

    def __post_init__(self):
        identifier(self.tenant)
        if type(self.limit) is not int or not 0 < self.limit <= MAX_PAGE:
            raise StoreError(Code.INVALID)
        if self.after is not None:
            if type(self.after) is not tuple or len(self.after) != CURSOR_FIELDS:
                raise StoreError(Code.INVALID)
            for value in self.after:
                identifier(value)
        if self.state is not None and not isinstance(self.state, State):
            raise StoreError(Code.INVALID)


@dataclass(frozen=True)
class HoldView:
    ref: ObjectRef
    state: State
    length: int
    digest: str
    expires: int


@dataclass(frozen=True)
class Page:
    holds: tuple[HoldView, ...]
    next_after: tuple[str, str] | None


@dataclass(frozen=True)
class ReleaseRequest:
    ref: ObjectRef
    key: str

    def __post_init__(self):
        if not isinstance(self.ref, ObjectRef):
            raise StoreError(Code.INVALID)
        identifier(self.key)


class RequestState(StrEnum):
    REQUESTED = "requested"
    CLAIMED = "claimed"
    NEGATIVE = "negative"
    UNCERTAIN = "uncertain"
    RELEASED = "released"


@dataclass(frozen=True)
class RequestResult:
    request_id: str
    state: RequestState


@dataclass(frozen=True)
class ClaimRequest:
    ref: ObjectRef
    request_id: str
    key: str
    seconds: int = 30

    def __post_init__(self):
        if not isinstance(self.ref, ObjectRef):
            raise StoreError(Code.INVALID)
        identifier(self.request_id)
        identifier(self.key)
        if type(self.seconds) is not int or not 0 < self.seconds <= MAX_SECONDS:
            raise StoreError(Code.INVALID)


@dataclass(frozen=True)
class ReleaseClaim:
    ref: ObjectRef
    request_id: str
    key: str
    attempt_id: str
    store_id: str
    generation: int
    digest: str
    owner: str
    deadline: int
    nonce: str = field(repr=False)

    def __post_init__(self):
        if not isinstance(self.ref, ObjectRef):
            raise StoreError(Code.INVALID)
        for value in (self.request_id, self.key, self.attempt_id, self.store_id, self.owner):
            identifier(value)
        if (
            type(self.generation) is not int
            or self.generation < 0
            or type(self.deadline) is not int
            or self.deadline < 0
            or not isinstance(self.digest, str)
            or DIGEST.fullmatch(self.digest) is None
            or not isinstance(self.nonce, str)
            or DIGEST.fullmatch(self.nonce) is None
        ):
            raise StoreError(Code.INVALID)


class Outcome(StrEnum):
    ACCEPTED = "accepted"
    REJECTED = "rejected"
    CANCELLED_BEFORE_SEND = "cancelled_before_send"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class ReleaseReceipt:
    claim: ReleaseClaim
    receipt_id: str
    outcome: Outcome
    acceptance_id: str | None = None

    def __post_init__(self):
        if not isinstance(self.claim, ReleaseClaim) or not isinstance(self.outcome, Outcome):
            raise StoreError(Code.INVALID)
        identifier(self.receipt_id)
        if self.outcome == Outcome.ACCEPTED:
            identifier(self.acceptance_id)
        elif self.acceptance_id is not None:
            raise StoreError(Code.INVALID)
