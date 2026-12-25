#!/usr/bin/env python3
#
# app/quarantine/terminal_models.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

from dataclasses import dataclass
from enum import StrEnum

from .models import Code, State, StoreError, identifier
from .release_models import MAX_PAGE, ObjectRef


class Reason(StrEnum):
    OPERATOR_REFUSAL = "operator_refusal"
    OPERATOR_DELETE = "operator_delete"
    RETENTION_EXPIRED = "retention_expired"


@dataclass(frozen=True)
class TerminalPolicy:
    refuse: bool = False
    delete: bool = False
    expire: bool = False
    dispose: bool = False
    dispose_released: bool = False

    def __post_init__(self):
        if any(
            type(value) is not bool
            for value in (self.refuse, self.delete, self.expire, self.dispose, self.dispose_released)
        ):
            raise StoreError(Code.INVALID)


@dataclass(frozen=True)
class DispositionRequest:
    ref: ObjectRef
    key: str
    reason: Reason

    def __post_init__(self):
        if not isinstance(self.ref, ObjectRef) or not isinstance(self.reason, Reason):
            raise StoreError(Code.INVALID)
        identifier(self.key)


@dataclass(frozen=True)
class TerminalResult:
    ref: ObjectRef
    state: State
    reason: Reason


@dataclass(frozen=True)
class ExpiryRequest:
    tenant: str
    limit: int = 100

    def __post_init__(self):
        identifier(self.tenant)
        if type(self.limit) is not int or not 0 < self.limit <= MAX_PAGE:
            raise StoreError(Code.INVALID)


@dataclass(frozen=True)
class DisposalResult:
    object_id: str
    deleted: bool
