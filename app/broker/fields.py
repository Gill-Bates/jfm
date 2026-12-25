#!/usr/bin/env python3
#
# app/broker/fields.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Closed object checks shared by requests, manifests and projection data."""

import re
from collections.abc import Callable, Mapping
from typing import Any

type Check = Callable[[Any], bool]

ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
LABEL = r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"
DOMAIN = re.compile(rf"{LABEL}(\.{LABEL})+")
SELECTOR = re.compile(LABEL)
MAX_INT = 2**53 - 1


def text(pattern: re.Pattern[str], limit: int = 253) -> Check:
    return lambda value: isinstance(value, str) and len(value) <= limit and pattern.fullmatch(value) is not None


def integer(minimum: int, maximum: int = MAX_INT) -> Check:
    return lambda value: type(value) is int and minimum <= value <= maximum


def one_of(*choices: str) -> Check:
    return lambda value: isinstance(value, str) and value in choices


def array(item: Check, *, minimum: int = 0, maximum: int = 100_000) -> Check:
    return lambda value: isinstance(value, list) and minimum <= len(value) <= maximum and all(map(item, value))


def closed(required: Mapping[str, Check], optional: Mapping[str, Check] | None = None) -> Check:
    allowed = {**required, **(optional or {})}

    def check(value: Any) -> bool:
        return (
            isinstance(value, dict)
            and required.keys() <= value.keys() <= allowed.keys()
            and all(allowed[name](item) for name, item in value.items())
        )

    return check


is_id = text(ID, 64)
is_digest = text(DIGEST, 71)
is_domain = text(DOMAIN)
is_selector = text(SELECTOR, 63)
