#!/usr/bin/env python3
#
# runtime/broker/jfm_broker/strictjson.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""JSON decoding that rejects what `json.loads` silently accepts."""

import json
import math
from enum import StrEnum
from typing import Any

MAX_DEPTH = 8


class Fault(StrEnum):
    DUPLICATE_KEY = "duplicate key"
    NON_FINITE = "non-finite number"
    TOO_DEEP = "nesting too deep"
    MALFORMED = "malformed JSON"


class StrictJsonError(ValueError):
    """The document is not strict, bounded UTF-8 JSON."""


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise StrictJsonError(Fault.DUPLICATE_KEY)
    return result


def _no_constant(_value: str) -> None:
    raise StrictJsonError(Fault.NON_FINITE)


def _finite_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise StrictJsonError(Fault.NON_FINITE)
    return number


def _check_depth(value: Any, depth: int) -> None:
    if isinstance(value, dict | list):
        if depth >= MAX_DEPTH:
            raise StrictJsonError(Fault.TOO_DEEP)
        for item in value.values() if isinstance(value, dict) else value:
            _check_depth(item, depth + 1)


def loads(data: bytes) -> Any:
    try:
        value = json.loads(
            data.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_no_constant, parse_float=_finite_float
        )
    except StrictJsonError:
        raise
    except (ValueError, RecursionError) as exc:
        raise StrictJsonError(Fault.MALFORMED) from exc
    _check_depth(value, 0)
    return value
