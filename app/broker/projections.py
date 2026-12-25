#!/usr/bin/env python3
#
# app/broker/projections.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Closed data schemas of the engine generations and the SQLite files built from them."""

import re
from dataclasses import dataclass
from typing import Any

from . import strictjson
from .fields import LABEL, SELECTOR, Check, array, closed, integer, is_digest, is_domain, is_id, one_of, text

MAX_MANIFEST = 64 * 1024
MAX_DATA_FILE = 8 * 1024 * 1024
MAX_SCORE = 1000
MAX_TOTAL_TARGETS = 100_000
MAX_VERSION = 64
MAX_MESSAGE_BYTES = 50 * 1024 * 1024
# Recipients per mailbox; submission.lua repeats the defaults for mailboxes without a row.
DEFAULT_SEND_PER_HOUR, DEFAULT_SEND_PER_DAY, MAX_SEND_LIMIT = 100, 500, 100_000

_ADDRESS = re.compile(rf"[a-z0-9]([a-z0-9._+-]{{0,62}}[a-z0-9_+-])?@{LABEL}(\.{LABEL})+")
_address = text(_ADDRESS, 254)
# Password verifiers only; the scheme list excludes plaintext and unsalted schemes.
_HASH = re.compile(r"\{(ARGON2ID|BLF-CRYPT|SHA512-CRYPT)\}[A-Za-z0-9$./=,+-]{20,200}")

_tenant_domain = closed({"tenant_id": is_id, "name": is_domain, "enabled": lambda value: type(value) is bool})


def _score(value: Any) -> bool:
    return type(value) in (int, float) and 0 <= value <= MAX_SCORE


SCHEMAS: dict[str, dict[str, Check]] = {
    "kumomta": {
        "policy.json": closed(
            {
                "domains": array(_tenant_domain),
                "occupied": array(
                    closed(
                        {
                            "tenant_id": is_id,
                            "address": _address,
                            "kind": one_of("mailbox", "alias"),
                            "receive_state": one_of(
                                "ready",
                                "domain_disabled",
                                "mailbox_disabled",
                                "no_password",
                                "receive_blocked",
                                "no_live_target",
                            ),
                        }
                    )
                ),
                "senders": array(closed({"tenant_id": is_id, "address": _address, "mailbox": _address})),
                "catchalls": array(closed({"tenant_id": is_id, "domain": is_domain, "target": _address})),
                "recipients": array(
                    closed(
                        {"tenant_id": is_id, "address": _address, "targets": array(_address, minimum=1, maximum=100)}
                    )
                ),
                "required_tls_domains": array(is_domain),
                "max_message_bytes": integer(1, MAX_MESSAGE_BYTES),
            },
            optional={
                "send_limits": array(
                    closed(
                        {
                            "mailbox": _address,
                            "hour": integer(1, MAX_SEND_LIMIT),
                            "hour_since": integer(0),
                            "day": integer(1, MAX_SEND_LIMIT),
                            "day_since": integer(0),
                        }
                    )
                )
            },
        )
    },
    "dovecot": {
        "users.json": closed(
            {
                "users": array(
                    closed(
                        {
                            "tenant_id": is_id,
                            "mailbox_id": is_id,
                            "address": _address,
                            "password_hash": text(_HASH, 220),
                            "quota_bytes": integer(0),
                        }
                    )
                )
            }
        )
    },
    "rspamd": {
        "settings.json": closed(
            {
                "signing": array(closed({"tenant_id": is_id, "domain": is_domain, "selector": text(SELECTOR, 63)})),
                "add_header_score": _score,
                "reject_score": _score,
            }
        )
    },
}

_manifest = closed(
    {
        "schema_version": lambda v: type(v) is int and v == 1,
        "engine": one_of(*SCHEMAS),
        "engine_version": lambda v: isinstance(v, str) and 0 < len(v) <= MAX_VERSION,
        "generation": integer(1),
        "desired_revision": integer(0),
        "created_at": text(
            re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})"),
            40,
        ),
        "files": array(
            closed({"path": lambda v: isinstance(v, str), "size": integer(0, MAX_DATA_FILE), "digest": is_digest}),
            minimum=1,
            maximum=256,
        ),
    }
)


@dataclass(frozen=True)
class FileEntry:
    path: str
    size: int
    digest: str


@dataclass(frozen=True)
class Manifest:
    engine: str
    engine_version: str
    generation: int
    desired_revision: int
    files: tuple[FileEntry, ...]


def parse_manifest(data: bytes) -> Manifest | None:
    """Return the typed manifest, or None when it does not match schema version 1."""
    try:
        body = strictjson.loads(data)
    except strictjson.StrictJsonError:
        return None
    if not _manifest(body):
        return None
    files = tuple(FileEntry(**entry) for entry in body["files"])
    return Manifest(body["engine"], body["engine_version"], body["generation"], body["desired_revision"], files)


def _within_total(body: dict[str, Any]) -> bool:
    return sum(len(r["targets"]) for r in body.get("recipients", ())) <= MAX_TOTAL_TARGETS and all(
        len(value) <= MAX_TOTAL_TARGETS for value in body.values() if isinstance(value, list)
    )


def validate_data(engine: str, name: str, data: bytes) -> Any:
    """Return the decoded data file, or None when it does not match its closed schema."""
    try:
        body = strictjson.loads(data)
    except strictjson.StrictJsonError:
        return None
    return body if SCHEMAS[engine][name](body) and _within_total(body) else None
