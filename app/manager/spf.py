#!/usr/bin/env python3
#
# app/manager/spf.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Native SPF checks for declared addresses and representative identities, not all possible senders."""

import json
import os
import subprocess
import time

from app.broker import strictjson

from . import dns
from .dns import _SLOT as SLOT
from .dns import _exchange as native_exchange
from .dns import _queries as validate_queries
from .dns import _UnavailableError as NativeUnavailableError

DISPOSITIONS = {"pass", "fail", "softfail", "neutral", "none", "permerror", "temperror"}
PREFIX_LENGTH = 6
POLICY_COUNT = 2


def candidates(observation):
    return [
        record
        for record in observation.records
        if record.lower().startswith("v=spf1") and (len(record) == PREFIX_LENGTH or record[PREFIX_LENGTH].isspace())
    ]


def _check(state, reason, found, expected):
    return {"kind": "spf", "selector": "", "state": state, "reason": reason, "found": found, "expected": expected}


def _decode(data, queries, hostname):
    reply = strictjson.loads(data)
    if (
        not isinstance(reply, dict)
        or set(reply) != {"protocol", "queries"}
        or type(reply["protocol"]) is not int
        or reply["protocol"] != 1
    ):
        raise ValueError
    rows = reply["queries"]
    if not isinstance(rows, list) or len(rows) != len(queries):
        raise ValueError
    for row, (address, sender, policy) in zip(rows, queries, strict=True):
        if (
            not isinstance(row, dict)
            or set(row) != {"address", "sender", "helo", "policy", "disposition"}
            or (row["address"], row["sender"], row["helo"], row["policy"]) != (address, sender, hostname, policy)
            or not isinstance(row["disposition"], str)
            or row["disposition"] not in DISPOSITIONS
        ):
            raise ValueError
    return rows


def observe(domain, hostname, addresses, records):
    validate_queries(domain, (), hostname, addresses)
    expected = {
        "addresses": list(addresses),
        "mail_from": "postmaster@" + domain,
        "helo": hostname,
        "scope": "representative_postmaster_and_null_envelope",
        "source": "operator_declared",
    }
    if (
        os.geteuid() != dns.MANAGER_UID
        or not addresses
        or len(records) != POLICY_COUNT
        or tuple((record.kind, record.name) for record in records) != (("txt", domain), ("txt", hostname))
    ):
        return _check("unknown", "sending_addresses_unavailable", [], expected)
    for record in records:
        if record.state == "unknown":
            return _check("unknown", record.reason or "native_error", [], expected)
        count = len(candidates(record))
        if count != 1:
            return _check("wrong", "spf_missing" if count == 0 else "multiple_spf_records", [], expected)
    queries = [
        (address, sender, policy)
        for address in addresses
        for sender, policy in (("postmaster@" + domain, domain), ("", hostname))
    ]
    if not SLOT.acquire(blocking=False):
        return _check("unknown", "busy", [], expected)
    try:
        data = native_exchange(
            json.dumps({"domain": domain, "hostname": hostname, "addresses": addresses}),
            time.monotonic() + dns.TIMEOUT_SECONDS,
            spf=True,
        )
        rows = _decode(data, queries, hostname)
        failures = [row["disposition"] for row in rows if row["disposition"] != "pass"]
        state = "unknown" if "temperror" in failures else "wrong" if failures else "correct"
        reason = (
            "temperror" if "temperror" in failures else failures[0] if failures else "representative_identities_pass"
        )
        return _check(state, reason, rows, expected)
    except OSError, ValueError, RecursionError, subprocess.TimeoutExpired, NativeUnavailableError:
        return _check("unknown", "spf_native_unavailable", [], expected)
    finally:
        SLOT.release()
