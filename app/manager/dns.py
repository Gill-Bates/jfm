#!/usr/bin/env python3
#
# app/manager/dns.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Native DNS observations, not configuration correctness or mail-engine adoption."""

import ipaddress
import json
import math
import os
import selectors
import subprocess
import threading
import time
from dataclasses import dataclass
from typing import Literal

from app.broker import strictjson
from app.broker.fields import is_domain, is_selector

SCRIPT = "/etc/jfm/dns-observe.lua"
TIMEOUT_SECONDS = 10.0
MAX_STDOUT = 256 * 1024
MAX_STDERR = 16 * 1024
MAX_RECORDS = 64
MAX_TXT_BYTES = 65535
MAX_SELECTORS = 4
MAX_ADDRESSES = 8
MAX_NAME = 253
MAX_PRIORITY = 65535
MAX_TIMEOUT_SECONDS = 30
MANAGER_UID = 10001
_SLOT = threading.Lock()
_MISSING = {"requested record is not found", "no records with this name"}
_ERRORS = {
    "server fail": "servfail",
    "query refused": "refused",
    "query timed out": "timeout",
    "request not scheduled": "not_scheduled",
}


@dataclass(frozen=True)
class MxRecord:
    name: str
    priority: int


@dataclass(frozen=True)
class Observation:
    kind: Literal["mx", "txt", "a", "aaaa", "ptr"]
    name: str
    state: Literal["observed", "missing", "unknown"]
    records: tuple[str | MxRecord, ...] = ()
    reason: str = ""


class _UnavailableError(Exception):
    pass


def _queries(
    domain: str, selectors_: tuple[str, ...], hostname: str | None = None, addresses: tuple[str, ...] = ()
) -> tuple[tuple[str, str], ...]:
    if not is_domain(domain) or not isinstance(selectors_, tuple) or len(selectors_) > MAX_SELECTORS:
        message = "Invalid DNS observation input"
        raise ValueError(message)
    if any(not is_selector(value) for value in selectors_) or len(set(selectors_)) != len(selectors_):
        message = "Invalid DKIM selectors"
        raise ValueError(message)
    queries = (
        ("mx", domain),
        ("txt", domain),
        *(("txt", f"{selector}._domainkey.{domain}") for selector in selectors_),
    )
    if hostname is not None:
        if not is_domain(hostname) or not isinstance(addresses, tuple) or len(addresses) > MAX_ADDRESSES:
            raise ValueError
        if any(not isinstance(address, str) or "%" in address for address in addresses):
            raise ValueError
        parsed = tuple(ipaddress.ip_address(address) for address in addresses)
        if len(set(parsed)) != len(parsed) or any(
            str(address) != value or not address.is_global or address.is_multicast or address.is_reserved
            for address, value in zip(parsed, addresses, strict=True)
        ):
            raise ValueError
        queries += (("txt", "_dmarc." + domain), ("txt", hostname), ("a", hostname), ("aaaa", hostname))
        queries += tuple(("ptr", address.reverse_pointer) for address in parsed)
    elif addresses:
        raise ValueError
    if any(len(name) > MAX_NAME for _, name in queries):
        message = "DNS observation name is too long"
        raise ValueError(message)
    return queries


def _unknown(queries: tuple[tuple[str, str], ...], reason: str) -> tuple[Observation, ...]:
    return tuple(Observation(kind, name, "unknown", reason=reason) for kind, name in queries)


def _stop(process: subprocess.Popen) -> None:
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=0.5)
        except subprocess.TimeoutExpired:
            process.kill()
    # Ownership and the observation slot last through reaping, even after the deadline.
    process.wait()


def _process(spf):
    environment = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "HOME": "/nonexistent"}
    if spf:
        environment |= {
            "KUMO_NODE_ID": "12345678-1234-1234-1234-123456789abc",
            "KUMO_RUNTIME_THREADS": "1",
            "KUMO_SPARE_THREADS": "1",
        }
    if spf:
        return subprocess.Popen(
            ["/opt/kumomta/sbin/kumod", "--user", "jfm-manager", "--script", "--policy", "/etc/jfm/spf-observe.lua"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd="/",
            env=environment,
        )
    return subprocess.Popen(
        ["/usr/bin/rspamadm", "lua", "-b", "/etc/jfm/dns-observe.lua"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd="/",
        env=environment,
    )


def _exchange(payload: str, deadline: float, *, spf: bool = False) -> bytes:
    with _process(spf) as process:
        try:
            process.stdin.write(payload.encode("utf-8"))
            process.stdin.close()
            output = bytearray()
            error_size = 0
            with selectors.DefaultSelector() as streams:
                streams.register(process.stdout, selectors.EVENT_READ, "stdout")
                streams.register(process.stderr, selectors.EVENT_READ, "stderr")
                while streams.get_map():
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise _UnavailableError("timeout")
                    for key, _ in streams.select(remaining):
                        limit = MAX_STDOUT - len(output) if key.data == "stdout" else MAX_STDERR - error_size
                        chunk = os.read(key.fd, min(limit + 1, 65536))
                        if not chunk:
                            streams.unregister(key.fileobj)
                        elif len(chunk) > limit:
                            raise _UnavailableError("output_limit")
                        elif key.data == "stdout":
                            output.extend(chunk)
                        else:
                            error_size += len(chunk)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise _UnavailableError("timeout")
            if process.wait(timeout=remaining) != 0:
                raise _UnavailableError("process_failed")
            return bytes(output)
        finally:
            _stop(process)


def _records(kind: str, values: list) -> tuple[str | MxRecord, ...]:
    if len(values) > MAX_RECORDS:
        raise _UnavailableError("invalid_response")
    records = []
    for value in values:
        if kind == "txt":
            if not isinstance(value, str) or len(value.encode("utf-8")) > MAX_TXT_BYTES or "\0" in value:
                raise _UnavailableError("invalid_response")
            records.append(value)
        elif kind in ("a", "aaaa"):
            records.append(_address_record(kind, value))
        elif kind == "ptr":
            if not isinstance(value, str) or not value.isascii() or not is_domain(value.removesuffix(".").lower()):
                raise _UnavailableError("invalid_response")
            records.append(value.removesuffix(".").lower())
        else:
            if not isinstance(value, dict) or set(value) != {"name", "priority"}:
                raise _UnavailableError("invalid_response")
            name, priority = value["name"], value["priority"]
            if (
                not isinstance(name, str)
                or not name.isascii()
                or type(priority) is not int
                or not 0 <= priority <= MAX_PRIORITY
            ):
                raise _UnavailableError("invalid_response")
            host = "." if name in ("", ".") else name.removesuffix(".").lower()
            if host != "." and not is_domain(host):
                raise _UnavailableError("invalid_response")
            records.append(MxRecord(host, priority))
    return tuple(records)


def _address_record(kind, value):
    if not isinstance(value, str):
        raise _UnavailableError("invalid_response")
    address = ipaddress.ip_address(value)
    if address.version != (4 if kind == "a" else 6):
        raise _UnavailableError("invalid_response")
    return str(address)


def _decode(data: bytes, domain: str, queries: tuple[tuple[str, str], ...]) -> tuple[Observation, ...]:
    reply = strictjson.loads(data)
    if (
        not isinstance(reply, dict)
        or set(reply) != {"protocol", "domain", "queries"}
        or type(reply["protocol"]) is not int
        or reply["protocol"] != 1
        or reply["domain"] != domain
        or not isinstance(reply["queries"], list)
        or len(reply["queries"]) != len(queries)
    ):
        raise _UnavailableError("invalid_response")
    observations = []
    for row, (kind, name) in zip(reply["queries"], queries, strict=True):
        if (
            not isinstance(row, dict)
            or set(row) != {"kind", "name", "records", "error"}
            or (row["kind"], row["name"]) != (kind, name)
            or not isinstance(row["records"], list)
            or not isinstance(row["error"], str)
        ):
            raise _UnavailableError("invalid_response")
        records = _records(kind, row["records"])
        error = row["error"]
        if (error and records) or (not error and not records):
            raise _UnavailableError("invalid_response")
        if error in _MISSING:
            observations.append(
                Observation(
                    kind, name, "missing", reason="nxdomain" if error == "no records with this name" else "nodata"
                )
            )
        elif error:
            observations.append(Observation(kind, name, "unknown", reason=_ERRORS.get(error, "native_error")))
        else:
            observations.append(Observation(kind, name, "observed", records))
    return tuple(observations)


def observe(
    domain: str,
    selectors_: tuple[str, ...] = (),
    hostname: str | None = None,
    addresses: tuple[str, ...] = (),
    *,
    timeout: float = TIMEOUT_SECONDS,
) -> tuple[Observation, ...]:
    """Observe MX, SPF TXT and selected DKIM TXT; invalid input raises before acquiring a process slot.

    Process/output failure makes the entire batch Unknown; native errors remain per query.
    The elapsed deadline excludes bounded termination grace and mandatory child reaping.
    """
    queries = _queries(domain, selectors_, hostname, addresses)
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, int | float)
        or not math.isfinite(timeout)
        or not 0 < timeout <= MAX_TIMEOUT_SECONDS
    ):
        message = "Invalid DNS observation timeout"
        raise ValueError(message)
    if os.geteuid() != MANAGER_UID:
        return _unknown(queries, "caller_not_allowed")
    if not _SLOT.acquire(blocking=False):
        return _unknown(queries, "busy")
    try:
        deadline = time.monotonic() + timeout
        payload = json.dumps({"protocol": 1, "domain": domain, "selectors": selectors_}, separators=(",", ":"))
        if hostname is not None:
            payload = json.dumps(
                {"protocol": 1, "domain": domain, "selectors": selectors_, "hostname": hostname, "addresses": addresses}
            )
        return _decode(_exchange(payload, deadline), domain, queries)
    except _UnavailableError as error:
        reason = str(error)
    except subprocess.TimeoutExpired:
        reason = "timeout"
    except OSError:
        reason = "process_failed"
    except ValueError, RecursionError:
        reason = "invalid_response"
    finally:
        _SLOT.release()
    return _unknown(queries, reason)
