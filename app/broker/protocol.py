#!/usr/bin/env python3
#
# app/broker/protocol.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Protocol 1: framing, typed requests and responses."""

import json
import re
import socket
import struct
import time
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from . import strictjson
from .antivirus_fields import is_mirror, is_proxy_host
from .errors import BrokerError, Reason, Status
from .fields import array, closed, integer, is_digest, is_domain, is_id, is_selector, one_of, text

MAX_FRAME = 64 * 1024
MAX_MAILBOX = 254
_TOKEN = re.compile(r"[A-Za-z0-9_-]{43,}")
_TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})")
ENGINES = ("kumomta", "dovecot", "rspamd")
SERVICES = ("clamav", "managesieve", "pop3")
# Supervisor program names of the mandatory engines; they are observed and never switched.
CORE_ENGINES = ("kumod", "dovecot", "rspamd", "valkey", "unbound")


class Operation(StrEnum):
    CLAIM_CONSUME = "claim.consume"
    CERTIFICATE_REPORT = "certificate.report"
    SETUP_INSTALL = "setup.install"
    SETUP_OBSERVE = "setup.observe"
    SETUP_SEAL = "setup.seal"
    GENERATION_INSTALL = "generation.install"
    GENERATION_OBSERVE = "generation.observe"
    SERVICE_SET_STATE = "service.set_state"
    SERVICE_OBSERVE = "service.observe"
    ANTIVIRUS_CONFIGURE = "antivirus.configure"
    ANTIVIRUS_UPDATE = "antivirus.update"
    ANTIVIRUS_OBSERVE = "antivirus.observe"
    ENGINE_OBSERVE = "engine.observe"
    CERTIFICATE_PUBLISH = "certificate.publish"
    DKIM_GENERATE = "dkim.generate"
    DKIM_RETIRE = "dkim.retire"
    DKIM_OBSERVE = "dkim.observe"
    BACKUP_START = "backup.start"
    RESTORE_COMMIT = "restore.commit"
    OPERATION_GET = "operation.get"


READ_ONLY = frozenset(
    {
        Operation.SETUP_OBSERVE,
        Operation.GENERATION_OBSERVE,
        Operation.SERVICE_OBSERVE,
        Operation.ANTIVIRUS_OBSERVE,
        Operation.ENGINE_OBSERVE,
        Operation.DKIM_OBSERVE,
        Operation.OPERATION_GET,
    }
)

_artifact = closed({"artifact_id": is_id, "digest": is_digest})
_dkim = closed({"domain": is_domain, "selector": is_selector})


def _contact(value: Any) -> bool:
    if not isinstance(value, str) or len(value) > MAX_MAILBOX or value.count("@") != 1:
        return False
    if not value.isprintable() or any(map(str.isspace, value)):
        return False
    local, _, domain = value.partition("@")
    return bool(local and domain)


_acme = closed(
    {
        "directory": one_of("letsencrypt", "letsencrypt-staging"),
        "contact": _contact,
        "terms_agreed": lambda v: v is True,
    }
)
_setup_fields = closed(
    {
        "host_name": is_domain,
        "mail_domain": is_domain,
        "tls_mode": one_of("acme-http-01", "manual"),
        "expected_revision": integer(0),
    },
    {"acme": _acme},
)


def _setup(params: Any) -> bool:
    return _setup_fields(params) and ("acme" in params) == (params["tls_mode"] == "acme-http-01")


_report = closed(
    {"revision": integer(0), "state": one_of("pending", "published", "failed", "staging_issued")},
    {
        "error": one_of(
            "dns_mismatch", "port80_unreachable", "rate_limited", "ca_refused", "invalid_pair", "internal_error"
        ),
        "next_attempt_at": text(_TIMESTAMP, 32),
    },
)

_PARAMS = {
    Operation.CLAIM_CONSUME: closed({"token": text(_TOKEN, 64)}),
    Operation.CERTIFICATE_REPORT: _report,
    Operation.SETUP_INSTALL: _setup,
    Operation.SETUP_OBSERVE: closed({}),
    Operation.SETUP_SEAL: closed({"expected_revision": integer(0)}),
    Operation.GENERATION_INSTALL: closed(
        {
            "engine": one_of(*ENGINES),
            "artifact": _artifact,
            "generation": integer(1),
            "expected_generation": integer(0),
        },
    ),
    Operation.GENERATION_OBSERVE: closed({"engine": one_of(*ENGINES)}),
    Operation.SERVICE_SET_STATE: closed(
        {"service": one_of(*SERVICES), "state": one_of("enabled", "disabled"), "revision": integer(1)}
    ),
    Operation.SERVICE_OBSERVE: closed({"service": one_of(*SERVICES)}),
    Operation.ANTIVIRUS_CONFIGURE: closed(
        {"revision": integer(1), "checks_per_day": integer(1, 24)},
        {"mirror": is_mirror, "proxy": closed({"host": is_proxy_host, "port": integer(1, 65535)})},
    ),
    Operation.ANTIVIRUS_UPDATE: closed({}),
    Operation.ANTIVIRUS_OBSERVE: closed({}),
    Operation.ENGINE_OBSERVE: closed({}),
    Operation.CERTIFICATE_PUBLISH: closed(
        {
            "certificate": _artifact,
            "targets": lambda v: (
                array(one_of("kumomta", "dovecot", "web"), minimum=1, maximum=3)(v) and len(set(v)) == len(v)
            ),
        },
        {"expected_revision": integer(0)},
    ),
    Operation.DKIM_GENERATE: _dkim,
    Operation.DKIM_RETIRE: _dkim,
    Operation.DKIM_OBSERVE: closed({}, {"after": is_domain}),
    Operation.BACKUP_START: closed({"backup_id": is_id}),
    Operation.RESTORE_COMMIT: closed({"restore_id": is_id, "manifest_digest": is_digest}),
    Operation.OPERATION_GET: closed({"operation_id": is_id}),
}

_envelope = closed(
    {
        "protocol": lambda v: type(v) is int,
        "request_id": is_id,
        "operation": lambda v: isinstance(v, str),
        "deadline_ms": integer(100, 600_000),
        "params": lambda v: isinstance(v, dict),
    },
    {"idempotency_key": is_id},
)


@dataclass(frozen=True)
class Request:
    request_id: str
    operation: Operation
    deadline_ms: int
    params: dict[str, Any]
    idempotency_key: str | None = None


@dataclass(frozen=True)
class Response:
    request_id: str
    status: Status
    operation_id: str | None = None
    result: dict[str, Any] | None = None
    error: BrokerError | None = None

    def encode(self) -> bytes:
        body: dict[str, Any] = {"protocol": 1, "request_id": self.request_id, "status": self.status}
        if self.operation_id is not None:
            body["operation_id"] = self.operation_id
        if self.result is not None:
            body["result"] = self.result
        if self.error is not None:
            error = self.error
            body["error"] = {"code": error.code, "message": error.message, "retry": error.retry}
        data = json.dumps(body, separators=(",", ":")).encode()
        return struct.pack("!I", len(data)) + data


def parse_request(payload: bytes) -> Request:
    try:
        body = strictjson.loads(payload)
    except strictjson.StrictJsonError as exc:
        raise BrokerError(Reason.MALFORMED_JSON) from exc
    if not _envelope(body):
        raise BrokerError(Reason.REQUEST_ENVELOPE_DOES_NOT_MATCH_PROTOCOL_1)
    if body["protocol"] != 1:
        raise BrokerError(Reason.ONLY_PROTOCOL_1_IS_SUPPORTED)
    try:
        operation = Operation(body["operation"])
    except ValueError as exc:
        raise BrokerError(Reason.UNKNOWN_OPERATION) from exc
    if not _PARAMS[operation](body["params"]):
        raise BrokerError(Reason.PARAMETERS_DO_NOT_MATCH_THE_OPERATION)
    if operation not in READ_ONLY and "idempotency_key" not in body:
        raise BrokerError(Reason.IDEMPOTENCY_KEY_IS_REQUIRED)
    return Request(body["request_id"], operation, body["deadline_ms"], body["params"], body.get("idempotency_key"))


def _receive(connection: socket.socket, size: int, deadline: float) -> bytes:
    data = bytearray()
    while len(data) < size:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise BrokerError(Reason.FRAME_READ_DEADLINE_EXCEEDED)
        connection.settimeout(remaining)
        try:
            chunk = connection.recv(size - len(data))
        except TimeoutError as exc:
            raise BrokerError(Reason.FRAME_READ_DEADLINE_EXCEEDED) from exc
        if not chunk:
            raise BrokerError(Reason.TRUNCATED_FRAME)
        data += chunk
    return bytes(data)


def read_frame(connection: socket.socket, timeout: float) -> bytes:
    """Read one length-prefixed frame; `timeout` bounds the whole frame, not each chunk."""
    deadline = time.monotonic() + timeout
    (size,) = struct.unpack("!I", _receive(connection, 4, deadline))
    if not 0 < size <= MAX_FRAME:
        raise BrokerError(Reason.FRAME_SIZE_OUT_OF_RANGE)
    return _receive(connection, size, deadline)
