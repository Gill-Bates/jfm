#!/usr/bin/env python3
#
# app/manager/broker.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Bounded typed calls to the privileged broker; no arbitrary operation or path parameters."""

import json
import os
import socket
import struct
import time
import uuid
from dataclasses import dataclass, replace
from pathlib import Path

from app.broker import strictjson
from app.broker.errors import BrokerError, Code, Status
from app.broker.fields import is_id
from app.broker.protocol import MAX_FRAME, Operation, parse_request, read_frame

SOCKET = Path("/run/jfm/broker/broker.sock")
STATUS_TIMEOUT = 3.0


class BrokerUnavailableError(RuntimeError):
    """The bounded broker exchange failed or returned an invalid response; observe before retrying."""


class BrokerRequestError(ValueError):
    """The request failed local validation; nothing was sent to the broker."""


@dataclass(frozen=True)
class BrokerReply:
    status: Status
    operation_id: str | None
    result: dict | None
    error_code: Code | None
    retry: str | None = None
    error_message: str | None = None


@dataclass(frozen=True)
class GenerationRequest:
    engine: str
    artifact_id: str
    manifest_digest: str
    generation: int
    expected_generation: int


@dataclass(frozen=True)
class BrokerClient:
    socket_path: Path = SOCKET
    expected_uid: int = 0
    timeout: float = 10.0

    def exchange(self, operation: Operation, params: dict, key: str | None = None) -> BrokerReply:
        request_id = uuid.uuid4().hex
        body = {
            "protocol": 1,
            "request_id": request_id,
            "operation": operation,
            "deadline_ms": int(self.timeout * 1000),
            "params": params,
        }
        if key is not None:
            body["idempotency_key"] = key
        try:
            payload = json.dumps(body, separators=(",", ":")).encode()
            parse_request(payload)
        except (TypeError, ValueError, BrokerError) as error:
            raise BrokerRequestError from error
        if len(payload) > MAX_FRAME:
            raise BrokerRequestError
        deadline = time.monotonic() + self.timeout
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
                connection.settimeout(self.timeout)
                connection.connect(os.fspath(self.socket_path))
                credentials = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
                if struct.unpack("3i", credentials)[1] != self.expected_uid:
                    raise BrokerUnavailableError
                connection.settimeout(max(deadline - time.monotonic(), 0.001))
                connection.sendall(struct.pack("!I", len(payload)) + payload)
                reply = strictjson.loads(read_frame(connection, max(deadline - time.monotonic(), 0)))
            if (
                not isinstance(reply, dict)
                or type(reply.get("protocol")) is not int
                or reply.get("protocol") != 1
                or reply.get("request_id") != request_id
            ):
                raise BrokerUnavailableError
            if set(reply) - {"protocol", "request_id", "status", "operation_id", "result", "error"}:
                raise BrokerUnavailableError
            result = reply.get("result")
            error = reply.get("error")
            if result is not None and not isinstance(result, dict):
                raise BrokerUnavailableError
            if error is not None and (not isinstance(error, dict) or set(error) != {"code", "message", "retry"}):
                raise BrokerUnavailableError
            if reply.get("operation_id") is not None and not is_id(reply["operation_id"]):
                raise BrokerUnavailableError
            status = Status(reply["status"])
            if (status == Status.SUCCEEDED and (error is not None or result is None)) or (
                status in (Status.REJECTED, Status.FAILED, Status.UNCERTAIN) and error is None
            ):
                raise BrokerUnavailableError
            code, retry = (Code(error["code"]), str(error["retry"])) if error else (None, None)
            message = str(error["message"]) if error else None
            return BrokerReply(status, reply.get("operation_id"), result, code, retry, message)
        except (OSError, ValueError, KeyError, TypeError, BrokerError) as error:
            raise BrokerUnavailableError from error

    def ownership(self) -> BrokerReply:
        return self.exchange(Operation.SETUP_OBSERVE, {})

    def install_setup(self, params: dict, request_key: str) -> BrokerReply:
        return self.exchange(Operation.SETUP_INSTALL, params, request_key)

    def consume_claim(self, token: str, request_key: str) -> BrokerReply:
        return self.exchange(Operation.CLAIM_CONSUME, {"token": token}, request_key)

    def install_generation(self, request: GenerationRequest, request_key: str) -> BrokerReply:
        return self.exchange(
            Operation.GENERATION_INSTALL,
            {
                "engine": request.engine,
                "artifact": {"artifact_id": request.artifact_id, "digest": request.manifest_digest},
                "generation": request.generation,
                "expected_generation": request.expected_generation,
            },
            request_key,
        )

    def observe_service(self, service: str) -> BrokerReply:
        # A status page must not wait as long as an install for the broker.
        client = replace(self, timeout=min(self.timeout, STATUS_TIMEOUT))
        return client.exchange(Operation.SERVICE_OBSERVE, {"service": service})

    def set_service_state(self, service: str, state: str, revision: int, request_key: str) -> BrokerReply:
        return self.exchange(
            Operation.SERVICE_SET_STATE, {"service": service, "state": state, "revision": revision}, request_key
        )

    def observe_engines(self) -> BrokerReply:
        client = replace(self, timeout=min(self.timeout, STATUS_TIMEOUT))
        return client.exchange(Operation.ENGINE_OBSERVE, {})

    def generate_dkim(self, domain: str, selector: str, request_key: str) -> BrokerReply:
        return self.exchange(Operation.DKIM_GENERATE, {"domain": domain, "selector": selector}, request_key)

    def retire_dkim(self, domain: str, selector: str, request_key: str) -> BrokerReply:
        return self.exchange(Operation.DKIM_RETIRE, {"domain": domain, "selector": selector}, request_key)

    def observe_dkim(self, after: str | None = None) -> BrokerReply:
        client = replace(self, timeout=min(self.timeout, STATUS_TIMEOUT))
        return client.exchange(Operation.DKIM_OBSERVE, {} if after is None else {"after": after})

    def observe_generation(self, engine: str) -> BrokerReply:
        return self.exchange(Operation.GENERATION_OBSERVE, {"engine": engine})
