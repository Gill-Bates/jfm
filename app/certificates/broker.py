#!/usr/bin/env python3
#
# app/certificates/broker.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""The worker's three broker calls."""

import hashlib
import json
import logging
import os
import shutil
import socket
import struct
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from app.broker import strictjson
from app.broker.errors import BrokerError, Code, Status
from app.broker.fields import is_id
from app.broker.protocol import read_frame

SOCKET = Path("/run/jfm/broker/broker.sock")
STAGING = Path("/var/lib/jfm/staging/cert")
TIMEOUT = 60.0
log = logging.getLogger("jfm_cert")


class BrokerUnavailableError(RuntimeError):
    """No usable reply; the outcome is unknown, so the same key has to run again."""


@dataclass(frozen=True)
class Reply:
    status: str
    result: dict[str, Any]
    code: str | None = None
    retry: str | None = None

    @property
    def succeeded(self) -> bool:
        return self.status == "succeeded"


def _checked(reply: Any, request_id: str) -> Reply:
    """The reply, if it is exactly what protocol 1 allows for this request."""
    fields = {"protocol", "request_id", "status", "operation_id", "result", "error"}
    if (
        not isinstance(reply, dict)
        or set(reply) - fields
        or type(reply.get("protocol")) is not int
        or reply.get("protocol") != 1
        or reply.get("request_id") != request_id
        or (reply.get("operation_id") is not None and not is_id(reply["operation_id"]))
    ):
        raise BrokerUnavailableError
    status, result, error = Status(reply["status"]), reply.get("result"), reply.get("error")
    if result is not None and not isinstance(result, dict):
        raise BrokerUnavailableError
    if error is not None and (not isinstance(error, dict) or set(error) != {"code", "message", "retry"}):
        raise BrokerUnavailableError
    refused = status in (Status.REJECTED, Status.FAILED, Status.UNCERTAIN)
    if (status == Status.SUCCEEDED and (error is not None or result is None)) or (refused and error is None):
        raise BrokerUnavailableError
    code, retry = (str(Code(error["code"])), str(error["retry"])) if error else (None, None)
    return Reply(str(status), result or {}, code, retry)


@dataclass(frozen=True)
class Broker:
    socket_path: Path = SOCKET
    staging: Path = STAGING
    expected_uid: int = 0

    def call(self, operation: str, params: dict[str, Any], key: str | None = None) -> Reply:
        request_id = uuid.uuid4().hex
        body: dict[str, Any] = {
            "protocol": 1,
            "request_id": request_id,
            "operation": operation,
            "deadline_ms": int(TIMEOUT * 500),
            "params": params,
        }
        if key is not None:
            body["idempotency_key"] = key
        payload = json.dumps(body).encode()
        try:
            with socket.socket(socket.AF_UNIX) as connection:
                connection.settimeout(TIMEOUT)
                connection.connect(os.fspath(self.socket_path))
                peer = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
                if struct.unpack("3i", peer)[1] != self.expected_uid:
                    raise BrokerUnavailableError
                deadline = time.monotonic() + TIMEOUT
                connection.sendall(struct.pack("!I", len(payload)) + payload)
                reply = strictjson.loads(read_frame(connection, deadline - time.monotonic()))
            return _checked(reply, request_id)
        except (OSError, ValueError, KeyError, TypeError, AttributeError, BrokerError) as exc:
            raise BrokerUnavailableError from exc

    def publish(self, chain: bytes, key: bytes, revision: int, retry: int = 0) -> Reply:
        """Stage the pair and publish it; the idempotency key is stable per revision, pair and `retry`."""
        files = {"fullchain.pem": chain, "privkey.pem": key}
        entries = [
            {"path": name, "size": len(data), "digest": f"sha256:{hashlib.sha256(data).hexdigest()}"}
            for name, data in files.items()
        ]
        manifest = json.dumps({"schema_version": 1, "files": entries}).encode()
        digest = f"sha256:{hashlib.sha256(manifest).hexdigest()}"
        identifier = hashlib.sha256(f"{revision}:{digest}:{retry}".encode()).hexdigest()[:32]
        self.clear_staging()
        directory = self.staging / identifier
        directory.mkdir(mode=0o700)
        failed = False
        try:
            for name, data in (files | {"manifest.json": manifest}).items():
                with os.fdopen(os.open(directory / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
                    stream.write(data)
            return self.call(
                "certificate.publish",
                {"certificate": {"artifact_id": identifier, "digest": digest}, "targets": ["kumomta", "dovecot"]},
                identifier,
            )
        except BaseException:
            failed = True
            raise
        finally:
            try:
                shutil.rmtree(directory)
            except OSError:
                if not failed:
                    raise
                log.warning("event=certificate_staging_not_removed")

    def clear_staging(self) -> None:
        """Remove what a killed worker left, private keys included."""
        for path in self.staging.iterdir():
            if path.is_dir() and not path.is_symlink():
                shutil.rmtree(path)
            else:
                path.unlink()
