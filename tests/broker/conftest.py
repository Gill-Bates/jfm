#!/usr/bin/env python3
#
# tests/broker/conftest.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""A real broker on a real socket; the test UID plays the manager."""

import hashlib
import json
import os
import socket
import struct
import threading
import unittest
import uuid
import xmlrpc.client
import xmlrpc.server
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path
from socketserver import UnixStreamServer

import pytest

from app.broker.config import Config
from app.broker.protocol import ENGINES, MAX_FRAME
from app.broker.server import BrokerServer

DATA = {
    "dovecot": {
        "users.json": {
            "users": [
                {
                    "tenant_id": "t1",
                    "mailbox_id": "m1",
                    "address": "user@example.test",
                    "password_hash": "{ARGON2ID}$argon2id$v=19$m=65536,t=3,p=1$c2FsdHNhbHQ$aGFzaGhhc2g",
                    "quota_bytes": 1024,
                }
            ]
        }
    },
    "kumomta": {
        "policy.json": {
            "domains": [{"tenant_id": "t1", "name": "example.test"}],
            "recipients": [{"tenant_id": "t1", "address": "a@example.test", "targets": ["user@example.test"]}],
            "required_tls_domains": ["example.org"],
            "max_message_bytes": 1000,
        }
    },
    "rspamd": {"settings.json": {"signing": [], "add_header_score": 5, "reject_score": 15.0}},
}


check = unittest.TestCase()


def sha(data: bytes) -> str:
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


class Broker:
    def __init__(self, config: Config) -> None:
        self.config = config
        self.server: BrokerServer
        self.thread: threading.Thread
        self.start()

    def start(self) -> None:
        self.server = BrokerServer(self.config)
        self.thread = threading.Thread(target=self.server.serve_forever, args=(0.02,))
        self.thread.start()

    def stop(self) -> None:
        self.server.shutdown()
        self.thread.join()
        self.server.server_close()

    def restart(self, **changes: object) -> None:
        self.stop()
        self.config = replace(self.config, **changes)
        self.start()

    def connect(self) -> socket.socket:
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client.settimeout(20)
        client.connect(str(self.config.socket_path))
        return client

    def raw(self, payload: bytes, *, prefix: int | None = None) -> dict:
        with self.connect() as client:
            client.sendall(struct.pack("!I", len(payload) if prefix is None else prefix) + payload)
            client.shutdown(socket.SHUT_WR)
            return receive(client)

    def call(self, operation: str, params: dict, key: str | None = None, deadline_ms: int = 15000) -> dict:
        body = {"protocol": 1, "request_id": "r1", "operation": operation, "params": params}
        body["deadline_ms"] = deadline_ms
        body["idempotency_key"] = key or uuid.uuid4().hex
        return self.raw(json.dumps(body).encode())

    @property
    def staging(self) -> Path:
        return self.config.staging_anchor / self.config.staging_roots[os.getuid()]

    def stage(self, engine: str = "dovecot", generation: int = 1, data: dict | None = None) -> dict:
        """Write an artifact into the caller staging root and return the install parameters."""
        directory = self.staging / uuid.uuid4().hex
        directory.mkdir(mode=0o700)
        entries = []
        for name, body in (data or DATA[engine]).items():
            content = json.dumps(body).encode()
            (directory / name).write_bytes(content)
            (directory / name).chmod(0o600)
            entries.append({"path": name, "size": len(content), "digest": sha(content)})
        manifest = json.dumps(
            {
                "schema_version": 1,
                "engine": engine,
                "engine_version": "test",
                "generation": generation,
                "desired_revision": generation,
                "created_at": "2026-12-23T00:00:00Z",
                "files": entries,
            }
        ).encode()
        (directory / "manifest.json").write_bytes(manifest)
        (directory / "manifest.json").chmod(0o600)
        return {
            "engine": engine,
            "artifact": {"artifact_id": directory.name, "digest": sha(manifest)},
            "generation": generation,
            "expected_generation": generation - 1,
        }


def receive(client: socket.socket) -> dict:
    data = bytearray()
    while chunk := client.recv(65536):
        data += chunk
    if not data:
        return {}
    check.assertGreaterEqual(len(data), 4, "Truncated response frame header")
    (length,) = struct.unpack("!I", data[:4])
    check.assertGreater(length, 0, "Empty response frame")
    check.assertLessEqual(length, MAX_FRAME, "Oversized response frame")
    check.assertEqual(length, len(data) - 4, "Response frame size differs from its prefix")
    return json.loads(data[4:])


class FakeSupervisor:
    """XML-RPC on a Unix socket with the three supervisor methods the broker uses."""

    def __init__(self, path: Path) -> None:
        self.states = {"clamd": "STOPPED", "freshclam": "STOPPED"}
        self.broken: set[str] = set()
        self.hanging: set[str] = set()
        self.starting: set[str] = set()
        self.waited = False
        self.uptime = 3600
        self.pids: dict[str, int] = {}

        class Handler(xmlrpc.server.SimpleXMLRPCRequestHandler):
            disable_nagle_algorithm = False

            def address_string(self) -> str:
                return "unix"

        class Server(UnixStreamServer, xmlrpc.server.SimpleXMLRPCDispatcher):
            pass

        self.server = Server(str(path), Handler)
        xmlrpc.server.SimpleXMLRPCDispatcher.__init__(self.server)
        self.server.logRequests = False
        self.server.register_function(self.info, "supervisor.getProcessInfo")
        self.server.register_function(self.all_info, "supervisor.getAllProcessInfo")
        self.server.register_function(self.start_process, "supervisor.startProcess")
        self.server.register_function(self.stop_process, "supervisor.stopProcess")
        self.thread = threading.Thread(target=self.server.serve_forever, args=(0.02,))
        self.thread.start()

    def info(self, name: str) -> dict:
        return {"statename": self.states[name]}

    def all_info(self) -> list[dict]:
        return [
            {
                "name": name,
                "statename": state,
                "pid": self.pids.get(name, 0),
                "start": 1000,
                "now": 1000 + self.uptime,
                "description": "pid 1, uptime 0:00:01",
                "logfile": "/var/log/secret.log",
            }
            for name, state in self.states.items()
        ]

    def start_process(self, name: str, wait: bool = True) -> bool:
        if self.states[name] == "STOPPING":
            return True  # the real supervisor accepts and ignores this
        if self.states[name] == "RUNNING":
            raise xmlrpc.client.Fault(60, "ALREADY_STARTED")
        self.waited |= wait
        self.states[name] = "STARTING" if name in self.starting else "RUNNING"
        if name in self.broken:
            self.states[name] = "FATAL"
        return True

    def stop_process(self, name: str, wait: bool = True) -> bool:
        if self.states[name] != "RUNNING":
            raise xmlrpc.client.Fault(70, "NOT_RUNNING")
        self.waited |= wait
        self.states[name] = "STOPPING" if name in self.hanging else "STOPPED"
        return True

    def close(self) -> None:
        self.server.shutdown()
        self.thread.join()
        self.server.server_close()


@pytest.fixture
def supervisor(tmp_path: Path) -> Iterator[FakeSupervisor]:
    fake = FakeSupervisor(tmp_path / "supervisor.sock")
    yield fake
    fake.close()


@pytest.fixture
def broker(tmp_path: Path, request: pytest.FixtureRequest) -> Iterator[Broker]:
    request.getfixturevalue("supervisor")
    tmp_path.chmod(0o700)
    staging = tmp_path / "staging"
    staging.mkdir(mode=0o700)
    (staging / "manager").mkdir(mode=0o700)
    (tmp_path / "state").mkdir(mode=0o700)
    uid = os.getuid()
    config = Config(
        socket_path=tmp_path / "broker.sock",
        state_dir=tmp_path / "state",
        projection_root=tmp_path / "projections",
        staging_anchor=tmp_path,
        staging_roots={uid: "staging/manager"},
        supervisor_socket=tmp_path / "supervisor.sock",
        dkim_root=tmp_path / "dkim",
        tls_root=tmp_path / "tls",
        manager_uid=uid,
        cert_uid=uid + 1,
        admin_uid=uid + 2,
        build_uid=None,
        projection_gids=dict.fromkeys(ENGINES, -1),
        read_timeout=1.0,
    )
    instance = Broker(config)
    yield instance
    instance.stop()
