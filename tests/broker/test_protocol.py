#
# tests/broker/test_protocol.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Framing, strict decoding, caller matrix and refused operations (BR2, BR7)."""

import json
import socket
import struct
import threading
import time
from contextlib import ExitStack, suppress

import pytest
from conftest import check, receive
from jfm_broker.config import Config
from jfm_broker.errors import BrokerError
from jfm_broker.policy import authorize
from jfm_broker.protocol import MAX_FRAME, Operation, read_frame


def request(**changes: object) -> bytes:
    body = {"protocol": 1, "request_id": "r1", "operation": "generation.observe", "deadline_ms": 1000}
    return json.dumps(body | {"params": {"engine": "dovecot"}} | changes).encode()


@pytest.mark.parametrize(
    ("payload", "code"),
    [
        (b'{"protocol":1,"protocol":1}', "invalid_request"),
        (b'{"a":NaN}', "invalid_request"),
        (b"[" * 5000, "invalid_request"),
        (b"\xff", "invalid_request"),
        (request(protocol=2), "unsupported_protocol"),
        (request(extra=1), "invalid_request"),
        (request(operation="exec"), "invalid_request"),
        (request(params={"engine": "dovecot", "path": "/etc"}), "invalid_request"),
        (request(deadline_ms=True), "invalid_request"),
        (request(operation="dkim.retire", params={"domain": "a.test", "selector": "s"}), "invalid_request"),
    ],
)
def test_malformed_requests_are_rejected(broker, payload, code):
    reply = broker.raw(payload)
    check.assertEqual((reply["status"], reply["error"]["code"]), ("rejected", code))


def test_oversized_and_truncated_frames_are_rejected(broker):
    check.assertEqual(broker.raw(b"", prefix=MAX_FRAME + 1)["error"]["code"], "invalid_request")
    check.assertEqual(broker.raw(b"{", prefix=100)["error"]["code"], "invalid_request")


SLOW_FRAME_BOUND = 4


def test_slow_frame_hits_the_total_deadline(broker):
    started = time.monotonic()
    with broker.connect() as client:
        client.settimeout(0.2)
        client.sendall(struct.pack("!I", 100))
        reply = b""
        for _ in range(8):
            with suppress(TimeoutError):
                reply = client.recv(4, socket.MSG_PEEK)
            if reply:
                break
            try:
                client.sendall(b" ")
            except BrokenPipeError:
                break
        # Read the protocol frame, not EOF after a deadline rejection with unread caller bytes.
        check.assertEqual(json.loads(read_frame(client, SLOW_FRAME_BOUND))["error"]["code"], "invalid_request")
    check.assertLess(time.monotonic() - started, SLOW_FRAME_BOUND)


def test_connection_flood_is_bounded_and_broker_stays_responsive(broker, monkeypatch):
    accepted = threading.Event()
    proceed = threading.Event()
    released = threading.Event()
    limit = broker.config.max_connections_per_uid
    lock = threading.Lock()
    processed_count = 0
    released_count = 0
    process_request = broker.server.process_request
    process_thread = broker.server.process_request_thread

    def counted_request(client, address):
        nonlocal processed_count
        process_request(client, address)
        processed_count += 1
        if processed_count == limit:
            accepted.set()

    def gated_thread(client, address):
        nonlocal released_count
        # Control scheduling only: the real server still owns admission counts and socket handling.
        proceed.wait(timeout=5)
        process_thread(client, address)
        with lock:
            released_count += 1
            if released_count == limit:
                released.set()

    monkeypatch.setattr(broker.server, "process_request", counted_request)
    monkeypatch.setattr(broker.server, "process_request_thread", gated_thread)
    with ExitStack() as sockets:
        idle = []
        try:
            idle.extend(sockets.enter_context(broker.connect()) for _ in range(limit))
            check.assertTrue(accepted.wait(timeout=5), "Server did not account for all idle connections")
            with broker.connect() as extra:
                check.assertEqual(extra.recv(1), b"")
        finally:
            proceed.set()
            for client in idle:
                with suppress(OSError):
                    client.shutdown(socket.SHUT_RDWR)
    check.assertTrue(released.wait(timeout=5), "Server did not release the idle connection capacity")
    check.assertEqual(broker.call("generation.observe", {"engine": "dovecot"})["status"], "succeeded")


@pytest.mark.parametrize("data", [b"x", struct.pack("!I", 100) + b"{}", struct.pack("!I", 2) + b"{}extra"])
def test_response_receiver_rejects_invalid_frames(data):
    client, sender = socket.socketpair()
    with client, sender:
        sender.sendall(data)
        sender.shutdown(socket.SHUT_WR)
        with pytest.raises(AssertionError):
            receive(client)


def test_response_receiver_accepts_valid_frame():
    client, sender = socket.socketpair()
    with client, sender:
        sender.sendall(struct.pack("!I", 2) + b"{}")
        sender.shutdown(socket.SHUT_WR)
        check.assertEqual(receive(client), {})


def test_matrix_denies_every_unlisted_pair():
    config = Config()
    allowed = set()
    for uid in (0, config.manager_uid, config.cert_uid, 10003, 10010, 10020, 10030, 65534):
        for operation in Operation:
            try:
                authorize(config, uid, operation)
            except BrokerError as error:
                check.assertEqual(error.code, "forbidden_caller")
            else:
                allowed.add((uid, str(operation)))
    check.assertEqual({uid for uid, _ in allowed}, {0, config.manager_uid, config.cert_uid})
    check.assertEqual({op for uid, op in allowed if uid == config.cert_uid}, {"certificate.publish", "operation.get"})
    check.assertEqual({op for uid, op in allowed if uid == 0}, {"setup.seal", "restore.commit", "operation.get"})
    check.assertNotIn((config.manager_uid, "certificate.publish"), allowed)
    check.assertNotIn((config.manager_uid, "restore.commit"), allowed)


@pytest.mark.parametrize(
    ("operation", "params", "code"),
    [
        ("backup.start", {"backup_id": "b1"}, "engine_unavailable"),
        ("restore.commit", {"restore_id": "r1", "manifest_digest": "sha256:" + "0" * 64}, "forbidden_caller"),
        ("setup.observe", {}, "engine_unavailable"),
        ("setup.seal", {"expected_revision": 0}, "engine_unavailable"),
        ("dkim.generate", {"domain": "example.test", "selector": "s1"}, "engine_unavailable"),
        (
            "certificate.publish",
            {"certificate": {"artifact_id": "a", "digest": "sha256:" + "0" * 64}, "targets": ["dovecot"]},
            "forbidden_caller",
        ),
    ],
)
def test_unimplemented_and_foreign_operations_never_succeed(broker, operation, params, code):
    reply = broker.call(operation, params)
    check.assertEqual((reply["status"], reply["error"]["code"]), ("rejected", code))


def test_restore_is_refused_for_the_operator_too(broker):
    broker.restart(admin_uid=broker.config.manager_uid, manager_uid=broker.config.manager_uid + 5)
    reply = broker.call("restore.commit", {"restore_id": "r1", "manifest_digest": "sha256:" + "0" * 64})
    check.assertEqual(reply["error"]["code"], "engine_unavailable")
