#!/usr/bin/env python3
#
# tests/broker/test_protocol.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Framing, strict decoding, caller matrix and refused operations (BR2, BR7)."""

import itertools
import json
import socket
import socketserver
import struct
import threading
import time
from contextlib import ExitStack, suppress

import pytest
from conftest import check, receive

from app.broker import server as server_module
from app.broker.config import Config
from app.broker.errors import BrokerError
from app.broker.policy import authorize
from app.broker.protocol import MAX_FRAME, Operation, read_frame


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
    check.assertEqual(
        {op for uid, op in allowed if uid == config.cert_uid},
        {"certificate.publish", "certificate.report", "setup.observe", "operation.get"},
    )
    check.assertEqual({op for uid, op in allowed if uid == 0}, {"setup.seal", "restore.commit", "operation.get"})
    check.assertNotIn((config.manager_uid, "certificate.publish"), allowed)
    check.assertNotIn((config.manager_uid, "certificate.report"), allowed)
    check.assertNotIn((config.manager_uid, "restore.commit"), allowed)
    check.assertEqual({uid for uid, op in allowed if op == "engine.observe"}, {config.manager_uid})


def test_peer_identity_is_read_once_and_capacity_is_released(broker, monkeypatch):
    broker.restart(max_connections=1)
    original = server_module.peer_uid
    calls = []

    def one_read(connection):
        calls.append(connection)
        if len(calls) > 1:
            message = "Peer credentials unavailable after admission"
            raise OSError(message)
        return original(connection)

    monkeypatch.setattr(server_module, "peer_uid", one_read)
    monkeypatch.setattr(
        socketserver.ThreadingMixIn,
        "process_request",
        lambda owner, connection, address: owner.process_request_thread(connection, address),
    )
    for _ in range(2):
        calls.clear()
        client, connection = socket.socketpair()
        with client:
            body = request()
            client.sendall(struct.pack("!I", len(body)) + body)
            client.shutdown(socket.SHUT_WR)
            broker.server.process_request(connection, "fixture")
            check.assertEqual(receive(client)["status"], "succeeded")
        check.assertEqual(connection.fileno(), -1)
        check.assertEqual(len(calls), 1)
        with pytest.raises(KeyError):
            broker.server.caller_uid(connection)


def test_server_error_logging_without_active_exception_is_safe(broker, caplog):
    broker.server.handle_error(None, None)
    check.assertIn("event=connection_error type=unknown", caplog.text)


def test_handler_failure_closes_socket_and_releases_admission_capacity(broker, monkeypatch):
    broker.restart(max_connections=1)
    original = broker.server.finish_request

    def failed(*_args):
        raise OSError

    monkeypatch.setattr(
        socketserver.ThreadingMixIn,
        "process_request",
        lambda owner, connection, address: owner.process_request_thread(connection, address),
    )
    monkeypatch.setattr(broker.server, "finish_request", failed)
    client, connection = socket.socketpair()
    with client:
        broker.server.process_request(connection, "fixture")
        check.assertEqual(client.recv(1), b"")
    check.assertEqual(connection.fileno(), -1)
    monkeypatch.setattr(broker.server, "finish_request", original)
    check.assertEqual(broker.call("generation.observe", {"engine": "dovecot"})["status"], "succeeded")


def test_thread_start_failure_closes_socket_and_releases_capacity(broker, monkeypatch):
    broker.restart(max_connections=1)

    def failed(*_args):
        raise RuntimeError

    with monkeypatch.context() as injected:
        injected.setattr(threading.Thread, "start", failed)
        client, connection = socket.socketpair()
        with client:
            broker.server.process_request(connection, "fixture")
            check.assertEqual(client.recv(1), b"")
        check.assertEqual(connection.fileno(), -1)
    check.assertEqual(broker.call("generation.observe", {"engine": "dovecot"})["status"], "succeeded")


def test_missing_peer_credentials_closes_unadmitted_socket(broker, monkeypatch):
    def missing(_connection):
        raise OSError

    with monkeypatch.context() as injected:
        injected.setattr(server_module, "peer_uid", missing)
        client, connection = socket.socketpair()
        with client:
            broker.server.process_request(connection, "fixture")
            check.assertEqual(client.recv(1), b"")
        check.assertEqual(connection.fileno(), -1)
    check.assertEqual(broker.call("generation.observe", {"engine": "dovecot"})["status"], "succeeded")


_DIGEST = "sha256:" + "0" * 64
_REFUSED = {
    "backup.start": {"backup_id": "b1"},
    "restore.commit": {"restore_id": "r1", "manifest_digest": _DIGEST},
}


@pytest.mark.parametrize("operation", sorted(_REFUSED))
@pytest.mark.parametrize("caller", ["manager", "cert", "foreign"])
def test_later_operations_are_refused_after_the_caller_check(broker, caller, operation):
    uid = broker.config.manager_uid
    if caller == "cert":
        broker.restart(manager_uid=uid + 7, cert_uid=uid)
    elif caller == "foreign":
        broker.restart(manager_uid=uid + 7, cert_uid=uid + 8)
    permitted = caller == "manager" and operation == "backup.start"
    before = sorted(broker.config.state_dir.rglob("*"))
    reply = broker.call(operation, _REFUSED[operation])
    expected = "operation_unavailable" if permitted else "forbidden_caller"
    check.assertEqual((reply["status"], reply["error"]["code"]), ("rejected", expected))
    check.assertEqual(sorted(broker.config.state_dir.rglob("*")), before)


@pytest.mark.parametrize(
    ("operation", "params"),
    [
        ("claim.consume", {"token": "A" * 42}),
        (
            "setup.install",
            {
                "host_name": "mail.example.test",
                "mail_domain": "example.test",
                "tls_mode": "manual",
                "expected_revision": 0,
                "web_host_name": "web.example.test",
            },
        ),
        ("certificate.report", {"revision": 1, "state": "failed", "error": "free text"}),
    ],
)
def test_parameters_of_later_operations_are_closed(broker, operation, params):
    check.assertEqual(broker.call(operation, params)["error"]["code"], "invalid_request")


def test_total_connection_limit_applies_across_callers(broker):
    broker.restart(max_connections=2)
    idle = [broker.connect() for _ in range(2)]
    try:
        with broker.connect() as extra:
            check.assertEqual(extra.recv(1), b"")
    finally:
        for client in idle:
            client.shutdown(socket.SHUT_RDWR)
            client.close()


def test_certificate_identity_observes_setup_but_cannot_consume_the_claim(broker):
    uid = broker.config.manager_uid
    broker.restart(manager_uid=uid + 7, cert_uid=uid)
    check.assertEqual(broker.call("setup.observe", {})["status"], "succeeded")
    reply = broker.call("claim.consume", {"token": "A" * 43})
    check.assertEqual((reply["status"], reply["error"]["code"]), ("rejected", "forbidden_caller"))


def idle_server(broker, monkeypatch) -> server_module.BrokerServer:
    """A server that accepts nothing, so only the test runs its periodic actions; every timer is due."""
    broker.stop()
    for name in ("SWEEP_INTERVAL", "CERTIFICATE_INTERVAL", "RECONCILE_INTERVAL"):
        monkeypatch.setattr(server_module, name, 0.0)
    return server_module.BrokerServer(broker.config)


@pytest.mark.parametrize("action", ["sweep_keys", "refresh_certificate", "reconcile_services"])
def test_a_periodic_action_never_runs_twice_at_once(broker, monkeypatch, action):
    server = idle_server(broker, monkeypatch)
    release, started = threading.Event(), []

    def blocked() -> bool:
        started.append(None)
        release.wait(10)
        return True

    monkeypatch.setattr(server.dispatcher, action, blocked)
    if action == "reconcile_services":
        monkeypatch.setattr(server.dispatcher, "refresh_certificate", lambda: None)
    for _ in range(3):
        server.service_actions()
    release.set()
    server.server_close()
    check.assertEqual(len(started), 1)
    server.service_actions()
    server.server_close()
    check.assertEqual(len(started), 2)
    broker.start()


def test_a_sweep_that_found_a_change_running_is_retried_with_growing_delays(broker, monkeypatch):
    server = idle_server(broker, monkeypatch)
    monkeypatch.setattr(server_module, "SWEEP_INTERVAL", 60.0)
    monkeypatch.setattr(server_module, "CERTIFICATE_INTERVAL", 3600.0)
    clock = [time.monotonic() + 7200.0]
    begin = clock[0]
    started: list[float] = []
    outcomes = [False] * 5 + [True] + [False] * 2

    def sweep() -> bool:
        started.append(clock[0] - begin)
        return outcomes[len(started) - 1]

    monkeypatch.setattr(server.dispatcher, "sweep_keys", sweep)
    monkeypatch.setattr(server_module.time, "monotonic", lambda: clock[0])
    while len(started) < len(outcomes):
        server.service_actions()
        server.server_close()
        clock[0] += 1.0
        check.assertLess(clock[0] - begin, 600)
    # Capped at the regular interval; the sixth run succeeds and resets the growth.
    waits = [later - earlier for earlier, later in itertools.pairwise(started)]
    check.assertEqual([round(wait) for wait in waits], [10, 20, 40, 60, 60, 60, 10])
    broker.start()
