#!/usr/bin/env python3
#
# tests/certificates/test_challenge.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""The public HTTP-01 responder over real sockets, and its handoff from the port holder."""

import contextlib
import errno
import os
import socket
import threading
import time
import unittest
from pathlib import Path

import pytest

from app.broker import listener as holder
from app.certificates import challenge

check = unittest.TestCase()
PATH = "/.well-known/acme-challenge/token-1"


@pytest.fixture
def served():
    listener, guard = holder.bind(0)
    responder = challenge.Responder(listener, deadline=0.5)
    responder.publish("token-1", "token-1.thumbprint")
    with guard, listener:
        responder.open()
        responder.start()
        yield responder, listener.getsockname()[1]
        listener.shutdown(socket.SHUT_RDWR)


def ask(port, request):
    with socket.create_connection(("127.0.0.1", port), timeout=3) as client:
        client.sendall(request)
        reply = b""
        while chunk := client.recv(4096):
            reply += chunk
    return reply


def test_get_and_head_answer_a_published_token(served):
    _, port = served
    check.assertTrue(ask(port, f"GET {PATH} HTTP/1.1\r\nHost: x\r\n\r\n".encode()).endswith(b"\r\ntoken-1.thumbprint"))
    head = ask(port, f"HEAD {PATH} HTTP/1.1\r\n\r\n".encode())
    check.assertTrue(head.startswith(b"HTTP/1.1 200 ") and head.endswith(b"\r\n\r\n"))


@pytest.mark.parametrize(
    "request_line",
    [
        f"POST {PATH} HTTP/1.1",
        f"GET {PATH}?x=1 HTTP/1.1",
        f"GET {PATH}/ HTTP/1.1",
        "GET /.well-known/acme-challenge/other HTTP/1.1",
        "GET /.well-known/acme-challenge/../../etc/passwd HTTP/1.1",
        "GET / HTTP/1.1",
        f"GET http://x{PATH} HTTP/1.1",
    ],
)
def test_everything_else_is_not_found(served, request_line):
    _, port = served
    check.assertTrue(ask(port, f"{request_line}\r\n\r\n".encode()).startswith(b"HTTP/1.1 404 "))


@pytest.mark.parametrize("data", [b"GET " + b"a" * 5000, f"GET {PATH} HTTP/1.1\r\n".encode()])
def test_oversized_and_slow_requests_get_no_answer_body(served, data):
    _, port = served
    try:
        reply = ask(port, data)
    except ConnectionError:
        return
    check.assertNotIn(b"thumbprint", reply)


def test_nothing_is_logged_and_a_closed_responder_answers_nothing(served, caplog, capsys):
    responder, port = served
    check.assertIn(b"200", ask(port, f"GET {PATH} HTTP/1.1\r\n\r\n".encode()))
    responder.close()
    check.assertEqual(ask(port, b""), b"")
    check.assertEqual((caplog.text, capsys.readouterr()), ("", ("", "")))


def test_removed_and_closed_tokens_are_no_longer_served_after_reopening(served):
    responder, port = served
    request = f"GET {PATH} HTTP/1.1\r\n\r\n".encode()
    responder.remove("token-1")
    check.assertTrue(ask(port, request).startswith(b"HTTP/1.1 404 "))
    responder.publish("token-1", "token-1.new-thumbprint")
    check.assertTrue(ask(port, request).endswith(b"token-1.new-thumbprint"))
    responder.close()
    responder.open()
    check.assertTrue(ask(port, request).startswith(b"HTTP/1.1 404 "))


@pytest.mark.parametrize("allowed", [True, False])
def test_only_the_certificate_uid_receives_port_80(tmp_path, allowed):
    path = str(tmp_path / "handoff.sock")
    listener, guard = holder.bind(0)
    with socket.socket(socket.AF_UNIX) as server, guard, listener:
        server.bind(path)
        server.listen()
        uid = os.getuid() if allowed else os.getuid() + 1

        def answer():
            holder.serve(server, listener, uid)

        thread = threading.Thread(target=answer)
        thread.start()
        port = listener.getsockname()[1]
        if allowed:
            with challenge.receive(path, port=port, holder_uid=os.getuid()) as received:
                check.assertEqual(received.getsockname(), listener.getsockname())
                check.assertFalse(received.get_inheritable())
        else:
            with pytest.raises(RuntimeError):
                challenge.receive(path, port=port, holder_uid=os.getuid())
        thread.join(timeout=5)
    check.assertEqual((holder.HTTP01_PORT, str(holder.ACME_HANDOFF)), (challenge.PORT, challenge.HANDOFF))


def test_a_failed_thread_start_drops_the_connection_and_keeps_serving(served, monkeypatch):
    _, port = served
    start = threading.Thread.start

    def refuse_once(_thread):
        monkeypatch.setattr(threading.Thread, "start", start)
        raise RuntimeError

    monkeypatch.setattr(threading.Thread, "start", refuse_once)
    check.assertEqual(ask(port, b""), b"")
    check.assertIn(b"200", ask(port, f"GET {PATH} HTTP/1.1\r\n\r\n".encode()))


@pytest.mark.parametrize("case", ["not_listening", "datagram", "two_descriptors", "marker"])
def test_an_unexpected_handoff_is_refused(tmp_path, case):
    path = str(tmp_path / "handoff.sock")
    kind = socket.SOCK_DGRAM if case == "datagram" else socket.SOCK_STREAM
    with socket.socket(socket.AF_UNIX) as server, socket.socket(socket.AF_INET, kind) as passed:
        server.bind(path)
        server.listen()
        passed.bind(("127.0.0.1", 0))
        if case in ("two_descriptors", "marker"):
            passed.listen()
        descriptors = [passed.fileno()] * (2 if case == "two_descriptors" else 1)

        def answer():
            connection, _ = server.accept()
            with connection:
                socket.send_fds(connection, [b"x" if case == "marker" else b"\0"], descriptors)

        thread = threading.Thread(target=answer)
        thread.start()
        with pytest.raises(challenge.HandoffError):
            challenge.receive(path, port=passed.getsockname()[1], holder_uid=os.getuid())
        thread.join(timeout=5)


@pytest.mark.parametrize("case", ["file_only", "file_first", "file_last", "inheritable", "truncated", "interrupted"])
def test_failed_handoff_closes_every_received_descriptor(tmp_path, monkeypatch, case):
    path = str(tmp_path / "handoff.sock")
    raw, closed = [], []
    recv_fds = socket.recv_fds
    close_fd, close_socket = os.close, socket.socket.close

    def receive_fds(*args):
        result = recv_fds(*args)
        raw.extend(result[1])
        return result[0], result[1], result[2] | (socket.MSG_CTRUNC if case == "truncated" else 0), result[3]

    def refuse_inheritance(_socket, _inheritable):
        if case == "interrupted":
            raise SystemExit(7)
        raise OSError(errno.EIO, "Synthetic descriptor inheritance failure")

    def close_descriptor(descriptor):
        if descriptor in raw:
            closed.append(descriptor)
        close_fd(descriptor)

    def close_received(candidate):
        if candidate.fileno() in raw:
            closed.append(candidate.fileno())
        close_socket(candidate)

    with (
        socket.socket(socket.AF_UNIX) as server,
        socket.socket(socket.AF_INET) as passed,
        (tmp_path / "not-a-socket").open("wb") as file,
    ):
        server.bind(path)
        server.listen()
        passed.bind(("127.0.0.1", 0))
        passed.listen()
        descriptors = {
            "file_only": [file.fileno()],
            "file_first": [file.fileno(), passed.fileno()],
            "file_last": [passed.fileno(), file.fileno()],
            "inheritable": [passed.fileno()],
            "truncated": [passed.fileno()],
            "interrupted": [passed.fileno()],
        }[case]

        def answer():
            connection, _ = server.accept()
            with connection:
                socket.send_fds(connection, [b"\0"], descriptors)

        before = len(list(Path("/proc/self/fd").iterdir()))
        thread = threading.Thread(target=answer)
        thread.start()
        monkeypatch.setattr(socket, "recv_fds", receive_fds)
        monkeypatch.setattr(os, "close", close_descriptor)
        monkeypatch.setattr(socket.socket, "close", close_received)
        if case in ("inheritable", "interrupted"):
            monkeypatch.setattr(socket.socket, "set_inheritable", refuse_inheritance)
        try:
            with pytest.raises(SystemExit if case == "interrupted" else challenge.HandoffError):
                challenge.receive(path, port=passed.getsockname()[1], holder_uid=os.getuid())
            thread.join(timeout=5)
            check.assertFalse(thread.is_alive())
            check.assertEqual(len(raw), len(descriptors))
            check.assertEqual(len(list(Path("/proc/self/fd").iterdir())), before)
            for descriptor in raw:
                check.assertEqual(closed.count(descriptor), 1)
        finally:
            thread.join(timeout=5)
            for descriptor in raw:
                with contextlib.suppress(OSError):
                    close_fd(descriptor)


def test_idle_connections_do_not_keep_a_request_out(served):
    _, port = served
    idle = [socket.create_connection(("127.0.0.1", port), timeout=3) for _ in range(challenge.MAX_CONNECTIONS)]
    try:
        check.assertIn(b"200", ask(port, f"GET {PATH} HTTP/1.1\r\n\r\n".encode()))
    finally:
        for one in idle:
            one.close()


def test_a_shortage_of_descriptors_does_not_end_the_responder():
    class Listener:
        calls = 0
        expected = 2

        def accept(self):
            self.calls += 1
            raise OSError(errno.EMFILE if self.calls == 1 else errno.EBADF, "x")

    listener = Listener()
    responder = challenge.Responder(listener)
    responder.start()
    end = time.monotonic() + 3
    while listener.calls < listener.expected and time.monotonic() < end:
        time.sleep(0.01)
    check.assertEqual(listener.calls, listener.expected)
