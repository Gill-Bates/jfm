#!/usr/bin/env python3
#
# tests/certificates/test_challenge.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""The public HTTP-01 responder over real sockets, and its handoff from the port holder."""

import os
import socket
import threading
import unittest

import pytest

from app.broker import listener as holder
from app.certificates import challenge

check = unittest.TestCase()
PATH = "/.well-known/acme-challenge/token-1"


@pytest.fixture
def served():
    listener, guard = holder.bind(0, listen=False)
    responder = challenge.Responder(listener, deadline=0.5)
    responder.publish("token-1", "token-1.thumbprint")
    with guard, listener:
        responder.open()
        yield responder, listener.getsockname()[1]
        responder.close()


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


def test_nothing_is_logged_and_a_closed_responder_refuses_until_reopened(served, caplog, capsys):
    responder, port = served
    ask(port, f"GET {PATH} HTTP/1.1\r\n\r\n".encode())
    responder.close()
    with pytest.raises(ConnectionRefusedError):
        ask(port, b"")
    responder.open()
    check.assertIn(b"200", ask(port, f"GET {PATH} HTTP/1.1\r\n\r\n".encode()))
    check.assertEqual((caplog.text, capsys.readouterr()), ("", ("", "")))


@pytest.mark.parametrize("allowed", [True, False])
def test_only_the_certificate_uid_receives_port_80(tmp_path, allowed):
    path = str(tmp_path / "handoff.sock")
    listener, guard = holder.bind(0, listen=False)
    with socket.socket(socket.AF_UNIX) as server, guard, listener:
        server.bind(path)
        server.listen()
        uid = os.getuid() if allowed else os.getuid() + 1

        def answer():
            holder.serve(server, listener, {}, uid)

        thread = threading.Thread(target=answer)
        thread.start()
        port = listener.getsockname()[1]
        if allowed:
            with challenge.receive(path, port=port, holder_uid=os.getuid()) as received:
                check.assertEqual(received.getsockname(), listener.getsockname())
        else:
            with pytest.raises(RuntimeError):
                challenge.receive(path, port=port, holder_uid=os.getuid())
        thread.join(timeout=5)
    check.assertEqual((holder.HTTP01_PORT, str(holder.ACME_HANDOFF)), (challenge.PORT, challenge.HANDOFF))
