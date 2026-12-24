#!/usr/bin/env python3
#
# app/certificates/challenge.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""HTTP-01 responder on the port 80 socket that root hands over. Nothing is logged, tokens are secrets."""

import contextlib
import re
import socket
import struct
import threading
import time

PORT = 80
HANDOFF = "/run/jfm/acme/listener.sock"
PREFIX = "/.well-known/acme-challenge/"
MAX_REQUEST = 4096
MAX_CONNECTIONS = 32
DEADLINE = 5.0
_REQUEST = re.compile(rb"(GET|HEAD) (/[A-Za-z0-9._~/-]*) HTTP/1\.[01]")


def receive(path: str = HANDOFF, *, port: int = PORT, holder_uid: int = 0) -> socket.socket:
    """The listening port 80 socket from the root holder."""
    with socket.socket(socket.AF_UNIX) as connection:
        connection.settimeout(DEADLINE)
        connection.connect(path)
        credentials = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        if struct.unpack("3i", credentials)[1] != holder_uid:
            raise HandoffError
        _, descriptors, _, _ = socket.recv_fds(connection, 1, 1)
    if len(descriptors) != 1:
        raise HandoffError
    listener = socket.socket(fileno=descriptors[0])
    listener.set_inheritable(False)
    if listener.getsockname()[1] != port:
        listener.close()
        raise HandoffError
    return listener


class HandoffError(RuntimeError):
    """The port 80 holder did not pass what is expected of it."""


class HandoffError(RuntimeError):
    """The port 80 holder did not pass what is expected of it."""


class Responder:
    """Answers GET and HEAD for published tokens only; everything else is 404."""

    def __init__(self, listener: socket.socket, deadline: float = DEADLINE) -> None:
        self._listener = listener
        self._deadline = deadline
        self._answers: dict[str, bytes] = {}
        self._slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        self._open = False

    def publish(self, token: str, key_authorization: str) -> None:
        self._answers[PREFIX + token] = key_authorization.encode("ascii")

    def clear(self) -> None:
        self._answers.clear()

    def start(self) -> None:
        threading.Thread(target=self._accept, daemon=True).start()

    def open(self) -> None:
        self._open = True

    def close(self) -> None:
        """Drop every connection unanswered; the port itself stays with its holder."""
        self._open = False
        self.clear()

    def _accept(self) -> None:
        while True:
            try:
                connection, _ = self._listener.accept()
            except ConnectionAbortedError:
                continue
            except OSError:
                return
            if not self._open or not self._slots.acquire(blocking=False):
                connection.close()
                continue
            threading.Thread(target=self._serve, args=(connection,), daemon=True).start()

    def _serve(self, connection: socket.socket) -> None:
        try:
            with connection, contextlib.suppress(OSError):
                connection.sendall(self._reply(self._read(connection)))
        finally:
            self._slots.release()

    def _read(self, connection: socket.socket) -> bytes:
        """The request head, or nothing if it is too large or too slow."""
        end = time.monotonic() + self._deadline
        data = b""
        while b"\r\n\r\n" not in data:
            remaining = end - time.monotonic()
            if remaining <= 0 or len(data) >= MAX_REQUEST:
                return b""
            connection.settimeout(remaining)
            chunk = connection.recv(MAX_REQUEST - len(data))
            if not chunk:
                return b""
            data += chunk
        return data

    def _reply(self, request: bytes) -> bytes:
        match = _REQUEST.fullmatch(request.split(b"\r\n", 1)[0])
        body = self._answers.get(match[2].decode("ascii")) if match else None
        status = b"200 OK" if body is not None else b"404 Not Found"
        body = body if body is not None else b""
        head = b"HTTP/1.1 %s\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\n" % (status, len(body))
        return head + b"Connection: close\r\n\r\n" + (b"" if match and match[1] == b"HEAD" else body)
