#!/usr/bin/env python3
#
# app/certificates/challenge.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""HTTP-01 responder on the port 80 socket that root hands over. No request is logged, tokens are secrets."""

import contextlib
import errno
import logging
import os
import re
import secrets
import socket
import struct
import threading
import time

from gillbates_acme_client import Backoff, http01_response

log = logging.getLogger("jfm_cert")

PORT = 80
HANDOFF = "/run/jfm/acme/listener.sock"
MAX_REQUEST = 4096
MAX_CONNECTIONS = 32
DEADLINE = 5.0
ACCEPT_FAILURES = Backoff(0.1, 2, 5)
_REQUEST = re.compile(rb"(GET|HEAD) (/[A-Za-z0-9._~/-]*) HTTP/1\.[01]")
_jitter = secrets.SystemRandom()


def receive(path: str = HANDOFF, *, port: int = PORT, holder_uid: int = 0) -> socket.socket:
    """The listening port 80 socket from the root holder."""
    with contextlib.ExitStack() as received, contextlib.ExitStack() as raw:
        with socket.socket(socket.AF_UNIX) as connection:
            connection.settimeout(DEADLINE)
            connection.connect(path)
            credentials = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
            if struct.unpack("3i", credentials)[1] != holder_uid:
                raise HandoffError
            marker, descriptors, flags, _ = socket.recv_fds(connection, 1, 2)
            for descriptor in descriptors:
                raw.callback(os.close, descriptor)
        if marker != b"\0" or flags & socket.MSG_CTRUNC or len(descriptors) != 1:
            raise HandoffError
        try:
            candidate = received.enter_context(socket.socket(fileno=descriptors[0]))
            # The socket now owns the raw descriptor; only its close may release it.
            raw.pop_all()
            if not _listening(candidate, port):
                raise HandoffError
            candidate.set_inheritable(False)
        except OSError:
            raise HandoffError from None
        received.pop_all()
        return candidate


def _listening(candidate: socket.socket, port: int) -> bool:
    return (
        candidate.family in (socket.AF_INET, socket.AF_INET6)
        and candidate.type == socket.SOCK_STREAM
        and candidate.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) == 1
        and candidate.getsockname()[1] == port
    )


class HandoffError(RuntimeError):
    """The port 80 holder did not pass what is expected of it."""


class Responder:
    """Answers GET and HEAD for published tokens only; everything else is 404."""

    def __init__(self, listener: socket.socket, deadline: float = DEADLINE) -> None:
        self._listener = listener
        self._deadline = deadline
        self._answers: dict[str, str] = {}
        # Open connections, oldest first.
        self._active: dict[socket.socket, None] = {}
        self._lock = threading.Lock()
        self._open = False

    def publish(self, token: str, key_authorization: str) -> None:
        with self._lock:
            self._answers[token] = key_authorization

    def remove(self, token: str) -> None:
        with self._lock:
            self._answers.pop(token, None)

    def start(self) -> None:
        threading.Thread(target=self._accept, daemon=True).start()

    def open(self) -> None:
        with self._lock:
            self._open = True

    def close(self) -> None:
        """Drop every connection unanswered; the port itself stays with its holder."""
        with self._lock:
            self._open = False
            self._answers.clear()

    def _accept(self) -> None:
        failures = 0
        while True:
            try:
                connection, _ = self._listener.accept()
            except ConnectionAbortedError:
                continue
            except OSError as error:
                # Only a socket that no longer listens ends this; a shortage of descriptors or memory passes.
                if error.errno in (errno.EINVAL, errno.EBADF):
                    return
                failures += 1
                log.warning("event=challenge_accept_failed errno=%s", errno.errorcode.get(error.errno or 0))
                time.sleep(ACCEPT_FAILURES.delay(failures, _jitter.random()))
                continue
            failures = 0
            with self._lock:
                opened = self._open
            if not opened:
                connection.close()
                continue
            self._make_room()
            with self._lock:
                self._active[connection] = None
            try:
                threading.Thread(target=self._serve, args=(connection,), daemon=True).start()
            except RuntimeError:
                # No thread to be had: drop this one and keep accepting.
                self._forget(connection)
                connection.close()

    def _make_room(self) -> None:
        """Drop the oldest connection, so that idle ones cannot keep the CA out."""
        with self._lock:
            if len(self._active) < MAX_CONNECTIONS:
                return
            oldest = next(iter(self._active))
            del self._active[oldest]
        with contextlib.suppress(OSError):
            oldest.shutdown(socket.SHUT_RDWR)

    def _forget(self, connection: socket.socket) -> None:
        with self._lock:
            self._active.pop(connection, None)

    def _serve(self, connection: socket.socket) -> None:
        try:
            end = time.monotonic() + self._deadline
            with connection, contextlib.suppress(OSError):
                reply = self._reply(self._read(connection, end))
                connection.settimeout(max(end - time.monotonic(), 0.01))
                connection.sendall(reply)
        finally:
            self._forget(connection)

    def _read(self, connection: socket.socket, end: float) -> bytes:
        """The request head, or nothing if it is too large or too slow."""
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
        with self._lock:
            body = http01_response(match[2].decode("ascii"), self._answers.get) if match and self._open else None
        status = b"200 OK" if body is not None else b"404 Not Found"
        body = body if body is not None else b""
        head = b"HTTP/1.1 %s\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\n" % (status, len(body))
        return head + b"Connection: close\r\n\r\n" + (b"" if match and match[1] == b"HEAD" else body)
