#!/usr/bin/env python3
#
# runtime/broker/jfm_broker/server.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Unix socket server: peer identity by SO_PEERCRED, bounded connections and frames."""

import logging
import os
import socket
import socketserver
import struct
import sys
import threading
from collections import Counter

from .config import Config
from .dispatch import Dispatcher
from .errors import BrokerError, Code, Status
from .protocol import Response, parse_request, read_frame

log = logging.getLogger("jfm_broker")
_UCRED = struct.Struct("3i")
_UNKNOWN_REQUEST = "unknown"


def peer_uid(connection: socket.socket) -> int:
    credentials = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _UCRED.size)
    return _UCRED.unpack(credentials)[1]


class BrokerServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = False
    block_on_close = True
    request_queue_size = 64

    def __init__(self, config: Config) -> None:
        self.config = config
        self.dispatcher = Dispatcher(config)
        self.dispatcher.start()
        self._active: Counter[int] = Counter()
        self._count_lock = threading.Lock()
        config.socket_path.unlink(missing_ok=True)
        previous = os.umask(0o177)
        try:
            super().__init__(str(config.socket_path), _Handler)
        finally:
            os.umask(previous)
        if config.socket_gid is not None:
            os.chown(config.socket_path, -1, config.socket_gid)
        config.socket_path.chmod(0o660)

    def process_request(self, request: socket.socket, client_address: str) -> None:
        uid = peer_uid(request)
        with self._count_lock:
            over_limit = (
                self._active.total() >= self.config.max_connections
                or self._active[uid] >= self.config.max_connections_per_uid
            )
            if not over_limit:
                self._active[uid] += 1
        if over_limit:
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except RuntimeError:  # no thread could be started
            self._release(uid)
            self.shutdown_request(request)

    def process_request_thread(self, request: socket.socket, client_address: str) -> None:
        uid = peer_uid(request)
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._release(uid)

    def _release(self, uid: int) -> None:
        with self._count_lock:
            self._active[uid] -= 1

    def handle_error(self, request: object, client_address: object) -> None:
        del request, client_address
        log.error("event=connection_error type=%s", sys.exc_info()[0].__name__)


class _Handler(socketserver.BaseRequestHandler):
    server: BrokerServer

    def handle(self) -> None:
        connection: socket.socket = self.request
        uid = peer_uid(connection)
        try:
            request = parse_request(read_frame(connection, self.server.config.read_timeout))
            response = self.server.dispatcher.handle(uid, request)
        except BrokerError as error:
            response = Response(_UNKNOWN_REQUEST, Status.REJECTED, error=error)
            if error.code == Code.INVALID_REQUEST:
                log.warning("uid=%d event=invalid_request", uid)
        connection.settimeout(self.server.config.read_timeout)
        try:
            connection.sendall(response.encode())
        except OSError:
            log.info("uid=%d event=caller_gone", uid)
