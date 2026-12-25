#!/usr/bin/env python3
#
# app/broker/server.py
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
import time
from collections import Counter

from .config import Config
from .dispatch import Dispatcher
from .errors import BrokerError, Code, Status
from .protocol import Response, parse_request, read_frame

log = logging.getLogger("jfm_broker")
_UCRED = struct.Struct("3i")
_UNKNOWN_REQUEST = "unknown"
EXPIRY_INTERVAL = 10.0
SWEEP_INTERVAL = 3600.0
CERTIFICATE_INTERVAL = 60.0
RECONCILE_INTERVAL = 1.0
SWEEP_RETRY_BASE = 10.0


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
        self._next_expiry = time.monotonic() + EXPIRY_INTERVAL
        self._next_sweep = time.monotonic() + SWEEP_INTERVAL
        self._skipped_sweeps = 0
        self._sweeper: threading.Thread | None = None
        self._next_certificate = time.monotonic() + CERTIFICATE_INTERVAL
        self._refresher: threading.Thread | None = None
        self._next_reconcile = time.monotonic() + RECONCILE_INTERVAL
        self._reconciler: threading.Thread | None = None
        self._active: Counter[int] = Counter()
        self._peers: dict[socket.socket, int] = {}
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

    def service_actions(self) -> None:
        super().service_actions()
        if time.monotonic() >= self._next_reconcile and not (self._reconciler and self._reconciler.is_alive()):
            self._next_reconcile = time.monotonic() + RECONCILE_INTERVAL
            self._reconciler = threading.Thread(target=self.dispatcher.reconcile_services, name="reconcile")
            self._reconciler.start()
        if time.monotonic() >= self._next_expiry:
            self._next_expiry = time.monotonic() + EXPIRY_INTERVAL
            # Its own thread, so that no failure can end the accept loop.
            expiry = threading.Thread(target=self.dispatcher.expire_claim, name="claim-expiry")
            expiry.start()
            expiry.join()
        # A run that is still going stays due and is started again once it has ended.
        if time.monotonic() >= self._next_sweep and not (self._sweeper and self._sweeper.is_alive()):
            self._next_sweep = time.monotonic() + SWEEP_INTERVAL
            # Off the accept thread: the sweep reads every key.
            self._sweeper = threading.Thread(target=self._sweep, name="dkim-sweep")
            self._sweeper.start()
        if time.monotonic() >= self._next_certificate and not (self._refresher and self._refresher.is_alive()):
            self._next_certificate = time.monotonic() + CERTIFICATE_INTERVAL
            self._refresher = threading.Thread(target=self.dispatcher.refresh_certificate, name="certificate")
            self._refresher.start()

    def _sweep(self) -> None:
        # The certificate refresh falls due at the same time and may hold the lock just then.
        if self.dispatcher.sweep_keys():
            self._skipped_sweeps = 0
            return
        delay = min(SWEEP_RETRY_BASE * 2 ** min(self._skipped_sweeps, 16), SWEEP_INTERVAL)
        self._skipped_sweeps += 1
        self._next_sweep = time.monotonic() + delay

    def server_close(self) -> None:
        super().server_close()
        if self._sweeper is not None:
            self._sweeper.join()
        if self._refresher is not None:
            self._refresher.join()
        if self._reconciler is not None:
            self._reconciler.join()

    def process_request(self, request: socket.socket, client_address: str) -> None:
        try:
            uid = peer_uid(request)
        except OSError:
            self.shutdown_request(request)
            return
        with self._count_lock:
            over_limit = (
                self._active.total() >= self.config.max_connections
                or self._active[uid] >= self.config.max_connections_per_uid
            )
            if not over_limit:
                self._active[uid] += 1
                self._peers[request] = uid
        if over_limit:
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except RuntimeError:  # no thread could be started
            self._threads.reap()
            self._finish(request)
            self.shutdown_request(request)

    def process_request_thread(self, request: socket.socket, client_address: str) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._finish(request)

    def _finish(self, request: socket.socket) -> None:
        with self._count_lock:
            uid = self._peers.pop(request)
        self._release(uid)

    def caller_uid(self, request: socket.socket) -> int:
        with self._count_lock:
            return self._peers[request]

    def _release(self, uid: int) -> None:
        with self._count_lock:
            self._active[uid] -= 1
            if self._active[uid] <= 0:
                del self._active[uid]

    def handle_error(self, request: object, client_address: object) -> None:
        del request, client_address
        error_type = sys.exc_info()[0]
        log.error("event=connection_error type=%s", error_type.__name__ if error_type else "unknown")


class _Handler(socketserver.BaseRequestHandler):
    server: BrokerServer

    def handle(self) -> None:
        connection: socket.socket = self.request
        uid = self.server.caller_uid(connection)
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
