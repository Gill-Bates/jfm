#!/usr/bin/env python3
#
# app/manager/service.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Manager lifecycle on the listener received from the root holder, without trusted proxy headers."""

import os
import socket
import struct
import sys
from contextlib import ExitStack

import uvicorn

from .app import create_app

HANDOFF = "/run/jfm/web/listener.sock"
PORT = 8080
HOLDER_UID = 0
TIMEOUT = 10


def _verified(descriptors: list[int], port: int) -> socket.socket:
    message = "The holder did not hand over exactly one listening web socket"
    with ExitStack() as received, ExitStack() as raw:
        for descriptor in descriptors:
            raw.callback(os.close, descriptor)
        if len(descriptors) != 1:
            raise RuntimeError(message)
        try:
            listener = received.enter_context(socket.socket(fileno=descriptors[0]))
            raw.pop_all()
            if not (
                listener.family in (socket.AF_INET, socket.AF_INET6)
                and listener.type == socket.SOCK_STREAM
                and listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) == 1
                and listener.getsockname()[1] == port
            ):
                raise RuntimeError(message)
            # recv_fds() leaves the descriptor inheritable.
            listener.set_inheritable(False)
        except OSError:
            raise RuntimeError(message) from None
        received.pop_all()
        return listener


def _take(holder: socket.socket, port: int, holder_uid: int) -> socket.socket:
    credentials = holder.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    if struct.unpack("3i", credentials)[1] != holder_uid:
        message = "The web listener holder has an unexpected user"
        raise RuntimeError(message)
    marker, descriptors, _, _ = socket.recv_fds(holder, 1, 2)
    listener = _verified(list(descriptors), port)
    # The holder sends exactly one zero byte with the descriptor.
    if marker != b"\0":
        listener.close()
        message = "The holder sent an unexpected handoff marker"
        raise RuntimeError(message)
    return listener


def receive(path: str = HANDOFF, *, port: int = PORT, holder_uid: int = HOLDER_UID) -> socket.socket:
    """The holder listens before Supervisor starts, so a failed connection is not retried."""
    with socket.socket(socket.AF_UNIX) as holder:
        holder.settimeout(TIMEOUT)
        holder.connect(path)
        return _take(holder, port, holder_uid)


def main() -> None:
    with receive() as listener:
        config = uvicorn.Config(
            create_app(),
            proxy_headers=False,
            server_header=False,
            access_log=False,
            timeout_graceful_shutdown=5,
        )
        server = uvicorn.Server(config)
        server.run(sockets=[listener])
        if not server.started:
            sys.exit(3)
