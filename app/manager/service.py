#
# app/manager/service.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Manager lifecycle on the listener received from the root holder, without trusted proxy headers."""

import json
import socket
import struct
import sys

import uvicorn

from .app import create_app
from .settings import Settings

HANDOFF = "/run/jfm/web/listener.sock"
PORT = 8080
HOLDER_UID = 0
TIMEOUT = 10
MAX_SETTINGS = 65536


def _verified(descriptors: list[int], port: int) -> socket.socket:
    received = [socket.socket(fileno=descriptor) for descriptor in descriptors]
    if len(received) == 1:
        listener = received[0]
        if (
            listener.family in (socket.AF_INET, socket.AF_INET6)
            and listener.type == socket.SOCK_STREAM
            and listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) == 1
            and listener.getsockname()[1] == port
        ):
            # recv_fds() leaves the descriptor inheritable.
            listener.set_inheritable(False)
            return listener
    for item in received:
        item.close()
    message = "The holder did not hand over exactly one listening web socket"
    raise RuntimeError(message)


def _settings(holder: socket.socket, marker: bytes, flags: int) -> dict[str, str]:
    # The holder sends exactly one zero byte with the descriptor.
    if marker != b"\0":
        message = "The holder sent an unexpected handoff marker"
        raise RuntimeError(message)
    payload = bytearray()
    while len(payload) <= MAX_SETTINGS and (chunk := holder.recv(4096)):
        payload += chunk
    if flags & socket.MSG_CTRUNC or len(payload) > MAX_SETTINGS:
        message = "The holder sent an oversized handoff"
        raise RuntimeError(message)
    return json.loads(payload)


def _take(holder: socket.socket, port: int, holder_uid: int) -> tuple[socket.socket, dict[str, str]]:
    credentials = holder.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    if struct.unpack("3i", credentials)[1] != holder_uid:
        message = "The web listener holder has an unexpected user"
        raise RuntimeError(message)
    marker, descriptors, flags, _ = socket.recv_fds(holder, 1, 2)
    listener = _verified(list(descriptors), port)
    try:
        return listener, _settings(holder, marker, flags)
    except BaseException:
        listener.close()
        raise


def receive(
    path: str = HANDOFF, *, port: int = PORT, holder_uid: int = HOLDER_UID
) -> tuple[socket.socket, dict[str, str]]:
    """The holder listens before Supervisor starts, so a failed connection is not retried."""
    with socket.socket(socket.AF_UNIX) as holder:
        holder.settimeout(TIMEOUT)
        holder.connect(path)
        return _take(holder, port, holder_uid)


def main() -> None:
    listener, environ = receive()
    config = uvicorn.Config(
        create_app(settings=Settings.from_env(environ)),
        proxy_headers=False,
        server_header=False,
        access_log=False,
        timeout_graceful_shutdown=5,
    )
    server = uvicorn.Server(config)
    server.run(sockets=[listener])
    if not server.started:
        sys.exit(3)
