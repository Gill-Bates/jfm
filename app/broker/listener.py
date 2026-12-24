#!/usr/bin/env python3
#
# app/broker/listener.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Root launcher of the web and HTTP-01 ports: binds them before Supervisor starts and hands each to one UID.

PID 1 keeps the ports for the container lifetime; a forked holder does the handoffs. Neither accepts TCP.
"""

import contextlib
import ctypes
import fcntl
import json
import logging
import os
import runpy
import selectors
import socket
import struct
import sys
from pathlib import Path

PORT = 8080
HTTP01_PORT = 80
DIRECTORY = Path("/run/jfm/web")
HANDOFF = DIRECTORY / "listener.sock"
ACME_HANDOFF = Path("/run/jfm/acme/listener.sock")
# File written by jfm-start -> variable the manager reads.
SETTINGS = {"public-url": "JFM_PUBLIC_URL", "trusted-proxies": "JFM_TRUSTED_PROXIES"}
MANAGER_UID = 10001
CERT_UID = 10002
# Below 5: Supervisor closes every descriptor from 5 upwards on reload.
LISTENER_FD = 0
GUARD_FD = 3
HTTP01_GUARD_FD = 4
TIMEOUT = 5
CAPABILITY_VERSION_3 = 0x20080522

log = logging.getLogger("jfm_web_listener")


def _bound(port: int) -> socket.socket:
    # Dual stack, so no other UID can take the port on either address family.
    dualstack = socket.has_dualstack_ipv6()
    bound = socket.socket(socket.AF_INET6 if dualstack else socket.AF_INET)
    try:
        if dualstack:
            bound.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        bound.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        bound.bind(("", port))
    except OSError:
        bound.close()
        raise
    return bound


def bind(port: int = PORT, *, listen: bool = True) -> tuple[socket.socket, socket.socket]:
    """Return the listener to hand over and the guard, which is never handed over.

    The manager can stop the listener with shutdown(); the guard, bound without SO_REUSEADDR,
    still keeps the port taken.
    """
    with contextlib.ExitStack() as opened:
        listener = opened.enter_context(_bound(port))
        guard = opened.enter_context(_bound(listener.getsockname()[1]))
        if listen:
            listener.listen()
        guard.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 0)
        opened.pop_all()
        return listener, guard


def read_settings(directory: Path = DIRECTORY) -> dict[str, str]:
    """Undecodable bytes are replaced, so the manager and not the holder refuses them."""
    return {variable: (directory / name).read_bytes().decode(errors="replace") for name, variable in SETTINGS.items()}


def serve(handoff: socket.socket, listener: socket.socket, settings: dict[str, str], uid: int) -> None:
    """Answer one connection; only the manager's UID receives the listener."""
    connection, _ = handoff.accept()
    with connection:
        connection.settimeout(TIMEOUT)
        credentials = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        if struct.unpack("3i", credentials)[1] != uid:
            return
        socket.send_fds(connection, [b"\0"], [listener.fileno()])
        connection.sendall(json.dumps(settings).encode())


def drop_capabilities() -> None:
    """Binding and the handoff need none; UID 0 stays, which the manager checks."""
    libc = ctypes.CDLL(None, use_errno=True)
    header = (ctypes.c_uint32 * 2)(CAPABILITY_VERSION_3, 0)
    if libc.capset(header, (ctypes.c_uint32 * 6)()) != 0:
        raise OSError(ctypes.get_errno(), "capset failed")


def keep(bound: dict[int, socket.socket]) -> None:
    """Move the sockets to the descriptors that Supervisor neither closes nor passes to a program."""
    sources = {}
    for target, one in bound.items():
        sources[target] = fcntl.fcntl(one.fileno(), fcntl.F_DUPFD_CLOEXEC, 10)
        one.close()
    for target, source in sources.items():
        os.dup2(source, target, inheritable=False)
        os.close(source)


def hold(handoffs: list[tuple[socket.socket, socket.socket, dict[str, str], int]]) -> None:
    """Serve each (handoff socket, listener, settings, allowed UID) until killed."""
    logging.basicConfig(format="%(name)s %(levelname)s %(message)s")
    os.setsid()
    drop_capabilities()
    with selectors.DefaultSelector() as selector:
        for handoff, listener, settings, uid in handoffs:
            selector.register(handoff, selectors.EVENT_READ, (listener, settings, uid))
        while True:
            for key, _ in selector.select():
                try:
                    serve(key.fileobj, *key.data)
                except OSError:
                    log.exception("listener handoff failed")


def _handoff(path: Path) -> socket.socket:
    handoff = socket.socket(socket.AF_UNIX)
    path.unlink(missing_ok=True)
    handoff.bind(str(path))
    # The setgid directory gives the socket the receiver's group.
    path.chmod(0o660)
    handoff.listen()
    return handoff


def main(command: list[str]) -> None:
    """Bind the ports, fork the holder and run the Python script `command` in this process."""
    settings = read_settings()
    listener, guard = bind()
    # The certificate worker starts listening itself, and only with HTTP-01.
    challenge, challenge_guard = bind(HTTP01_PORT, listen=False)
    with _handoff(HANDOFF) as web, _handoff(ACME_HANDOFF) as acme:
        if os.fork() == 0:
            try:
                hold([(web, listener, settings, MANAGER_UID), (acme, challenge, {}, CERT_UID)])
            finally:
                os._exit(1)
    challenge.close()
    keep({LISTENER_FD: listener, GUARD_FD: guard, HTTP01_GUARD_FD: challenge_guard})
    sys.argv = command
    runpy.run_path(command[0], run_name="__main__")


if __name__ == "__main__":
    main(sys.argv[1:])
