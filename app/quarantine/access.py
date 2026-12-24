# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0

import socket
import struct
import threading
from dataclasses import dataclass

from .models import Code, StoreError, identifier

MAX_SESSIONS = 64


@dataclass(frozen=True)
class Grant:
    uid: int
    tenants: frozenset[str]
    actions: frozenset[str]

    def __post_init__(self):
        if type(self.uid) is not int or self.uid < 0:
            raise StoreError(Code.INVALID)
        if type(self.tenants) is not frozenset or type(self.actions) is not frozenset:
            raise StoreError(Code.INVALID)
        for tenant in self.tenants:
            identifier(tenant)
        if not self.actions <= {"ingest", "read", "maintain"}:
            raise StoreError(Code.INVALID)


class CallerPolicy:
    """Trusted composition registers accepted server sockets; payloads never grant authority."""

    def __init__(self, grants: tuple[Grant, ...]):
        self._grants = {grant.uid: grant for grant in grants}
        if len(self._grants) != len(grants):
            raise StoreError(Code.INVALID)
        self._sessions: dict[object, tuple[socket.socket, Grant]] = {}
        self._lock = threading.Lock()

    def register_accepted(self, listener: socket.socket, accepted: socket.socket) -> object:
        try:
            valid = (
                listener.family == socket.AF_UNIX
                and accepted.family == socket.AF_UNIX
                and listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) == 1
                and bool(listener.getsockname())
                and accepted.getsockname() == listener.getsockname()
                and accepted.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) == 0
            )
            uid = struct.unpack("3i", accepted.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]
        except OSError:
            raise StoreError(Code.DENIED) from None
        grant = self._grants.get(uid)
        if not valid or grant is None:
            raise StoreError(Code.DENIED)
        handle = object()
        with self._lock:
            if len(self._sessions) >= MAX_SESSIONS:
                raise StoreError(Code.LIMIT)
            self._sessions[handle] = (accepted, grant)
        return handle

    def require(self, session: object, action: str, tenant: str | None = None) -> None:
        if type(session) is not object:
            raise StoreError(Code.DENIED)
        with self._lock:
            entry = self._sessions.get(session)
        if entry is None:
            raise StoreError(Code.DENIED)
        connection, grant = entry
        if (
            connection.fileno() < 0
            or action not in grant.actions
            or (tenant is not None and tenant not in grant.tenants)
        ):
            raise StoreError(Code.DENIED)

    def revoke(self, session: object) -> None:
        with self._lock:
            self._sessions.pop(session, None)
