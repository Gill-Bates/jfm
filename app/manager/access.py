#!/usr/bin/env python3
#
# app/manager/access.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Roles, tenant scope and the permission each route declares."""

import sqlite3
import time
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum

# Idle lifetime of a session; the sessions table is read here and in auth_store.
IDLE_SECONDS = 1800
# Absolute lifetime from sign-in while no number of days is chosen.
ABSOLUTE_SECONDS = 43200
SESSION_DAYS = range(1, 8)


def session_seconds(days: object) -> int:
    """Lifetime for a stored choice; anything but an offered number of days gives the default."""
    return days * 86400 if type(days) is int and days in SESSION_DAYS else ABSOLUTE_SECONDS


class Role(StrEnum):
    ADMINISTRATOR = "administrator"
    OPERATOR = "operator"
    READER = "reader"


class Need(StrEnum):
    PUBLIC = "public"
    ACCOUNT = "account"
    READ = "read"
    WRITE = "write"
    AUDIT = "audit"
    INSTALL = "install"


class RefusalError(Exception):
    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status = status
        self.detail = detail


@dataclass(frozen=True)
class Declaration:
    need: Need
    # The kind a refused or failed request is recorded as.
    kind: str | None = None


def requires(need: Need, kind: str | None = None):
    """Declare the permission of a route; the guard refuses a route without one."""

    def declare(endpoint):
        endpoint.access = Declaration(need, kind)
        return endpoint

    return declare


def allows(role: str, all_tenants: bool, need: Need) -> bool:
    if need in (Need.PUBLIC, Need.ACCOUNT, Need.READ):
        return True
    if need == Need.WRITE:
        return role in (Role.ADMINISTRATOR, Role.OPERATOR)
    if need == Need.AUDIT:
        return role == Role.ADMINISTRATOR
    return need == Need.INSTALL and role == Role.ADMINISTRATOR and bool(all_tenants)


@dataclass(frozen=True)
class Actor:
    """Who makes a change: a signed-in user, or `system` for the manager itself and the command line."""

    name: str
    client: str = ""
    user_id: str | None = None
    session_id: str | None = None
    clock: Callable[[], float] = time.time
    system: bool = False


SYSTEM = Actor("system", system=True)
COMMAND_LINE = Actor("command line", system=True)


def authorize(connection: sqlite3.Connection, actor: Actor | None, need: Need, tenant_id: str | None = None) -> bool:
    """Call inside the transaction of the change; False when the tenant lies outside the actor's scope."""
    if actor is not None and actor.system:
        return True
    role, all_tenants, must_change = session_grant(connection, actor)
    if must_change or not allows(role, all_tenants, need):
        raise RefusalError(403, "Not permitted")
    if tenant_id is None or all_tenants:
        return True
    found = connection.execute(
        "SELECT 1 FROM admin_tenants WHERE admin_id = ? AND tenant_id = ?", (actor.user_id, tenant_id)
    ).fetchone()
    return found is not None


def session_grant(connection: sqlite3.Connection, actor: Actor | None) -> tuple[str, bool, bool]:
    """Role, all-tenants and must-change flags of the actor's live session; refuses one that has ended."""
    if actor is None or actor.session_id is None:
        raise RefusalError(403, "Not permitted")
    now = int(actor.clock())
    row = connection.execute(
        """SELECT a.role, a.all_tenants, a.must_change_password FROM sessions s JOIN admins a ON a.id = s.admin_id
           WHERE s.id = ? AND s.revoked_at IS NULL AND s.expires_at > ? AND s.last_seen > ? AND a.enabled = 1""",
        (actor.session_id, now, now - IDLE_SECONDS),
    ).fetchone()
    if row is None:
        raise RefusalError(401, "Authentication required")
    return row
