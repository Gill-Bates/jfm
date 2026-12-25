#!/usr/bin/env python3
#
# app/manager/users.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Administrative users, their role and tenant scope."""

import sqlite3
import uuid
from dataclasses import dataclass

from . import audit
from .access import Need, Role, authorize
from .management import ManagementError
from .store import ManagementStore

MAX_USERS = 200
_STALE = "The user was changed in the meantime. Reload and try again."
_LAST = "This is the last enabled administrator of the whole installation. Make another one first."


@dataclass(frozen=True)
class Grant:
    role: str
    all_tenants: bool
    tenant_ids: tuple[str, ...] = ()


class Users:
    """Every call authorises the actor of `store` inside its transaction."""

    def __init__(self, store: ManagementStore):
        self.store = store

    def list_users(self) -> list[dict]:
        with self.store.transaction() as connection:
            authorize(connection, self.store.actor, Need.INSTALL)
            rows = connection.execute(
                """SELECT id, name, role, all_tenants, enabled, must_change_password, revision
                   FROM admins ORDER BY name"""
            ).fetchall()
            names = ("id", "name", "role", "all_tenants", "enabled", "must_change_password", "revision")
            users = [dict(zip(names, row, strict=True)) for row in rows]
            for user in users:
                tenants = connection.execute("SELECT tenant_id FROM admin_tenants WHERE admin_id = ?", (user["id"],))
                user["tenant_ids"] = [row[0] for row in tenants]
        return users

    def create(self, name: str, password_hash: str, grant: Grant) -> str:
        user_id = uuid.uuid4().hex
        with self.store.transaction() as connection:
            authorize(connection, self.store.actor, Need.INSTALL)
            if connection.execute("SELECT count(*) FROM admins").fetchone()[0] >= MAX_USERS:
                raise ManagementError("invalid", f"The installation has the maximum of {MAX_USERS} users.", "name")
            if connection.execute("SELECT 1 FROM admins WHERE name = ?", (name,)).fetchone():
                raise ManagementError("duplicate_name", field="name")
            connection.execute(
                """INSERT INTO admins(id, name, password_hash, created_at, role, all_tenants, must_change_password)
                   VALUES (?, ?, ?, ?, ?, ?, 1)""",
                (user_id, name, password_hash, int(self.store.actor.clock()), grant.role, grant.all_tenants),
            )
            self._set_tenants(connection, user_id, grant)
            audit.record(connection, self.store.actor, audit.Entry("user.create", name))
        return user_id

    def set_grant(self, user_id: str, revision: int, grant: Grant) -> None:
        def apply(connection):
            connection.execute(
                "UPDATE admins SET role = ?, all_tenants = ? WHERE id = ?", (grant.role, grant.all_tenants, user_id)
            )
            self._set_tenants(connection, user_id, grant)

        self._change(user_id, revision, "user.update", apply)

    def set_enabled(self, user_id: str, revision: int, enabled: bool) -> None:
        def apply(connection):
            connection.execute("UPDATE admins SET enabled = ? WHERE id = ?", (enabled, user_id))

        self._change(user_id, revision, "user.enable" if enabled else "user.disable", apply)

    def set_password(self, user_id: str, revision: int, password_hash: str) -> None:
        def apply(connection):
            connection.execute(
                "UPDATE admins SET password_hash = ?, must_change_password = 1 WHERE id = ?", (password_hash, user_id)
            )

        self._change(user_id, revision, "user.password", apply)

    def delete(self, user_id: str, revision: int) -> None:
        if user_id == self.store.actor.user_id:
            raise ManagementError("invalid", "You cannot remove your own account.")

        def apply(connection):
            connection.execute("DELETE FROM admins WHERE id = ?", (user_id,))

        self._change(user_id, revision, "user.delete", apply)

    def name_of(self, user_id: str) -> str:
        with self.store.transaction() as connection:
            authorize(connection, self.store.actor, Need.INSTALL)
            found = connection.execute("SELECT name FROM admins WHERE id = ?", (user_id,)).fetchone()
        if found is None:
            raise ManagementError("not_found")
        return found[0]

    def _change(self, user_id: str, revision: int, kind: str, apply) -> None:
        with self.store.transaction() as connection:
            authorize(connection, self.store.actor, Need.INSTALL)
            found = connection.execute("SELECT name, revision FROM admins WHERE id = ?", (user_id,)).fetchone()
            if found is None:
                raise ManagementError("not_found")
            if found[1] != revision:
                raise ManagementError("stale_revision", _STALE)
            connection.execute("UPDATE admins SET revision = revision + 1 WHERE id = ?", (user_id,))
            apply(connection)
            if not connection.execute(
                "SELECT 1 FROM admins WHERE role = ? AND all_tenants = 1 AND enabled = 1", (Role.ADMINISTRATOR,)
            ).fetchone():
                raise ManagementError("last_administrator", _LAST)
            connection.execute("DELETE FROM sessions WHERE admin_id = ?", (user_id,))
            audit.record(connection, self.store.actor, audit.Entry(kind, found[0]))

    @staticmethod
    def _set_tenants(connection: sqlite3.Connection, user_id: str, grant: Grant) -> None:
        connection.execute("DELETE FROM admin_tenants WHERE admin_id = ?", (user_id,))
        if grant.all_tenants:
            return
        for tenant_id in set(grant.tenant_ids):
            if not connection.execute("SELECT 1 FROM tenants WHERE id = ?", (tenant_id,)).fetchone():
                raise ManagementError("invalid", "A chosen tenant does not exist.", "tenant_ids")
            connection.execute("INSERT INTO admin_tenants VALUES (?, ?)", (user_id, tenant_id))
