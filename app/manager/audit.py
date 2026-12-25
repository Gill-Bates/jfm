#!/usr/bin/env python3
#
# app/manager/audit.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""The audit log: written inside the transaction of a change, bounded per pool, never edited."""

import sqlite3
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta

from pydantic import BaseModel, ConfigDict, Field

from .access import Actor

DAY = 86400
# pool: (seconds kept, entries kept); separate pools, so that attempts cannot push out changes.
POOLS = {
    "change": (400 * DAY, 100_000),
    "session": (90 * DAY, 10_000),
    "sign_in": (90 * DAY, 10_000),
    "refused": (90 * DAY, 10_000),
}
PAGE = 50
KINDS = (
    "auth.claim",
    "auth.login",
    "auth.logout",
    "auth.password",
    "auth.recover",
    "user.create",
    "user.update",
    "user.set_enabled",
    "user.enable",
    "user.disable",
    "user.password",
    "user.delete",
    "tenant.create",
    "domain.create",
    "domain.set_enabled",
    "domain.set_catchall",
    "dkim.create",
    "dkim.retire",
    "mailbox.create",
    "mailbox.set_enabled",
    "mailbox.set_password",
    "mailbox.set_reception",
    "mailbox.set_send_limits",
    "alias.create",
    "alias.set_targets",
    "alias.delete",
    "settings.mail_size",
    "settings.session_lifetime",
    "settings.public_url",
    "settings.public_url_request",
    "settings.public_url_confirm",
    "settings.public_url_cancel",
    "settings.trusted_proxies",
    "setup.identity",
    "setup.tls",
    "setup.confirm",
    "setup.install",
)
_OBJECT_LABEL = """SELECT m.local_part || '@' || d.name FROM mailboxes m JOIN domains d ON d.id = m.domain_id
                   WHERE m.id = ?1 AND m.tenant_id = ?2 AND (?3 IS NULL OR m.domain_id = ?3)
                   UNION ALL SELECT a.local_part || '@' || d.name FROM aliases a JOIN domains d ON d.id = a.domain_id
                   WHERE a.id = ?1 AND a.tenant_id = ?2 AND (?3 IS NULL OR a.domain_id = ?3)
                   UNION ALL SELECT name FROM domains WHERE id = ?1 AND tenant_id = ?2 AND (?3 IS NULL OR id = ?3)"""


class AuditQuery(BaseModel):
    """Days are UTC and `until` includes its day; a value that is no date does not filter."""

    model_config = ConfigDict(extra="forbid")

    since: str = Field(default="", max_length=64)
    until: str = Field(default="", max_length=64)
    user: str = Field(default="", max_length=64)
    tenant: str = Field(default="", max_length=64)
    kind: str = Field(default="", max_length=64)
    before: int | None = Field(default=None, ge=1, le=2**62)

    def filters(self) -> dict:
        def start(value: str, days: int = 0) -> int | None:
            try:
                day = date.fromisoformat(value) + timedelta(days=days)
            except ValueError, OverflowError:
                return None
            return int(datetime(day.year, day.month, day.day, tzinfo=UTC).timestamp())

        return self.model_dump() | {"since": start(self.since), "until": start(self.until, 1)}


@dataclass(frozen=True)
class Entry:
    kind: str
    target: str = ""
    tenant_id: str | None = None
    result: str = "accepted"
    pool: str = "change"
    # Old and new values where the object's name alone does not tell what changed.
    change: str = ""


def label(connection: sqlite3.Connection, identifier: str, tenant_id: str | None, domain_id: str | None = None) -> str:
    """A tenant's object, optionally restricted to its source domain; without either scope, a user."""
    if domain_id is not None and tenant_id is None:
        return ""
    if tenant_id is None:
        found = connection.execute("SELECT name FROM admins WHERE id = ?", (identifier,)).fetchone()
    else:
        found = connection.execute(_OBJECT_LABEL, (identifier, tenant_id, domain_id)).fetchone()
    return found[0] if found else ""


def record(connection: sqlite3.Connection, actor: Actor, entry: Entry) -> int:
    now = int(actor.clock())
    added = connection.execute(
        """INSERT INTO audit(actor_id, at, pool, actor, client, kind, object, tenant_id, result, change)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            actor.user_id,
            now,
            entry.pool,
            actor.name,
            actor.client,
            entry.kind,
            entry.target[:320],
            entry.tenant_id,
            entry.result,
            entry.change,
        ),
    )
    # A started change may still be refused, so it trims nothing until its outcome is known.
    if entry.result != "started":
        _trim(connection, entry.pool, now)
    return added.lastrowid


def _trim(connection: sqlite3.Connection, pool: str, now: int) -> None:
    age, number = POOLS[pool]
    connection.execute("DELETE FROM audit WHERE pool = ? AND at <= ?", (pool, now - age))
    connection.execute(
        """DELETE FROM audit WHERE pool = ?1 AND seq <=
           (SELECT seq FROM audit WHERE pool = ?1 ORDER BY seq DESC LIMIT 1 OFFSET ?2)""",
        (pool, number),
    )


def complete(connection: sqlite3.Connection, seq: int, result: str, now: int) -> None:
    """The outcome of a change that was recorded as started before it was handed to the broker."""
    pool = "change" if result == "accepted" else "refused"
    connection.execute(
        "UPDATE audit SET result = ?, pool = ? WHERE seq = ? AND result = 'started'", (result, pool, seq)
    )
    _trim(connection, pool, now)


def entries(connection: sqlite3.Connection, scope_user: str | None, filters: dict, limit: int = PAGE) -> list[dict]:
    """Newest first. `scope_user` limits the result to the tenants of that user."""
    cursor = connection.execute(
        """SELECT a.seq, a.at, a.actor, a.actor_id, a.client, a.kind, a.object, a.tenant_id, t.name AS tenant,
             a.result, a.change
           FROM audit a LEFT JOIN tenants t ON t.id = a.tenant_id
           WHERE (:before IS NULL OR a.seq < :before)
             AND (:since IS NULL OR a.at >= :since) AND (:until IS NULL OR a.at < :until)
             AND (:user = '' OR a.actor = :user) AND (:tenant = '' OR a.tenant_id = :tenant)
             AND (:kind = '' OR a.kind = :kind)
             AND (:scope IS NULL OR a.tenant_id IN (SELECT tenant_id FROM admin_tenants WHERE admin_id = :scope))
           ORDER BY a.seq DESC LIMIT :limit""",
        {**filters, "scope": scope_user, "limit": limit},
    )
    names = [column[0] for column in cursor.description]
    return [dict(zip(names, row, strict=True)) for row in cursor]
