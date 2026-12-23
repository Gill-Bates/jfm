#!/usr/bin/env python3
#
# app/manager/store.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Serialized tenant-scoped commands and durable apply intents, independent of engine I/O."""

import json
import re
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from dataclasses import asdict, dataclass

from .schema import initialize

MAX_LEASE_SECONDS = 300
MAX_TENANT_NAME = 200
MAX_DOMAIN_NAME = 253
MIN_DOMAIN_LABELS = 2
FULL_SYNCHRONOUS = 2
MAX_LOCAL_PART = 64


class RevisionConflictError(ValueError):
    """The command is based on a stale tenant revision."""


class IdempotencyConflictError(ValueError):
    """An idempotency key was reused for a different command."""


class LeaseConflictError(ValueError):
    """A worker no longer owns a live job lease."""


@dataclass(frozen=True)
class DomainCommand:
    tenant_id: str
    domain_id: str
    name: str
    expected_revision: int
    idempotency_key: str


@dataclass(frozen=True)
class MailboxCommand:
    tenant_id: str
    mailbox_id: str
    domain_id: str
    local_part: str
    quota_bytes: int
    enabled: bool
    expected_revision: int
    idempotency_key: str


@dataclass(frozen=True)
class ChangeResult:
    """Committed desired state and pending apply intent, not observed engine effectiveness."""

    operation_id: str
    resource_id: str
    revision: int


@dataclass(frozen=True)
class OutboxJob:
    job_id: str
    tenant_id: str
    operation_id: str
    revision: int
    request: dict
    lease_token: str
    lease_until: int
    attempts: int


def identifier(value: str) -> None:
    if not isinstance(value, str) or not re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", value):
        message = "Invalid management identifier"
        raise ValueError(message)


def nonnegative(value: int) -> None:
    if type(value) is not int or not 0 <= value <= 2**63 - 1:
        message = "Expected a nonnegative SQLite integer"
        raise ValueError(message)


class ManagementStore:
    """Serialize application commands; the caller configures and closes its toolkit connection.

    Tenant IDs come from the authenticated application context, not a client-supplied scope.
    This data layer is not a replacement for the inbound adapters' authorization.
    """

    def __init__(self, connection: sqlite3.Connection):
        if connection.in_transaction or connection.execute("PRAGMA foreign_keys").fetchone()[0] != 1:
            message = "Management connection must be idle with foreign keys enabled"
            raise ValueError(message)
        if connection.execute("PRAGMA busy_timeout").fetchone()[0] <= 0:
            message = "Management connection requires bounded busy handling"
            raise ValueError(message)
        if connection.execute("PRAGMA synchronous").fetchone()[0] < FULL_SYNCHRONOUS:
            message = "Management connection requires FULL or stronger durability"
            raise ValueError(message)
        self.connection = connection
        self.lock = threading.Lock()
        initialize(connection)

    @contextmanager
    def transaction(self):
        with self.lock:
            if self.connection.in_transaction:
                message = "Management command requires an idle connection"
                raise ValueError(message)
            self.connection.execute("BEGIN IMMEDIATE")
            try:
                yield self.connection
                self.connection.execute("COMMIT")
            except BaseException:
                if self.connection.in_transaction:
                    self.connection.execute("ROLLBACK")
                raise

    def create_tenant(self, tenant_id: str, name: str) -> None:
        identifier(tenant_id)
        if not isinstance(name, str) or not name.strip() or len(name) > MAX_TENANT_NAME:
            message = "Invalid tenant name"
            raise ValueError(message)
        with self.transaction() as connection:
            connection.execute("INSERT INTO tenants(id, name) VALUES (?, ?)", (tenant_id, name))

    def add_domain(self, command: DomainCommand) -> ChangeResult:
        name = command.name
        if not isinstance(name, str) or len(name) > MAX_DOMAIN_NAME or name != name.lower():
            message = "Domain must be canonical lowercase ASCII"
            raise ValueError(message)
        labels = name.split(".")
        if len(labels) < MIN_DOMAIN_LABELS or any(
            not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels
        ):
            message = "Invalid canonical domain"
            raise ValueError(message)
        return self._apply(
            command,
            "domain.create",
            command.domain_id,
            (
                "INSERT INTO domains(id, tenant_id, name) VALUES (?, ?, ?)",
                (command.domain_id, command.tenant_id, name),
            ),
        )

    def add_mailbox(self, command: MailboxCommand) -> ChangeResult:
        identifier(command.domain_id)
        nonnegative(command.quota_bytes)
        if type(command.enabled) is not bool:
            message = "Mailbox enabled state must be boolean"
            raise ValueError(message)
        if (
            not isinstance(command.local_part, str)
            or len(command.local_part) > MAX_LOCAL_PART
            or not re.fullmatch(r"[a-zA-Z0-9_+-]+(?:\.[a-zA-Z0-9_+-]+)*", command.local_part)
        ):
            message = "Unsupported canonical mailbox local part"
            raise ValueError(message)
        return self._apply(
            command,
            "mailbox.create",
            command.mailbox_id,
            (
                """INSERT INTO mailboxes(id, tenant_id, domain_id, local_part, quota_bytes, enabled)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (
                    command.mailbox_id,
                    command.tenant_id,
                    command.domain_id,
                    command.local_part,
                    command.quota_bytes,
                    int(command.enabled),
                ),
            ),
        )

    def _apply(self, command, kind: str, resource_id: str, mutation: tuple[str, tuple]) -> ChangeResult:
        identifier(command.tenant_id)
        identifier(resource_id)
        identifier(command.idempotency_key)
        nonnegative(command.expected_revision)
        request = json.dumps({"kind": kind, **asdict(command)}, sort_keys=True, separators=(",", ":"))
        with self.transaction() as connection:
            prior = connection.execute(
                "SELECT request_json, result_json FROM operations WHERE tenant_id = ? AND idempotency_key = ?",
                (command.tenant_id, command.idempotency_key),
            ).fetchone()
            if prior:
                if prior[0] != request:
                    message = "Idempotency key belongs to a different command"
                    raise IdempotencyConflictError(message)
                return ChangeResult(**json.loads(prior[1]))
            tenant = connection.execute("SELECT revision FROM tenants WHERE id = ?", (command.tenant_id,)).fetchone()
            if not tenant:
                message = "Tenant not found"
                raise ValueError(message)
            if tenant[0] != command.expected_revision:
                message = "Tenant revision changed"
                raise RevisionConflictError(message)
            nonnegative(tenant[0] + 1)
            connection.execute(*mutation)
            result = ChangeResult(uuid.uuid4().hex, resource_id, tenant[0] + 1)
            connection.execute("UPDATE tenants SET revision = ? WHERE id = ?", (result.revision, command.tenant_id))
            connection.execute(
                "INSERT INTO operations VALUES (?, ?, ?, ?, ?, ?)",
                (
                    result.operation_id,
                    command.tenant_id,
                    command.idempotency_key,
                    request,
                    result.revision,
                    json.dumps(asdict(result), sort_keys=True),
                ),
            )
            connection.execute(
                "INSERT INTO outbox_jobs(id, tenant_id, operation_id) VALUES (?, ?, ?)",
                (uuid.uuid4().hex, command.tenant_id, result.operation_id),
            )
            return result

    def domains(self, tenant_id: str) -> list[dict]:
        identifier(tenant_id)
        with self.lock:
            return [
                {"id": row[0], "name": row[1]}
                for row in self.connection.execute(
                    "SELECT id, name FROM domains WHERE tenant_id = ? ORDER BY name",
                    (tenant_id,),
                )
            ]

    def lease_job(self, *, now: int, lease_seconds: int) -> OutboxJob | None:
        nonnegative(now)
        if type(lease_seconds) is not int or not 1 <= lease_seconds <= MAX_LEASE_SECONDS:
            message = "Invalid outbox lease duration"
            raise ValueError(message)
        nonnegative(now + lease_seconds)
        with self.transaction() as connection:
            row = connection.execute(
                """SELECT j.id, j.tenant_id, j.operation_id, o.revision, o.request_json, j.attempts
                   FROM outbox_jobs j JOIN operations o ON o.id = j.operation_id AND o.tenant_id = j.tenant_id
                   WHERE (j.status = 'pending' OR (j.status = 'leased' AND j.lease_until <= ?))
                   AND NOT EXISTS (
                       SELECT 1 FROM outbox_jobs earlier JOIN operations prior ON prior.id = earlier.operation_id
                       WHERE earlier.tenant_id = j.tenant_id AND earlier.status <> 'completed'
                       AND prior.revision < o.revision
                   )
                   ORDER BY j.rowid LIMIT 1""",
                (now,),
            ).fetchone()
            if not row:
                return None
            token = uuid.uuid4().hex
            connection.execute(
                """UPDATE outbox_jobs SET status = 'leased', lease_token = ?, lease_until = ?,
                   attempts = attempts + 1 WHERE id = ?""",
                (token, now + lease_seconds, row[0]),
            )
            return OutboxJob(row[0], row[1], row[2], row[3], json.loads(row[4]), token, now + lease_seconds, row[5] + 1)

    def complete_job(self, job_id: str, lease_token: str, *, now: int) -> None:
        identifier(job_id)
        identifier(lease_token)
        nonnegative(now)
        with self.transaction() as connection:
            changed = connection.execute(
                """UPDATE outbox_jobs SET status = 'completed', lease_token = NULL, lease_until = NULL
                   WHERE id = ? AND status = 'leased' AND lease_token = ? AND lease_until > ?""",
                (job_id, lease_token, now),
            ).rowcount
            if not changed:
                message = "Outbox lease is expired or owned by another worker"
                raise LeaseConflictError(message)
