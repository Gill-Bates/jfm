#!/usr/bin/env python3
#
# app/manager/schema.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Current management authority schema; pre-1.0 databases are never migrated."""

import sqlite3
from contextlib import closing

STATEMENTS = (
    """CREATE TABLE tenants (
        id TEXT PRIMARY KEY, name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 200),
        revision INTEGER NOT NULL DEFAULT 0 CHECK(revision >= 0)
    ) STRICT""",
    """CREATE TABLE domains (
        id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL REFERENCES tenants(id),
        name TEXT NOT NULL UNIQUE CHECK(length(name) BETWEEN 1 AND 253),
        UNIQUE(tenant_id, id)
    ) STRICT""",
    """CREATE TABLE mailboxes (
        id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL,
        local_part TEXT NOT NULL CHECK(length(local_part) BETWEEN 1 AND 64),
        quota_bytes INTEGER NOT NULL CHECK(quota_bytes >= 0),
        enabled INTEGER NOT NULL CHECK(enabled IN (0, 1)),
        FOREIGN KEY(tenant_id, domain_id) REFERENCES domains(tenant_id, id),
        UNIQUE(domain_id, local_part), UNIQUE(tenant_id, id)
    ) STRICT""",
    """CREATE TABLE operations (
        id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL REFERENCES tenants(id),
        idempotency_key TEXT NOT NULL, request_json TEXT NOT NULL CHECK(json_valid(request_json)),
        revision INTEGER NOT NULL CHECK(revision > 0),
        result_json TEXT NOT NULL CHECK(json_valid(result_json)),
        UNIQUE(tenant_id, idempotency_key), UNIQUE(tenant_id, id), UNIQUE(tenant_id, revision)
    ) STRICT""",
    """CREATE TABLE outbox_jobs (
        id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, operation_id TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending', 'leased', 'completed')),
        lease_token TEXT, lease_until INTEGER,
        attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts >= 0),
        FOREIGN KEY(tenant_id, operation_id) REFERENCES operations(tenant_id, id),
        UNIQUE(operation_id),
        CHECK((status = 'leased' AND lease_token IS NOT NULL AND lease_until IS NOT NULL)
           OR (status <> 'leased' AND lease_token IS NULL AND lease_until IS NULL))
    ) STRICT""",
    "CREATE INDEX outbox_ready ON outbox_jobs(status, lease_until)",
)


class SchemaMismatchError(RuntimeError):
    """A nonempty management database does not have the current schema."""


def schema_objects(connection: sqlite3.Connection) -> list[tuple]:
    return [
        tuple(row)
        for row in connection.execute(
            """SELECT type, name, tbl_name, sql FROM sqlite_schema
               WHERE substr(name, 1, 7) <> 'sqlite_' ORDER BY type, name"""
        )
    ]


def initialize(connection: sqlite3.Connection) -> None:
    """Compare before writing; initialize only an empty database in one transaction."""
    if connection.in_transaction:
        message = "Schema initialization requires an idle connection"
        raise RuntimeError(message)
    with closing(sqlite3.connect(":memory:")) as reference:
        for statement in STATEMENTS:
            reference.execute(statement)
        expected = schema_objects(reference)
    actual = schema_objects(connection)
    if actual:
        if actual != expected:
            message = "Management database schema is incompatible; use an empty development database"
            raise SchemaMismatchError(message)
        return
    connection.execute("BEGIN IMMEDIATE")
    try:
        actual = schema_objects(connection)
        require_compatible(actual, expected)
        if not actual:
            for statement in STATEMENTS:
                connection.execute(statement)
        connection.execute("COMMIT")
    except BaseException:
        if connection.in_transaction:
            connection.execute("ROLLBACK")
        raise


def require_compatible(actual: list[tuple], expected: list[tuple]) -> None:
    if actual and actual != expected:
        message = "Management database changed during initialization"
        raise SchemaMismatchError(message)
