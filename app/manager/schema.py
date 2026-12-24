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
        enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0, 1)),
        UNIQUE(tenant_id, id)
    ) STRICT""",
    """CREATE TABLE mailboxes (
        id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL,
        local_part TEXT NOT NULL CHECK(length(local_part) BETWEEN 1 AND 64),
        quota_bytes INTEGER NOT NULL CHECK(quota_bytes BETWEEN 0 AND 9007199254740991),
        enabled INTEGER NOT NULL CHECK(enabled IN (0, 1)),
        password_hash TEXT CHECK(substr(password_hash, 1, 1) = '{'),
        FOREIGN KEY(tenant_id, domain_id) REFERENCES domains(tenant_id, id),
        UNIQUE(domain_id, local_part), UNIQUE(tenant_id, id)
    ) STRICT""",
    """CREATE TABLE aliases (
        id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL,
        local_part TEXT NOT NULL CHECK(length(local_part) BETWEEN 1 AND 64),
        FOREIGN KEY(tenant_id, domain_id) REFERENCES domains(tenant_id, id),
        UNIQUE(domain_id, local_part)
    ) STRICT""",
    """CREATE TABLE alias_targets (
        alias_id TEXT NOT NULL REFERENCES aliases(id), target TEXT NOT NULL,
        PRIMARY KEY(alias_id, target)
    ) STRICT""",
    """CREATE TABLE operations (
        id TEXT PRIMARY KEY, tenant_id TEXT REFERENCES tenants(id),
        idempotency_key TEXT NOT NULL, request_json TEXT NOT NULL CHECK(json_valid(request_json)),
        revision INTEGER NOT NULL CHECK(revision > 0),
        sequence INTEGER NOT NULL UNIQUE CHECK(sequence > 0),
        result_json TEXT NOT NULL CHECK(json_valid(result_json)),
        UNIQUE(tenant_id, idempotency_key), UNIQUE(tenant_id, id), UNIQUE(tenant_id, revision)
    ) STRICT""",
    # A NULL tenant marks an installation-wide change, which the table constraints do not compare.
    "CREATE UNIQUE INDEX installation_key ON operations(idempotency_key) WHERE tenant_id IS NULL",
    "CREATE UNIQUE INDEX installation_revision ON operations(revision) WHERE tenant_id IS NULL",
    """CREATE TABLE settings (
        id INTEGER PRIMARY KEY CHECK(id = 1), revision INTEGER NOT NULL CHECK(revision > 0),
        max_message_bytes INTEGER CHECK(max_message_bytes > 0)
    ) STRICT""",
    """CREATE TABLE outbox_jobs (
        id TEXT PRIMARY KEY, tenant_id TEXT, operation_id TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending', 'leased', 'completed')),
        lease_token TEXT, lease_until INTEGER,
        attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts >= 0),
        failures INTEGER NOT NULL DEFAULT 0 CHECK(failures >= 0),
        retry_at INTEGER NOT NULL DEFAULT 0, last_error TEXT, outcome TEXT,
        FOREIGN KEY(tenant_id, operation_id) REFERENCES operations(tenant_id, id),
        UNIQUE(operation_id),
        CHECK((status = 'leased' AND lease_token IS NOT NULL AND lease_until IS NOT NULL)
           OR (status <> 'leased' AND lease_token IS NULL AND lease_until IS NULL))
    ) STRICT""",
    "CREATE INDEX outbox_ready ON outbox_jobs(status, lease_until)",
    """CREATE TABLE generation_attempts (
        request_key TEXT PRIMARY KEY, engine TEXT NOT NULL CHECK(engine IN ('kumomta', 'dovecot')),
        generation INTEGER NOT NULL CHECK(generation > 0),
        expected_generation INTEGER NOT NULL CHECK(expected_generation >= 0),
        manifest_digest TEXT NOT NULL, sequence INTEGER NOT NULL CHECK(sequence >= 0),
        state TEXT NOT NULL CHECK(state IN ('sending', 'applied', 'not_applied')), reason TEXT,
        absent TEXT NOT NULL CHECK(json_valid(absent))
    ) STRICT""",
    "CREATE UNIQUE INDEX generation_in_flight ON generation_attempts(engine) WHERE state = 'sending'",
    "CREATE INDEX generation_identity ON generation_attempts(engine, generation, manifest_digest)",
    """CREATE TABLE admins (
        id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE CHECK(length(name) BETWEEN 3 AND 64),
        password_hash TEXT NOT NULL CHECK(substr(password_hash, 1, 10) = '$argon2id$'),
        created_at INTEGER NOT NULL
    ) STRICT""",
    """CREATE TABLE sessions (
        id TEXT PRIMARY KEY, admin_id TEXT NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
        verifier TEXT NOT NULL, key_id TEXT NOT NULL, created_at INTEGER NOT NULL,
        last_seen INTEGER NOT NULL, expires_at INTEGER NOT NULL, revoked_at INTEGER
    ) STRICT""",
    "CREATE INDEX sessions_owner ON sessions(admin_id)",
    "CREATE TABLE auth_state (name TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT",
    """CREATE TABLE throttle (
        bucket TEXT PRIMARY KEY, failures INTEGER NOT NULL CHECK(failures >= 0),
        window_started INTEGER NOT NULL, last_failure INTEGER NOT NULL, held_until INTEGER NOT NULL
    ) STRICT""",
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


def expected_schema() -> list[tuple]:
    with closing(sqlite3.connect(":memory:")) as reference:
        for statement in STATEMENTS:
            reference.execute(statement)
        return schema_objects(reference)


def initialize(connection: sqlite3.Connection) -> None:
    """Compare before writing; initialize only an empty database in one transaction."""
    if connection.in_transaction:
        message = "Schema initialization requires an idle connection"
        raise RuntimeError(message)
    expected = expected_schema()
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
