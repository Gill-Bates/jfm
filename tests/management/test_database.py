#!/usr/bin/env python3
#
# tests/management/test_database.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Private toolkit connection, exact-schema refusal and FastAPI database lifespan."""

import asyncio
import secrets
import sqlite3
import unittest
from contextlib import closing

import pytest
from gillbates_sqlite_toolkit import InsecurePathError, keyed_digest, verify_keyed_digest

from app.manager.access import SYSTEM
from app.manager.app import create_app
from app.manager.database import close_store, open_store
from app.manager.schema import SchemaMismatchError
from app.manager.store import DomainCommand

check = unittest.TestCase()


def test_toolkit_creates_private_database_with_required_connection_settings(tmp_path):
    path = tmp_path / "management.sqlite"
    store = open_store(path).acting(SYSTEM)
    try:
        check.assertEqual(path.stat().st_mode & 0o777, 0o600)
        check.assertEqual(store.connection.execute("PRAGMA foreign_keys").fetchone()[0], 1)
        check.assertEqual(store.connection.execute("PRAGMA synchronous").fetchone()[0], 2)
        check.assertEqual(store.connection.execute("PRAGMA journal_mode").fetchone()[0], "wal")
        store.create_tenant("one", "One")
        store.add_domain(DomainCommand("one", "domain", "example.test", 0, "request"))
    finally:
        close_store(store)
    reopened = open_store(path).acting(SYSTEM)
    try:
        check.assertEqual(reopened.domains("one"), [{"id": "domain", "name": "example.test"}])
    finally:
        close_store(reopened)


def test_existing_foreign_schema_is_refused_without_file_modification(tmp_path):
    path = tmp_path / "foreign.sqlite"
    with closing(sqlite3.connect(path)) as database:
        database.execute("CREATE TABLE foreign_state(value TEXT)")
        database.execute("INSERT INTO foreign_state VALUES ('retained')")
        database.commit()
    path.chmod(0o600)
    before = path.read_bytes()
    with pytest.raises(SchemaMismatchError):
        open_store(path)
    check.assertEqual(path.read_bytes(), before)
    check.assertFalse(path.with_name(path.name + "-wal").exists())


def test_symlink_database_is_refused_without_touching_target(tmp_path):
    target = tmp_path / "target"
    target.write_bytes(b"preserved")
    path = tmp_path / "management.sqlite"
    path.symlink_to(target)
    with pytest.raises(InsecurePathError):
        open_store(path)
    check.assertEqual(target.read_bytes(), b"preserved")


def test_lifespan_opens_manager_store_and_closes_after_shutdown(tmp_path):
    app = create_app(tmp_path / "management.sqlite")

    async def exercise():
        async with app.router.lifespan_context(app):
            store = app.state.store.acting(SYSTEM)
            await asyncio.to_thread(store.create_tenant, "one", "One")
            check.assertEqual(store.domains("one"), [])
        with pytest.raises(sqlite3.ProgrammingError, match="closed"):
            store.domains("one")
        check.assertFalse(hasattr(app.state, "store"))

    asyncio.run(exercise())


def test_toolkit_verifier_is_purpose_bound_and_rejects_wrong_value():
    key = b"synthetic verifier key material!!"
    token = secrets.token_urlsafe(32)
    digest = keyed_digest(key, "jfm.session.v1:owner-one", token)
    check.assertTrue(verify_keyed_digest(key, "jfm.session.v1:owner-one", token, digest))
    check.assertFalse(verify_keyed_digest(key, "jfm.api.v1:owner-one", token, digest))
    check.assertFalse(verify_keyed_digest(key, "jfm.session.v1:owner-two", token, digest))
    check.assertFalse(verify_keyed_digest(key, "jfm.session.v1:owner-one", "different-token", digest))
    check.assertNotIn(token, digest)
