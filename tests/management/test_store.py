#!/usr/bin/env python3
#
# tests/management/test_store.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Management transactions preserve tenant boundaries, revision intent and worker ownership."""

import json
import sqlite3
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from threading import Barrier

import pytest

from app.manager.access import SYSTEM
from app.manager.database import close_store, open_store
from app.manager.schema import SchemaMismatchError
from app.manager.store import (
    AliasCommand,
    AliasTargetsCommand,
    DeleteCommand,
    DomainCatchallCommand,
    DomainCommand,
    DuplicateNameError,
    EnabledCommand,
    IdempotencyConflictError,
    LeaseConflictError,
    MailboxCommand,
    MailboxReceptionCommand,
    MailboxSendLimitsCommand,
    ManagementStore,
    NotFoundError,
    PasswordCommand,
    ReceptionError,
    RevisionConflictError,
)

check = unittest.TestCase()


@pytest.fixture
def connection(tmp_path):
    with closing(sqlite3.connect(tmp_path / "management.sqlite", isolation_level=None, check_same_thread=False)) as db:
        db.execute("PRAGMA foreign_keys = ON")
        db.execute("PRAGMA journal_mode = WAL")
        db.execute("PRAGMA synchronous = FULL")
        yield db


@pytest.fixture
def store(connection):
    owner = ManagementStore(connection).acting(SYSTEM)
    owner.create_tenant("one", "Tenant One")
    owner.create_tenant("two", "Tenant Two")
    return owner


def seed_enabled(store, *domain_ids):
    """Fixture state only: enable domains without the role addresses the command requires."""
    with store.transaction() as connection:
        connection.executemany("UPDATE domains SET enabled = 1 WHERE id = ?", [(value,) for value in domain_ids])


def domain(**changes) -> DomainCommand:
    return replace(DomainCommand("one", "domain-one", "mail.example.test", 0, "request-one"), **changes)


def test_change_and_apply_intent_commit_together_and_replay_once(store, connection):
    result = store.add_domain(domain())
    check.assertEqual(store.add_domain(domain()), result)
    check.assertEqual(store.domains("one"), [{"id": "domain-one", "name": "mail.example.test"}])
    check.assertEqual(store.domains("two"), [])
    check.assertEqual(connection.execute("SELECT revision FROM tenants WHERE id = 'one'").fetchone()[0], 1)
    check.assertEqual(connection.execute("SELECT count(*) FROM operations").fetchone()[0], 1)
    check.assertEqual(connection.execute("SELECT count(*) FROM outbox_jobs").fetchone()[0], 1)
    check.assertEqual(connection.execute("PRAGMA integrity_check").fetchone()[0], "ok")
    check.assertEqual(connection.execute("PRAGMA foreign_key_check").fetchall(), [])


def test_reused_key_and_stale_revision_do_not_create_changes(store, connection):
    store.add_domain(domain())
    with pytest.raises(IdempotencyConflictError):
        store.add_domain(domain(name="other.example.test"))
    with pytest.raises(RevisionConflictError):
        store.add_domain(domain(domain_id="other", name="other.example.test", idempotency_key="request-two"))
    check.assertEqual(connection.execute("SELECT count(*) FROM domains").fetchone()[0], 1)
    check.assertEqual(connection.execute("SELECT count(*) FROM outbox_jobs").fetchone()[0], 1)


def test_database_rejects_cross_tenant_mailbox_without_revision_or_outbox_change(store, connection):
    store.add_domain(domain())
    command = MailboxCommand("two", "foreign", "domain-one", "mailbox", 1024, True, 0, "foreign-request")
    with pytest.raises(sqlite3.IntegrityError):
        store.add_mailbox(command)
    check.assertEqual(connection.execute("SELECT revision FROM tenants WHERE id = 'two'").fetchone()[0], 0)
    check.assertEqual(connection.execute("SELECT count(*) FROM mailboxes").fetchone()[0], 0)
    check.assertEqual(connection.execute("SELECT count(*) FROM operations").fetchone()[0], 1)


def test_failed_outbox_insert_rolls_back_resource_revision_and_operation(store, connection):
    connection.execute("""CREATE TRIGGER refuse_outbox BEFORE INSERT ON outbox_jobs
                          BEGIN SELECT RAISE(ABORT, 'fixture outbox failure'); END""")
    with pytest.raises(sqlite3.IntegrityError, match="fixture outbox failure"):
        store.add_domain(domain())
    check.assertEqual(store.domains("one"), [])
    check.assertEqual(connection.execute("SELECT revision FROM tenants WHERE id = 'one'").fetchone()[0], 0)
    check.assertEqual(connection.execute("SELECT count(*) FROM operations").fetchone()[0], 0)


def test_concurrent_identical_commands_share_one_committed_result(store, connection):
    with ThreadPoolExecutor(max_workers=4) as workers:
        results = list(workers.map(lambda _: store.add_domain(domain()), range(8)))
    check.assertTrue(all(result == results[0] for result in results))
    check.assertEqual(connection.execute("SELECT count(*) FROM outbox_jobs").fetchone()[0], 1)


def test_lease_is_exclusive_expires_and_stale_worker_cannot_complete(store):
    store.add_domain(domain())
    first = store.lease_job(now=100, lease_seconds=10)
    check.assertIsNotNone(first)
    check.assertEqual(first.attempts, 1)
    check.assertIsNone(store.lease_job(now=109, lease_seconds=10))
    second = store.lease_job(now=110, lease_seconds=10)
    check.assertEqual(second.job_id, first.job_id)
    check.assertNotEqual(second.lease_token, first.lease_token)
    check.assertEqual(second.attempts, 2)
    with pytest.raises(LeaseConflictError):
        store.complete_job(first.job_id, first.lease_token, now=111)
    store.complete_job(second.job_id, second.lease_token, now=111)
    check.assertIsNone(store.lease_job(now=120, lease_seconds=10))


def test_same_tenant_revisions_are_leased_in_order_but_other_tenants_progress(store):
    first = store.add_domain(domain())
    second = store.add_domain(
        domain(domain_id="second", name="other.example.test", expected_revision=1, idempotency_key="request-two")
    )
    foreign = store.add_domain(domain(tenant_id="two", domain_id="foreign", name="foreign.example.test"))
    one = store.lease_job(now=100, lease_seconds=10)
    two = store.lease_job(now=100, lease_seconds=10)
    check.assertEqual(one.operation_id, first.operation_id)
    check.assertEqual(two.operation_id, foreign.operation_id)
    check.assertIsNone(store.lease_job(now=100, lease_seconds=10))
    store.complete_job(one.job_id, one.lease_token, now=101)
    next_job = store.lease_job(now=101, lease_seconds=10)
    check.assertEqual(next_job.operation_id, second.operation_id)


def test_mailbox_uses_canonical_domain_scope_and_pending_revision(store, connection):
    store.add_domain(domain())
    result = store.add_mailbox(MailboxCommand("one", "mailbox-one", "domain-one", "postmaster", 0, True, 1, "mb-one"))
    check.assertEqual(result.revision, 2)
    check.assertEqual(
        connection.execute("SELECT tenant_id, domain_id, local_part, quota_bytes FROM mailboxes").fetchone(),
        ("one", "domain-one", "postmaster", 0),
    )
    check.assertEqual(connection.execute("SELECT count(*) FROM outbox_jobs WHERE status = 'pending'").fetchone()[0], 2)


def test_schema_mismatch_is_refused_without_changing_file(tmp_path):
    path = tmp_path / "foreign.sqlite"
    with closing(sqlite3.connect(path)) as db:
        db.execute("CREATE TABLE legacy(value TEXT)")
        db.execute("INSERT INTO legacy VALUES ('preserved')")
        db.commit()
    before = path.read_bytes()
    with closing(sqlite3.connect(path, isolation_level=None)) as db:
        db.execute("PRAGMA foreign_keys = ON")
        with pytest.raises(SchemaMismatchError):
            ManagementStore(db).acting(SYSTEM)
    check.assertEqual(path.read_bytes(), before)


def test_reopening_current_schema_preserves_commands_and_replay(connection, store):
    result = store.add_domain(domain())
    reopened = ManagementStore(connection).acting(SYSTEM)
    check.assertEqual(reopened.add_domain(domain()), result)


def ready_mailbox(store):
    store.add_domain(domain())
    store.add_mailbox(MailboxCommand("one", "m", "domain-one", "user", 0, True, 1, "m"))
    store.set_mailbox_password(
        PasswordCommand("one", "m", "{ARGON2ID}$argon2id$v=19$m=65536,t=3,p=1$c2FsdHNhbHQ$aGFzaGhhc2g", 2, "pw")
    )


def test_catchall_replay_precedes_current_eligibility_and_preserves_atomic_result(store, connection):
    ready_mailbox(store)
    command = DomainCatchallCommand("one", "domain-one", "m", 3, "select")
    result = store.set_domain_catchall(command)
    check.assertEqual(connection.execute("SELECT receive_no_mail FROM mailboxes").fetchone(), (0,))
    for mutation in (
        lambda: store.set_mailbox_enabled(EnabledCommand("one", "m", False, 4, "off")),
        lambda: store.set_mailbox_reception(MailboxReceptionCommand("one", "m", True, 4, "block")),
    ):
        with pytest.raises(ReceptionError, match="catchall_in_use"):
            mutation()
    store.set_domain_catchall(replace(command, mailbox_id=None, expected_revision=4, idempotency_key="clear"))
    store.set_mailbox_enabled(EnabledCommand("one", "m", False, 5, "off"))
    count_sql = "SELECT (SELECT count(*) FROM operations), (SELECT count(*) FROM audit),"
    count_sql += " (SELECT count(*) FROM outbox_jobs)"
    counts = connection.execute(count_sql).fetchone()
    check.assertEqual(store.set_domain_catchall(command), result)
    check.assertEqual(counts, connection.execute(count_sql).fetchone())
    with pytest.raises(IdempotencyConflictError):
        store.set_domain_catchall(replace(command, mailbox_id=None))
    check.assertEqual(connection.execute("PRAGMA foreign_key_check").fetchall(), [])
    check.assertEqual(connection.execute("PRAGMA integrity_check").fetchone(), ("ok",))


def test_new_alias_send_only_combinations_are_rejected_in_both_orders_even_when_disabled(store):
    ready_mailbox(store)
    store.add_alias(AliasCommand("one", "a", "domain-one", "alias", ("user@mail.example.test",), 3, "a"))
    store.add_alias(AliasCommand("one", "b", "domain-one", "chain", ("alias@mail.example.test",), 4, "b"))
    store.set_mailbox_enabled(EnabledCommand("one", "m", False, 5, "off"))
    with pytest.raises(ReceptionError, match="alias_receive_blocked"):
        store.set_mailbox_reception(MailboxReceptionCommand("one", "m", True, 6, "block"))
    store.delete_alias(DeleteCommand("one", "b", 6, "del-b"))
    store.delete_alias(DeleteCommand("one", "a", 7, "del-a"))
    store.set_mailbox_reception(MailboxReceptionCommand("one", "m", True, 8, "block"))
    with pytest.raises(ReceptionError, match="alias_receive_blocked"):
        store.add_alias(AliasCommand("one", "c", "domain-one", "new", ("user@mail.example.test",), 9, "c"))
    store.add_mailbox(MailboxCommand("one", "other", "domain-one", "other", 0, True, 9, "other"))
    store.add_alias(AliasCommand("one", "d", "domain-one", "target", ("other@mail.example.test",), 10, "d"))
    with pytest.raises(ReceptionError, match="alias_receive_blocked"):
        store.set_alias_targets(AliasTargetsCommand("one", "d", ("user@mail.example.test",), 11, "retarget"))


def test_catchall_composite_foreign_keys_reject_other_tenant_and_domain(store, connection):
    ready_mailbox(store)
    store.add_domain(domain(domain_id="other", name="other.test", expected_revision=3, idempotency_key="other"))
    for tenant_id, domain_id in (("two", "domain-one"), ("one", "other")):
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute("INSERT INTO domain_catchalls VALUES (?, ?, 'm')", (domain_id, tenant_id))


def test_unavailable_catchall_and_strict_reception_refuse_before_any_committed_change(store, connection):
    store.add_domain(domain())
    store.add_mailbox(MailboxCommand("one", "m", "domain-one", "user", 0, True, 1, "m"))
    before = list(connection.iterdump())
    with pytest.raises(ReceptionError, match="catchall_target_unavailable"):
        store.set_domain_catchall(DomainCatchallCommand("one", "domain-one", "m", 2, "select"))
    with pytest.raises(ValueError, match="boolean"):
        store.set_mailbox_reception(MailboxReceptionCommand("one", "m", 1, 2, "block"))
    check.assertEqual(list(connection.iterdump()), before)


def test_separate_connections_serialize_conflicting_revisions(tmp_path):
    path = tmp_path / "concurrent.sqlite"

    def opened():
        db = sqlite3.connect(path, timeout=2, isolation_level=None)
        db.execute("PRAGMA foreign_keys = ON")
        db.execute("PRAGMA synchronous = FULL")
        return db

    with closing(opened()) as db:
        ManagementStore(db).acting(SYSTEM).create_tenant("one", "Tenant One")

    def write(index):
        with closing(opened()) as db:
            owner = ManagementStore(db).acting(SYSTEM)
            try:
                return owner.add_domain(
                    domain(
                        domain_id=f"domain-{index}",
                        name=f"mail{index}.example.test",
                        idempotency_key=f"request-{index}",
                    )
                )
            except RevisionConflictError:
                return None

    with ThreadPoolExecutor(max_workers=2) as workers:
        results = list(workers.map(write, range(2)))
    check.assertEqual(sum(result is not None for result in results), 1)
    with closing(opened()) as db:
        check.assertEqual(db.execute("SELECT revision FROM tenants").fetchone()[0], 1)
        check.assertEqual(db.execute("SELECT count(*) FROM operations").fetchone()[0], 1)
        check.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(), [])


def test_two_connections_select_one_catchall_at_one_revision(tmp_path):
    path = tmp_path / "catchall.sqlite"
    with closing(sqlite3.connect(path, isolation_level=None)) as db:
        db.execute("PRAGMA foreign_keys = ON")
        owner = ManagementStore(db).acting(SYSTEM)
        owner.create_tenant("one", "One")
        ready_mailbox(owner)
        owner.add_mailbox(MailboxCommand("one", "second", "domain-one", "second", 0, True, 3, "second"))
        verifier = db.execute("SELECT password_hash FROM mailboxes WHERE id = 'm'").fetchone()[0]
        owner.set_mailbox_password(PasswordCommand("one", "second", verifier, 4, "second-pw"))

    def select(mailbox):
        with closing(sqlite3.connect(path, timeout=2, isolation_level=None)) as db:
            db.execute("PRAGMA foreign_keys = ON")
            owner = ManagementStore(db).acting(SYSTEM)
            try:
                command = DomainCatchallCommand("one", "domain-one", mailbox, 5, f"select-{mailbox}")
                return owner.set_domain_catchall(command)
            except RevisionConflictError:
                return None

    with ThreadPoolExecutor(max_workers=2) as workers:
        results = list(workers.map(select, ("m", "second")))
    check.assertEqual(sum(result is not None for result in results), 1)
    with closing(sqlite3.connect(path)) as db:
        check.assertEqual(db.execute("SELECT revision FROM tenants").fetchone(), (6,))
        check.assertEqual(db.execute("SELECT count(*) FROM domain_catchalls").fetchone(), (1,))
        check.assertEqual(db.execute("SELECT count(*) FROM operations").fetchone(), (6,))
        check.assertEqual(db.execute("SELECT count(*) FROM outbox_jobs").fetchone(), (6,))
        check.assertEqual(db.execute("SELECT count(*) FROM audit WHERE kind = 'domain.set_catchall'").fetchone(), (1,))
        check.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(), [])


def test_expired_lease_survives_database_reopen_and_can_be_recovered(store, connection):
    result = store.add_domain(domain())
    lease = store.lease_job(now=100, lease_seconds=10)
    reopened = ManagementStore(connection).acting(SYSTEM)
    recovered = reopened.lease_job(now=110, lease_seconds=10)
    check.assertEqual(recovered.operation_id, result.operation_id)
    check.assertNotEqual(recovered.lease_token, lease.lease_token)


def test_committed_desired_state_and_abandoned_lease_survive_connection_close(tmp_path):
    path = tmp_path / "restart.sqlite"

    def opened():
        db = sqlite3.connect(path, isolation_level=None)
        db.execute("PRAGMA foreign_keys = ON")
        db.execute("PRAGMA synchronous = FULL")
        return db

    with closing(opened()) as db:
        owner = ManagementStore(db).acting(SYSTEM)
        owner.create_tenant("one", "Tenant One")
        changed = owner.add_domain(domain())
        first = owner.lease_job(now=100, lease_seconds=10)
    with closing(opened()) as db:
        owner = ManagementStore(db).acting(SYSTEM)
        check.assertEqual(owner.add_domain(domain()), changed)
        recovered = owner.lease_job(now=110, lease_seconds=10)
        check.assertEqual(recovered.job_id, first.job_id)
        check.assertEqual(recovered.revision, changed.revision)
        check.assertNotEqual(recovered.lease_token, first.lease_token)
        with pytest.raises(LeaseConflictError):
            owner.complete_job(first.job_id, first.lease_token, now=111)
        owner.complete_job(recovered.job_id, recovered.lease_token, now=111)
        check.assertEqual(db.execute("PRAGMA integrity_check").fetchone()[0], "ok")


def test_parallel_workers_cannot_lease_the_same_job(store):
    store.add_domain(domain())
    with ThreadPoolExecutor(max_workers=4) as workers:
        leases = list(workers.map(lambda _: store.lease_job(now=100, lease_seconds=10), range(4)))
    check.assertEqual(sum(lease is not None for lease in leases), 1)


def test_database_busy_failure_does_not_partially_commit_desired_change(store, connection):
    path = connection.execute("PRAGMA database_list").fetchone()[2]
    connection.execute("PRAGMA busy_timeout = 10")
    with closing(sqlite3.connect(path, isolation_level=None)) as other:
        other.execute("BEGIN IMMEDIATE")
        with pytest.raises(sqlite3.OperationalError, match="locked"):
            store.add_domain(domain())
        other.execute("ROLLBACK")
    check.assertEqual(store.domains("one"), [])
    check.assertEqual(connection.execute("SELECT revision FROM tenants WHERE id = 'one'").fetchone()[0], 0)
    check.assertEqual(connection.execute("SELECT count(*) FROM operations").fetchone()[0], 0)
    check.assertEqual(connection.execute("SELECT count(*) FROM outbox_jobs").fetchone()[0], 0)
    check.assertEqual(store.add_domain(domain()).revision, 1)


def test_two_tenants_cannot_claim_the_same_domain_name(store, connection):
    store.add_domain(domain())
    with pytest.raises(sqlite3.IntegrityError):
        store.add_domain(domain(tenant_id="two", domain_id="foreign"))
    check.assertEqual(connection.execute("SELECT revision FROM tenants WHERE id = 'two'").fetchone()[0], 0)
    check.assertEqual(connection.execute("SELECT count(*) FROM outbox_jobs").fetchone()[0], 1)


@pytest.mark.parametrize(
    "name", ["MAIL.example.test", "bad..example.test", "-mail.example.test", "bad;DROP TABLE tenants"]
)
def test_invalid_domain_does_not_write_desired_state_or_apply_intent(store, connection, name):
    with pytest.raises(ValueError):
        store.add_domain(domain(name=name))
    check.assertEqual(store.domains("one"), [])
    check.assertEqual(connection.execute("SELECT revision FROM tenants WHERE id = 'one'").fetchone()[0], 0)
    check.assertEqual(connection.execute("SELECT count(*) FROM operations").fetchone()[0], 0)
    check.assertEqual(connection.execute("SELECT count(*) FROM outbox_jobs").fetchone()[0], 0)


def test_additional_table_near_sqlite_prefix_is_an_incompatible_schema(store, connection):
    check.assertEqual(store.domains("one"), [])
    connection.execute("CREATE TABLE sqlitex_extra(value TEXT)")
    with pytest.raises(SchemaMismatchError):
        ManagementStore(connection).acting(SYSTEM)
    check.assertEqual(connection.execute("SELECT count(*) FROM sqlitex_extra").fetchone()[0], 0)


def test_new_outbox_lease_has_the_exact_command_and_revision(store):
    command = domain()
    result = store.add_domain(command)
    lease = store.lease_job(now=100, lease_seconds=10)
    check.assertEqual(lease.revision, result.revision)
    check.assertEqual(lease.tenant_id, command.tenant_id)
    check.assertEqual(lease.request["kind"], "domain.create")
    check.assertEqual(lease.request["name"], command.name)
    check.assertEqual(lease.request["domain_id"], command.domain_id)
    check.assertEqual(lease.request["idempotency_key"], command.idempotency_key)


@pytest.mark.parametrize("local_part", [".start", "end.", "two..dots", "contains space"])
def test_invalid_mailbox_local_part_does_not_write_a_change(store, connection, local_part):
    store.add_domain(domain())
    with pytest.raises(ValueError):
        store.add_mailbox(MailboxCommand("one", "invalid", "domain-one", local_part, 0, True, 1, "invalid-mailbox"))
    check.assertEqual(connection.execute("SELECT count(*) FROM mailboxes").fetchone()[0], 0)
    check.assertEqual(connection.execute("SELECT revision FROM tenants WHERE id = 'one'").fetchone()[0], 1)
    check.assertEqual(connection.execute("SELECT count(*) FROM outbox_jobs").fetchone()[0], 1)


@pytest.mark.parametrize(
    "setting", ["PRAGMA foreign_keys = OFF", "PRAGMA busy_timeout = 0", "PRAGMA synchronous = NORMAL"]
)
def test_unconfigured_connection_is_refused_before_schema_write(connection, setting):
    connection.execute(setting)
    with pytest.raises(ValueError):
        ManagementStore(connection).acting(SYSTEM)
    check.assertEqual(connection.execute("SELECT name FROM sqlite_schema").fetchall(), [])


def test_a_tenant_name_is_taken_once_across_connections(tmp_path):
    database = tmp_path / "management.sqlite"
    first, second = open_store(database).acting(SYSTEM), open_store(database).acting(SYSTEM)
    try:
        first.create_tenant("one", "Same")
        with pytest.raises(DuplicateNameError):
            second.create_tenant("two", "Same")
    finally:
        close_store(first)
        close_store(second)


@pytest.mark.parametrize("table", ["domains", "operations", "audit", "outbox_jobs"])
def test_direct_domain_creation_rolls_back_private_owner_on_failure(store, connection, table):
    before = list(connection.iterdump())
    connection.execute(
        f"CREATE TEMP TRIGGER refuse_creation BEFORE INSERT ON {table} "
        "BEGIN SELECT RAISE(ABORT, 'creation refused'); END"
    )
    command = DomainCommand("private-owner", "direct-domain", "direct.example.test", 0, "direct-key")
    with pytest.raises(sqlite3.IntegrityError, match="creation refused"):
        store.create_domain_bound(command)
    check.assertEqual(list(connection.iterdump()), before)


def test_direct_domain_creation_replays_without_duplicate_intent(store, connection):
    command = DomainCommand("private-owner", "direct-domain", "direct.example.test", 0, "direct-key")
    result = store.create_domain_bound(command)
    check.assertEqual(store.create_domain_bound(command), result)
    check.assertEqual(
        store.domain_operation("direct-domain", result.operation_id), {"state": "pending", "reason": None}
    )
    check.assertEqual((result.resource_id, result.revision), ("direct-domain", 1))
    check.assertEqual(connection.execute("SELECT enabled FROM domains").fetchall(), [(0,)])
    with pytest.raises(IdempotencyConflictError):
        store.create_domain_bound(replace(command, name="changed.example.test"))
    check.assertEqual(connection.execute("SELECT count(*) FROM operations").fetchone(), (1,))
    check.assertEqual(connection.execute("SELECT count(*) FROM outbox_jobs").fetchone(), (1,))
    check.assertEqual(connection.execute("PRAGMA foreign_key_check").fetchall(), [])
    check.assertEqual(connection.execute("PRAGMA integrity_check").fetchone(), ("ok",))


def test_direct_domain_creation_rejects_reserved_generated_owner_name(store, connection):
    command = DomainCommand("private-owner", "direct-domain", "direct.example.test", 0, "direct-key")
    store.create_tenant("existing-owner", f"domain-{command.domain_id}")
    before = list(connection.iterdump())
    with pytest.raises(DuplicateNameError):
        store.create_domain_bound(command)
    check.assertEqual(list(connection.iterdump()), before)


def test_generated_owner_name_is_unique_across_concurrent_creation_paths(tmp_path):
    database = tmp_path / "management.sqlite"
    first, second = open_store(database).acting(SYSTEM), open_store(database).acting(SYSTEM)
    command = DomainCommand("private-owner", "direct-domain", "direct.example.test", 0, "direct-key")
    started = Barrier(2)

    def create(index):
        started.wait(timeout=5)
        try:
            if index == 0:
                first.create_domain_bound(command)
            else:
                second.create_tenant("existing-owner", f"domain-{command.domain_id}")
        except DuplicateNameError:
            return False
        return True

    try:
        with ThreadPoolExecutor(max_workers=2) as workers:
            results = list(workers.map(create, range(2)))
        check.assertEqual(sum(results), 1)
        check.assertEqual(first.connection.execute("SELECT count(*) FROM tenants").fetchone(), (1,))
        for query in (
            "SELECT count(*) FROM domains",
            "SELECT count(*) FROM operations",
            "SELECT count(*) FROM outbox_jobs",
        ):
            check.assertEqual(first.connection.execute(query).fetchone(), (int(results[0]),))
        check.assertEqual(first.connection.execute("PRAGMA foreign_key_check").fetchall(), [])
    finally:
        close_store(first)
        close_store(second)


def test_domain_catalog_search_counts_before_pagination_and_leaves_state_unchanged(store, connection):
    with store.transaction() as db:
        db.executemany(
            "INSERT INTO domains(id, tenant_id, name, enabled) VALUES (?, 'one', ?, 0)",
            [(f"domain-{index}", f"name{index:03}.example.test") for index in range(100)],
        )
    before = list(connection.iterdump())
    first = store.list_domain_catalog("", "", 50)
    check.assertEqual((len(first["items"]), first["total"], first["next"]), (50, 100, "name049.example.test"))
    second = store.list_domain_catalog("", first["next"], 50)
    check.assertEqual((len(second["items"]), second["total"], second["next"]), (50, 100, None))
    found = store.list_domain_catalog("name099", "", 1)
    check.assertEqual((found["total"], found["items"][0]["id"]), (1, "domain-99"))
    for query in ("%", "_", "\\", "' OR 1=1 --"):
        check.assertEqual(store.list_domain_catalog(query, "", 50)["total"], 0)
    check.assertEqual(list(connection.iterdump()), before)


def test_domain_resource_pages_filter_shared_owner_before_count_and_cursor(store, connection):
    store.add_domain(domain())
    store.add_domain(
        domain(domain_id="domain-two", name="second.example.test", expected_revision=1, idempotency_key="second-domain")
    )
    store.add_mailbox(MailboxCommand("one", "a-other", "domain-two", "aaa", 0, True, 2, "foreign-box"))
    store.add_mailbox(MailboxCommand("one", "z-own", "domain-one", "zzz", 0, True, 3, "own-box"))
    store.add_alias(
        AliasCommand("one", "a-alias", "domain-two", "aaa-alias", ("zzz@mail.example.test",), 4, "foreign-alias")
    )
    store.add_alias(
        AliasCommand("one", "z-alias", "domain-one", "zzz-alias", ("zzz@mail.example.test",), 5, "own-alias")
    )
    store.add_mailbox(MailboxCommand("one", "zz-own", "domain-one", "zzzz", 0, True, 6, "second-own-box"))
    store.add_alias(
        AliasCommand("one", "zz-alias", "domain-one", "zzzz-alias", ("zzz@mail.example.test",), 7, "second-own-alias")
    )
    before = list(connection.iterdump())
    for read, resource_id, next_id in (
        (store.domain_mailboxes, "z-own", "zz-own"),
        (store.domain_aliases, "z-alias", "zz-alias"),
    ):
        page = read("domain-one", "", 1)
        check.assertEqual(
            (page["total"], page["next"], page["items"][0]["id"]), (2, page["items"][0]["address"], resource_id)
        )
        second = read("domain-one", page["next"], 1)
        check.assertEqual((second["total"], second["next"], second["items"][0]["id"]), (2, None, next_id))
        check.assertEqual(read("domain-one", second["items"][0]["address"], 1)["items"], [])
    check.assertEqual(store.domain_view("domain-two")["items"][0]["name"], "second.example.test")
    check.assertEqual(list(connection.iterdump()), before)


def test_canonical_store_mutations_recheck_exact_binding_before_effect_and_replay_immutable_request(store, connection):
    ready_mailbox(store)
    store.add_domain(
        domain(
            domain_id="second-domain", name="second.example.test", expected_revision=3, idempotency_key="second-domain"
        )
    )
    before = list(connection.iterdump())
    wrong = EnabledCommand("one", "m", False, 4, "wrong")

    with pytest.raises(NotFoundError):
        store.apply_in_domain("second-domain", wrong, "mailbox.set_enabled")
    check.assertEqual(list(connection.iterdump()), before)
    command = DomainCatchallCommand("one", "domain-one", "m", 4, "select-bound")
    result = store.apply_in_domain("domain-one", command, "domain.set_catchall")
    store.set_domain_catchall(replace(command, mailbox_id=None, expected_revision=5, idempotency_key="clear"))
    store.set_mailbox_enabled(EnabledCommand("one", "m", False, 6, "off"))
    before = list(connection.iterdump())
    check.assertEqual(store.apply_in_domain("domain-one", command, "domain.set_catchall"), result)
    check.assertEqual(store.domain_operation("domain-one", result.operation_id), {"state": "pending", "reason": None})
    check.assertEqual(list(connection.iterdump()), before)
    with pytest.raises(IdempotencyConflictError):
        store.apply_in_domain("second-domain", command, "domain.set_catchall")


def test_canonical_store_binding_refuses_changed_resource_domain_inside_transaction(store, connection):
    store.add_domain(domain())
    store.add_domain(
        domain(
            domain_id="second-domain", name="second.example.test", expected_revision=1, idempotency_key="second-domain"
        )
    )
    store.add_mailbox(MailboxCommand("one", "m", "domain-one", "user", 0, True, 2, "box"))
    command = EnabledCommand("one", "m", False, 3, "toggle")
    connection.execute("UPDATE mailboxes SET domain_id = 'second-domain' WHERE id = 'm'")
    before = list(connection.iterdump())

    with pytest.raises(NotFoundError):
        store.apply_in_domain("domain-one", command, "mailbox.set_enabled")
    check.assertEqual(list(connection.iterdump()), before)


@pytest.mark.parametrize("limit", [None, 1, 100_000])
def test_canonical_send_limits_keep_binding_and_original_operation_after_resource_move(store, connection, limit):
    ready_mailbox(store)
    store.add_domain(
        domain(domain_id="second-domain", name="second.example.test", expected_revision=3, idempotency_key="d2")
    )
    command = MailboxSendLimitsCommand("one", "m", limit, None, 4, "limits")
    before = list(connection.iterdump())
    with pytest.raises(NotFoundError):
        store.apply_in_domain("second-domain", command, "mailbox.set_send_limits")
    check.assertEqual(list(connection.iterdump()), before)
    made = store.apply_in_domain("domain-one", command, "mailbox.set_send_limits")
    connection.execute("UPDATE mailboxes SET domain_id = 'second-domain' WHERE id = 'm'")
    before = list(connection.iterdump())
    check.assertEqual(store.apply_in_domain("domain-one", command, "mailbox.set_send_limits"), made)
    check.assertEqual(store.domain_operation("domain-one", made.operation_id), {"state": "pending", "reason": None})
    with pytest.raises(NotFoundError):
        store.domain_operation("second-domain", made.operation_id)
    with pytest.raises(IdempotencyConflictError):
        store.apply_in_domain("second-domain", command, "mailbox.set_send_limits")
    with pytest.raises(NotFoundError):
        store.apply_in_domain(
            "domain-one", replace(command, expected_revision=5, idempotency_key="new"), "mailbox.set_send_limits"
        )
    check.assertEqual(list(connection.iterdump()), before)
    request = json.loads(
        connection.execute("SELECT request_json FROM operations WHERE id = ?", (made.operation_id,)).fetchone()[0]
    )
    request["send_per_day"] = True
    connection.execute("UPDATE operations SET request_json = ? WHERE id = ?", (json.dumps(request), made.operation_id))
    before = list(connection.iterdump())
    with pytest.raises(NotFoundError):
        store.domain_operation("domain-one", made.operation_id)
    with pytest.raises(IdempotencyConflictError):
        store.apply_in_domain("domain-one", command, "mailbox.set_send_limits")
    check.assertEqual(list(connection.iterdump()), before)


@pytest.mark.parametrize("damage", ["fingerprint", "binding", "secret", "result", "duplicate"])
def test_canonical_password_records_bind_source_and_refuse_inconsistent_replay(store, connection, damage):
    ready_mailbox(store)
    store.add_domain(
        domain(domain_id="second-domain", name="second.example.test", expected_revision=3, idempotency_key="d2")
    )
    verifier = connection.execute("SELECT password_hash FROM mailboxes WHERE id = 'm'").fetchone()[0]
    command = PasswordCommand("one", "m", verifier, 4, "canonical-pw")
    before = list(connection.iterdump())
    with pytest.raises(NotFoundError):
        store.apply_in_domain("second-domain", command, "mailbox.set_password")
    check.assertEqual(list(connection.iterdump()), before)
    made = store.apply_in_domain("domain-one", command, "mailbox.set_password")
    connection.execute("UPDATE mailboxes SET domain_id = 'second-domain' WHERE id = 'm'")
    before = list(connection.iterdump())
    check.assertEqual(store.apply_in_domain("domain-one", command, "mailbox.set_password"), made)
    check.assertEqual(store.domain_operation("domain-one", made.operation_id), {"state": "pending", "reason": None})
    with pytest.raises(NotFoundError):
        store.domain_operation("second-domain", made.operation_id)
    with pytest.raises(NotFoundError):
        store.apply_in_domain("domain-one", replace(command, idempotency_key="new"), "mailbox.set_password")
    check.assertEqual(list(connection.iterdump()), before)
    recorded, result = connection.execute(
        "SELECT request_json, result_json FROM operations WHERE id = ?", (made.operation_id,)
    ).fetchone()
    request = json.loads(recorded)
    if damage == "fingerprint":
        request["password_fingerprint"] = verifier
    elif damage == "binding":
        request["_domain_binding"]["domain_id"] = "second-domain"
    elif damage == "secret":
        request["password_hash"] = verifier
    elif damage == "result":
        result = json.dumps(json.loads(result) | {"resource_id": "other-mailbox"})
    if damage == "duplicate":
        recorded = recorded.replace('"mailbox_id":', '"mailbox_id":"other-mailbox","mailbox_id":')
    else:
        recorded = json.dumps(request)
    connection.execute(
        "UPDATE operations SET request_json = ?, result_json = ? WHERE id = ?", (recorded, result, made.operation_id)
    )
    before = list(connection.iterdump())
    with pytest.raises(NotFoundError):
        store.domain_operation("domain-one", made.operation_id)
    with pytest.raises(IdempotencyConflictError):
        store.apply_in_domain("domain-one", command, "mailbox.set_password")
    with pytest.raises(IdempotencyConflictError):
        store.password_change("", "canonical-pw", domain=("domain-one", "m", 4))
    check.assertEqual(list(connection.iterdump()), before)


def test_canonical_alias_changes_require_exact_source_at_transaction_boundary(store, connection):
    ready_mailbox(store)
    store.add_domain(
        domain(domain_id="second-domain", name="second.example.test", expected_revision=3, idempotency_key="d2")
    )
    store.add_alias(
        AliasCommand("one", "other-alias", "second-domain", "team", ("user@mail.example.test",), 4, "other")
    )
    store.add_alias(AliasCommand("one", "own-alias", "domain-one", "team", ("user@mail.example.test",), 5, "own"))
    commands = [
        ("alias.set_targets", AliasTargetsCommand("one", "other-alias", ("user@mail.example.test",), 6, "targets")),
        ("alias.delete", DeleteCommand("one", "other-alias", 6, "delete")),
        ("alias.create", AliasCommand("one", "new", "second-domain", "new", ("user@mail.example.test",), 6, "create")),
    ]
    before = list(connection.iterdump())
    for kind, command in commands:
        with pytest.raises(NotFoundError):
            store.apply_in_domain("domain-one", command, kind)
        check.assertEqual(list(connection.iterdump()), before)
    connection.execute("UPDATE aliases SET domain_id = 'second-domain', local_part = 'moved' WHERE id = 'own-alias'")
    before = list(connection.iterdump())
    for kind, command in (
        ("alias.set_targets", AliasTargetsCommand("one", "own-alias", ("user@mail.example.test",), 6, "moved-targets")),
        ("alias.delete", DeleteCommand("one", "own-alias", 6, "moved-delete")),
    ):
        with pytest.raises(NotFoundError):
            store.apply_in_domain("domain-one", command, kind)
        check.assertEqual(list(connection.iterdump()), before)


def test_canonical_alias_operations_and_replays_keep_deleted_identity_after_address_reuse(store, connection):
    ready_mailbox(store)
    create = AliasCommand("one", "original", "domain-one", "team", ("user@mail.example.test",), 3, "create")
    created = store.apply_in_domain("domain-one", create, "alias.create")
    targets = AliasTargetsCommand("one", "original", ("user@mail.example.test",), 4, "targets")
    changed = store.apply_in_domain("domain-one", targets, "alias.set_targets")
    delete = DeleteCommand("one", "original", 5, "delete")
    deleted = store.apply_in_domain("domain-one", delete, "alias.delete")
    replacement = replace(create, alias_id="replacement", expected_revision=6, idempotency_key="replacement")
    store.apply_in_domain("domain-one", replacement, "alias.create")
    store.set_mailbox_enabled(EnabledCommand("one", "m", False, 7, "disable-target"))
    before = list(connection.iterdump())
    for kind, command, result in (
        ("alias.create", create, created),
        ("alias.set_targets", targets, changed),
        ("alias.delete", delete, deleted),
    ):
        check.assertEqual(store.apply_in_domain("domain-one", command, kind), result)
        check.assertEqual(
            store.domain_operation("domain-one", result.operation_id), {"state": "pending", "reason": None}
        )
    check.assertEqual(list(connection.iterdump()), before)
    record = json.loads(
        connection.execute("SELECT request_json FROM operations WHERE id = ?", (deleted.operation_id,)).fetchone()[0]
    )
    check.assertEqual(record["alias_id"], "original")
    check.assertNotIn("resource_id", record)
    check.assertEqual(
        record["_domain_binding"], {"domain_id": "domain-one", "resource_kind": "alias", "resource_id": "original"}
    )
    check.assertEqual(connection.execute("SELECT id FROM aliases").fetchall(), [("replacement",)])


@pytest.mark.parametrize(
    "damage",
    [
        "unbound",
        "foreign_binding",
        "wrong_resource_kind",
        "wrong_binding_resource",
        "wrong_kind",
        "wrong_request_id",
        "wrong_request_domain",
        "wrong_request_owner",
        "wrong_key",
        "wrong_revision",
        "wrong_result_id",
        "wrong_result_operation",
        "wrong_result_revision",
        "extra_binding",
        "extra_result",
        "request_array",
        "result_array",
        "invalid_targets",
        "undecodable_request",
        "undecodable_result",
        "duplicate_request_id",
        "duplicate_kind",
        "duplicate_binding",
        "duplicate_result_id",
        "duplicate_shrink",
        "duplicate_nested_binding",
    ],
)
def test_canonical_operation_reads_and_replays_refuse_inconsistent_records_without_adoption(store, connection, damage):
    ready_mailbox(store)
    command = AliasCommand("one", "original", "domain-one", "team", ("user@mail.example.test",), 3, "create")
    result = store.apply_in_domain("domain-one", command, "alias.create")
    request_json, result_json = connection.execute(
        "SELECT request_json, result_json FROM operations WHERE id = ?", (result.operation_id,)
    ).fetchone()
    request, answer = json.loads(request_json), json.loads(result_json)
    if damage == "unbound":
        request.pop("_domain_binding")
    elif damage in ("foreign_binding", "wrong_resource_kind", "wrong_binding_resource", "extra_binding"):
        field, value = {
            "foreign_binding": ("domain_id", "second-domain"),
            "wrong_resource_kind": ("resource_kind", "mailbox"),
            "wrong_binding_resource": ("resource_id", "replacement"),
            "extra_binding": ("owner", "one"),
        }[damage]
        request["_domain_binding"][field] = value
    elif damage.startswith("wrong_result") or damage == "extra_result":
        field, value = {
            "wrong_result_id": ("resource_id", "replacement"),
            "wrong_result_operation": ("operation_id", "other-operation"),
            "wrong_result_revision": ("revision", True),
            "extra_result": ("owner", "one"),
        }[damage]
        answer[field] = value
    elif damage in ("request_array", "undecodable_request"):
        request = []
    elif damage in ("result_array", "undecodable_result"):
        answer = []
    elif not damage.startswith("duplicate"):
        field, value = {
            "wrong_kind": ("kind", "alias.unsupported"),
            "wrong_request_id": ("alias_id", "replacement"),
            "wrong_request_domain": ("domain_id", "second-domain"),
            "wrong_request_owner": ("tenant_id", "two"),
            "wrong_key": ("idempotency_key", "another-key"),
            "wrong_revision": ("expected_revision", True),
            "invalid_targets": ("targets", ["not-an-address"]),
        }[damage]
        request[field] = value
    request_json, result_json = json.dumps(request), json.dumps(answer)
    if damage in ("duplicate_request_id", "duplicate_kind", "duplicate_binding", "duplicate_shrink"):
        extra = {
            "duplicate_request_id": '"alias_id":"replacement",',
            "duplicate_kind": '"kind":"mailbox.create",',
            "duplicate_binding": '"_domain_binding":{"domain_id":"second-domain"},',
            "duplicate_shrink": '"_delivery_shrinks":true,"_delivery_shrinks":false,',
        }[damage]
        request_json = "{" + extra + request_json[1:]
    elif damage == "duplicate_nested_binding":
        request_json = request_json.replace('"_domain_binding": {', '"_domain_binding": {"domain_id":"second-domain",')
    elif damage == "duplicate_result_id":
        result_json = '{"resource_id":"replacement",' + result_json[1:]
    connection.execute(
        "UPDATE operations SET request_json = ?, result_json = ? WHERE id = ?",
        (
            '{"expected_revision":' + "1" * 5000 + "}" if damage == "undecodable_request" else request_json,
            '{"revision":' + "1" * 5000 + "}" if damage == "undecodable_result" else result_json,
            result.operation_id,
        ),
    )
    before = list(connection.iterdump())
    with pytest.raises(NotFoundError):
        store.domain_operation("domain-one", result.operation_id)
    with pytest.raises(IdempotencyConflictError):
        store.apply_in_domain("domain-one", command, "alias.create")
    check.assertEqual(list(connection.iterdump()), before)


def test_canonical_operation_read_authorizes_and_reads_in_one_snapshot(store, connection):
    ready_mailbox(store)
    command = AliasCommand("one", "original", "domain-one", "team", ("user@mail.example.test",), 3, "create")
    result = store.apply_in_domain("domain-one", command, "alias.create")
    statements = []
    connection.set_trace_callback(statements.append)
    try:
        check.assertEqual(
            store.domain_operation("domain-one", result.operation_id), {"state": "pending", "reason": None}
        )
    finally:
        connection.set_trace_callback(None)
    check.assertEqual([sql for sql in statements if sql in ("BEGIN", "COMMIT")], ["BEGIN", "COMMIT"])
    check.assertTrue(all(sql not in ("BEGIN", "COMMIT") for sql in statements[1:-1]))
    check.assertEqual((statements[0], statements[-1]), ("BEGIN", "COMMIT"))
