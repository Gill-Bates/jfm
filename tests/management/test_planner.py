#!/usr/bin/env python3
#
# tests/management/test_planner.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Committed state reaches the real broker logic exactly once, or the job stays visibly open."""

import json
import os
import sqlite3
from contextlib import closing
from unittest import TestCase

import pytest

from app.broker import builder, projections
from app.broker.config import Config
from app.broker.dispatch import Dispatcher
from app.broker.errors import Status
from app.broker.generations import Generations
from app.broker.protocol import ENGINES, parse_request
from app.manager.access import SYSTEM
from app.manager.broker import BrokerClient, BrokerReply, BrokerUnavailableError
from app.manager.database import close_store, open_store
from app.manager.outbox import build_dispatcher
from app.manager.planner import ApplyFailedError, Planner
from app.manager.render import MAX_ALIAS_DEPTH, LimitError, State, render, require_capacity
from app.manager.store import (
    AliasCommand,
    AliasTargetsCommand,
    DeleteCommand,
    DomainCatchallCommand,
    DomainCommand,
    DomainSigningCommand,
    EnabledCommand,
    MailboxCommand,
    MailboxReceptionCommand,
    MailSizeCommand,
    PasswordCommand,
    RoleAddressError,
)
from tests.management.test_store import seed_enabled

check = TestCase()
VERIFIER = "{ARGON2ID}$argon2id$v=19$m=65536,t=3,p=1$c2FsdHNhbHQ$aGFzaGhhc2g"


class LocalBroker(BrokerClient):
    """The real dispatcher without its socket; `faults` inject lost requests or replies."""

    def __init__(self, dispatcher):
        object.__setattr__(self, "dispatcher", dispatcher)
        object.__setattr__(self, "faults", [])
        object.__setattr__(self, "installs", [])
        object.__setattr__(self, "timeout", 10.0)

    def ownership(self):
        return BrokerReply(Status.SUCCEEDED, None, {"claim": "claimed", "available": True}, None)

    def exchange(self, operation, params, key=None):
        body = {"protocol": 1, "request_id": "r", "operation": operation, "deadline_ms": 10000, "params": params}
        if key is not None:
            body["idempotency_key"] = key
        fault = self.faults.pop(0) if key is not None and self.faults else None
        if fault == "lost_request":
            raise BrokerUnavailableError
        if key is not None:
            self.installs.append((params["engine"], key))
        response = self.dispatcher.handle(os.getuid(), parse_request(json.dumps(body).encode()))
        if fault == "lost_reply":
            raise BrokerUnavailableError
        error = response.error
        return BrokerReply(
            response.status,
            response.operation_id,
            response.result,
            error.code if error else None,
            error.retry if error else None,
        )


class World:
    def __init__(self, root, monkeypatch):
        self.root = root
        self.now = 1000
        self.staging = root / "staging"
        self.staging.mkdir(mode=0o700)
        self.config = Config(
            state_dir=root / "state",
            projection_root=root / "projections",
            staging_anchor=root,
            staging_roots={os.getuid(): "staging"},
            manager_uid=os.getuid(),
            admin_uid=os.getuid() + 1,
            build_uid=None,
            reload_programs={"dovecot": "dovecot"},
            projection_gids=dict.fromkeys(ENGINES, -1),
        )
        self.config.state_dir.mkdir(mode=0o700)
        monkeypatch.setattr("app.broker.services.Services.reload", lambda *_args: True)
        dispatcher = Dispatcher(self.config)
        dispatcher.start()
        self.broker = LocalBroker(dispatcher)
        self.open()

    def open(self):
        self.store = open_store(self.root / "management.sqlite").acting(SYSTEM)
        planner = Planner(self.store, dict.fromkeys(ENGINES, "1"), lambda: self.now, staging=self.staging)
        self.dispatcher = build_dispatcher(self.broker, planner)

    def restart(self):
        close_store(self.store)
        self.open()

    def mailbox(self, tenant, revision, local_part="user"):
        if revision == 0:
            self.store.create_tenant(tenant, tenant)
            self.store.add_domain(DomainCommand(tenant, f"{tenant}-domain", f"{tenant}.test", 0, "domain"))
            seed_enabled(self.store, f"{tenant}-domain")
            revision = 1
        mailbox_id = f"{tenant}-{local_part}"
        command = MailboxCommand(tenant, mailbox_id, f"{tenant}-domain", local_part, 0, True, revision, mailbox_id)
        self.store.add_mailbox(command)
        self.store.set_mailbox_password(PasswordCommand(tenant, mailbox_id, VERIFIER, revision + 1, f"pw-{mailbox_id}"))

    def drain(self):
        while self.dispatcher.run_once() is not None:
            pass

    def projected(self, engine):
        name, query = {
            "dovecot": ("users.sqlite", "SELECT address FROM users ORDER BY address"),
            "kumomta": ("policy.sqlite", "SELECT address FROM recipients ORDER BY address"),
        }[engine]
        path = self.config.projection_root / engine / "current" / name
        with closing(sqlite3.connect(f"file:{path}?mode=ro", uri=True)) as database:
            return [row[0] for row in database.execute(query)]

    def open_jobs(self):
        query = "SELECT count(*) FROM outbox_jobs WHERE status <> 'completed'"
        return self.store.connection.execute(query).fetchone()[0]


@pytest.fixture
def world(tmp_path, monkeypatch):
    value = World(tmp_path, monkeypatch)
    yield value
    close_store(value.store)


def test_crossing_tenant_revisions_share_one_order_and_contained_jobs_do_not_reinstall(world):
    world.mailbox("one", 0)
    world.mailbox("two", 0)
    world.drain()
    for engine in ("dovecot", "kumomta"):
        check.assertEqual(world.projected(engine), ["user@one.test", "user@two.test"])
    check.assertEqual([engine for engine, _ in world.broker.installs], ["dovecot", "kumomta", "rspamd"])
    check.assertEqual(world.open_jobs(), 0)
    world.mailbox("one", 3, "late")
    world.drain()
    check.assertIn("late@one.test", world.projected("dovecot"))
    check.assertEqual(list(world.staging.iterdir()), [])


def test_signing_selection_is_transferred_by_the_canonical_rspamd_generation(world):
    world.mailbox("one", 0)
    world.drain()
    generated = world.broker.dispatcher.handle(
        os.getuid(),
        parse_request(
            json.dumps(
                {
                    "protocol": 1,
                    "request_id": "key1",
                    "operation": "dkim.generate",
                    "deadline_ms": 10000,
                    "idempotency_key": "key1",
                    "params": {"domain": "one.test", "selector": "sel1"},
                }
            ).encode()
        ),
    )
    check.assertEqual(generated.status, Status.SUCCEEDED)
    world.store.set_domain_signing(DomainSigningCommand("one", "one-domain", "sel1", 3, "sign1"))
    world.drain()
    settings = world.config.projection_root / "rspamd/current/settings.json"
    check.assertEqual(
        json.loads(settings.read_bytes())["signing"],
        [
            {
                "tenant_id": "one",
                "domain": "one.test",
                "selector": "sel1",
            }
        ],
    )
    world.store.set_domain_signing(DomainSigningCommand("one", "one-domain", None, 4, "unsigned"))
    world.drain()
    check.assertEqual(json.loads(settings.read_bytes())["signing"], [])


def test_a_fresh_job_installs_all_three_projections_before_completion(world):
    world.mailbox("one", 0)
    job = world.dispatcher.run_once()
    check.assertIsNotNone(job)
    check.assertEqual([engine for engine, _ in world.broker.installs], ["dovecot", "kumomta", "rspamd"])
    for engine in ENGINES:
        observed = world.broker.observe_generation(engine)
        check.assertEqual(observed.status, Status.SUCCEEDED)
        check.assertEqual(observed.result["generation"], 1)
        check.assertEqual(observed.result["desired_revision"], world.store.state().sequence)
        attempt = world.store.find_attempt(engine, 1, observed.result["manifest_digest"])
        check.assertIsNotNone(attempt)
        check.assertEqual(attempt.state, "applied")
    check.assertEqual(world.projected("dovecot"), ["user@one.test"])
    check.assertEqual(world.projected("kumomta"), ["user@one.test"])
    settings = world.config.projection_root / "rspamd/current/settings.json"
    check.assertEqual(json.loads(settings.read_bytes()), {"signing": [], "add_header_score": 5, "reject_score": 15})
    check.assertEqual(world.store.operation_state("one", job.operation_id), {"state": "applied", "reason": None})
    check.assertEqual(world.store.pending_attempts(), [])
    check.assertEqual(list(world.staging.iterdir()), [])
    world.drain()
    check.assertEqual(len(world.broker.installs), 3)
    check.assertEqual(world.open_jobs(), 0)


@pytest.mark.parametrize("fault", ["lost_request", "lost_reply"])
def test_uncertain_install_is_resolved_under_the_same_key_after_a_restart(world, fault):
    world.mailbox("one", 0)
    world.broker.faults.append(fault)
    with pytest.raises(BrokerUnavailableError):
        world.dispatcher.run_once()
    check.assertEqual(world.open_jobs(), 3)
    world.restart()
    world.now += 60
    world.drain()
    keys = [key for engine, key in world.broker.installs if engine == "dovecot"]
    check.assertEqual(len(set(keys)), 1)
    check.assertEqual(world.projected("dovecot"), ["user@one.test"])
    check.assertEqual(world.open_jobs(), 0)


def test_definite_failure_backs_off_retries_with_a_new_key_and_does_not_block_others(world, monkeypatch):
    world.mailbox("one", 0)
    world.mailbox("two", 0)

    def fail(*_args):
        raise OSError

    with monkeypatch.context() as patch:
        patch.setattr("app.broker.generations.Generations._build", fail)
        with pytest.raises(ApplyFailedError):
            world.dispatcher.run_once()
    check.assertEqual([problem["tenant_id"] for problem in world.store.apply_problems()], ["one"])
    world.drain()
    check.assertEqual(world.open_jobs(), 3, "Tenant two completed while tenant one waits")
    world.now += 30
    world.drain()
    check.assertEqual(world.open_jobs(), 0)
    check.assertEqual(world.store.apply_problems(), [])
    keys = [key for engine, key in world.broker.installs if engine == "dovecot"]
    check.assertEqual(len(keys), len(set(keys)))


def test_disabling_removes_the_mailbox_and_an_alias_without_a_live_target(world):
    world.mailbox("one", 0)
    world.store.add_alias(AliasCommand("one", "sales", "one-domain", "sales", ("user@one.test",), 3, "sales"))
    world.drain()
    check.assertEqual(world.projected("kumomta"), ["sales@one.test", "user@one.test"])
    world.store.set_mailbox_enabled(EnabledCommand("one", "one-user", False, 4, "off"))
    world.drain()
    check.assertEqual(world.projected("kumomta"), [])
    check.assertEqual(world.projected("dovecot"), [])


def test_reset_database_cannot_replace_the_installed_state(world):
    world.mailbox("one", 0)
    world.drain()
    close_store(world.store)
    (world.root / "management.sqlite").unlink()
    world.open()
    world.mailbox("two", 0)
    with pytest.raises(ApplyFailedError, match="foreign_generation"):
        world.dispatcher.run_once()
    check.assertEqual([problem["error"] for problem in world.store.apply_problems()], ["dovecot:foreign_generation"])
    check.assertEqual(world.projected("dovecot"), ["user@one.test"])


def test_verifier_stays_in_its_column_and_rendering_is_deterministic(world):
    world.mailbox("one", 0)
    stored = world.store.connection.execute("SELECT request_json || result_json FROM operations").fetchall()
    check.assertNotIn("argon2", "".join(row[0] for row in stored))
    state = world.store.state()
    check.assertEqual(render("kumomta", state), render("kumomta", world.store.state()))


def test_alias_validation_refuses_duplicates_unknown_targets_and_excess_depth(world):
    world.mailbox("one", 0)
    with pytest.raises(ValueError, match="already in use"):
        world.store.add_alias(AliasCommand("one", "dup", "one-domain", "user", ("user@one.test",), 3, "dup"))
    with pytest.raises(ValueError, match="itself"):
        world.store.add_alias(AliasCommand("one", "self", "one-domain", "self", ("self@one.test",), 3, "self"))
    with pytest.raises(ValueError, match="existing"):
        world.store.add_alias(AliasCommand("one", "out", "one-domain", "out", ("x@example.net",), 3, "out"))
    target = "user@one.test"
    for level in range(8):
        name = f"a{level}"
        world.store.add_alias(AliasCommand("one", name, "one-domain", name, (target,), 3 + level, name))
        target = f"{name}@one.test"
    with pytest.raises(ValueError, match="too deep"):
        world.store.add_alias(AliasCommand("one", "a8", "one-domain", "a8", (target,), 11, "a8"))


def test_generation_is_not_effective_until_the_engine_reloaded(world, monkeypatch):
    world.mailbox("one", 0)
    world.drain()
    monkeypatch.setattr("app.broker.services.Services.reload", lambda *_args: False)
    world.store.set_mailbox_enabled(EnabledCommand("one", "one-user", False, 3, "off"))
    with pytest.raises(ApplyFailedError):
        world.dispatcher.run_once()
    check.assertIsNone(world.dispatcher.run_once())
    check.assertEqual(world.open_jobs(), 1)
    monkeypatch.setattr("app.broker.services.Services.reload", lambda *_args: True)
    world.now += 60
    world.drain()
    check.assertEqual(world.open_jobs(), 0)


@pytest.mark.parametrize(
    ("failed_engine", "installs"),
    [
        ("kumomta", ["dovecot", "kumomta", "kumomta", "rspamd"]),
        ("rspamd", ["dovecot", "kumomta", "rspamd", "rspamd"]),
    ],
)
def test_retry_after_a_partial_apply_does_not_reinstall_the_finished_engine(
    world, monkeypatch, failed_engine, installs
):
    world.mailbox("one", 0)
    with monkeypatch.context() as patch:
        if failed_engine == "rspamd":
            install = world.broker.install_generation

            def rejected(request, key):
                if request.engine == "rspamd":
                    world.broker.installs.append((request.engine, key))
                    return BrokerReply(Status.REJECTED, "rspamd-failure", None, "internal_error")
                return install(request, key)

            patch.setattr(world.broker, "install_generation", rejected)
        else:
            fail_engine(patch, failed_engine)
        with pytest.raises(ApplyFailedError):
            world.dispatcher.run_once()
    check.assertEqual(
        [problem["error"] for problem in world.store.apply_problems()], [f"{failed_engine}:internal_error"]
    )
    check.assertEqual(world.projected("dovecot"), ["user@one.test"])
    if failed_engine == "rspamd":
        check.assertEqual(world.projected("kumomta"), ["user@one.test"])
    check.assertEqual(world.open_jobs(), 3)
    world.now += 30
    world.drain()
    check.assertEqual([engine for engine, _ in world.broker.installs], installs)
    check.assertEqual(world.open_jobs(), 0)


def test_commit_refuses_what_no_generation_could_hold_but_still_disables(world, monkeypatch):
    world.mailbox("one", 0)
    monkeypatch.setattr("app.broker.projections.MAX_TOTAL_TARGETS", 2)
    world.store.add_alias(AliasCommand("one", "a", "one-domain", "a", ("user@one.test",), 3, "a"))
    with pytest.raises(ValueError, match="fit one engine generation"):
        world.store.add_alias(AliasCommand("one", "b", "one-domain", "b", ("user@one.test",), 4, "b"))
    monkeypatch.setattr("app.broker.projections.MAX_DATA_FILE", 10)
    world.store.set_mailbox_enabled(EnabledCommand("one", "one-user", False, 4, "off"))
    with pytest.raises(ValueError, match="fit one engine generation"):
        world.store.set_mailbox_enabled(EnabledCommand("one", "one-user", True, 5, "on"))


def test_wide_layered_alias_graph_expands_each_address_once(world):
    world.mailbox("one", 0)
    previous, revision = ("user@one.test",), 3
    for layer in range(6):
        names = [f"l{layer}-{index}" for index in range(30)]
        for name in names:
            world.store.add_alias(AliasCommand("one", name, "one-domain", name, previous, revision, name))
            revision += 1
        previous = tuple(f"{name}@one.test" for name in names)
    check.assertIn(b"l5-29@one.test", render("kumomta", world.store.state()).data)


def test_unprojectable_record_is_never_reported_effective(world):
    world.mailbox("one", 0)
    world.drain()
    world.store.set_mailbox_enabled(EnabledCommand("one", "one-user", False, 3, "off"))
    world.drain()
    world.store.set_mailbox_enabled(EnabledCommand("one", "one-user", True, 4, "on"))
    world.store.connection.execute("UPDATE mailboxes SET password_hash = '{PLAIN}x'")
    with pytest.raises(ApplyFailedError, match="resource_not_projectable"):
        world.dispatcher.run_once()


def test_quota_is_bounded_like_the_broker_schema(world):
    world.mailbox("one", 0)
    command = MailboxCommand("one", "big", "one-domain", "big", 2**53, True, 3, "big")
    with pytest.raises(ValueError, match="Quota"):
        world.store.add_mailbox(command)


def test_mailbox_without_password_is_shown_as_not_effective(world):
    world.store.create_tenant("one", "one")
    world.store.add_domain(DomainCommand("one", "one-domain", "one.test", 0, "domain"))
    seed_enabled(world.store, "one-domain")
    result = world.store.add_mailbox(MailboxCommand("one", "m", "one-domain", "m", 0, True, 1, "m"))
    world.drain()
    state = world.store.operation_state("one", result.operation_id)
    check.assertEqual(state, {"state": "not_effective", "reason": "no_password"})


def test_staging_failure_is_visible(world):
    world.mailbox("one", 0)
    world.staging.rmdir()
    with pytest.raises(ApplyFailedError):
        world.dispatcher.run_once()
    check.assertEqual(world.store.apply_problems()[0]["error"], "dovecot:staging_failed")


def test_disable_reaches_dovecot_while_kumomta_keeps_failing(world, monkeypatch):
    world.mailbox("one", 0)
    world.drain()
    fail_engine(monkeypatch, "kumomta")
    world.store.add_domain(DomainCommand("one", "other", "other.test", 3, "other"))
    seed_enabled(world.store, "other")
    with pytest.raises(ApplyFailedError):
        world.dispatcher.run_once()
    world.store.set_mailbox_enabled(EnabledCommand("one", "one-user", False, 4, "off"))
    with pytest.raises(ApplyFailedError, match="kumomta"):
        world.dispatcher.run_once()
    check.assertEqual(world.projected("dovecot"), [])


def fail_engine(monkeypatch, engine):
    build = vars(Generations)["_build"]

    def fail(self, name, body, deadline):
        if name == engine:
            raise OSError
        return build(self, name, body, deadline)

    monkeypatch.setattr("app.broker.generations.Generations._build", fail)


@pytest.mark.parametrize(("faults", "expected"), [([], ApplyFailedError), (["lost_reply"], BrokerUnavailableError)])
def test_delete_reaches_kumomta_while_dovecot_keeps_failing(world, monkeypatch, faults, expected):
    world.mailbox("one", 0)
    world.store.add_alias(AliasCommand("one", "a", "one-domain", "a", ("user@one.test",), 3, "a"))
    world.drain()
    fail_engine(monkeypatch, "dovecot")
    world.store.delete_alias(DeleteCommand("one", "a", 4, "gone"))
    world.broker.faults.extend(faults)
    with pytest.raises(expected):
        world.dispatcher.run_once()
    check.assertEqual(world.projected("kumomta"), ["user@one.test"])
    check.assertEqual(world.open_jobs(), 1)


@pytest.mark.parametrize("change", ["create", "retarget"])
def test_alias_deleted_before_the_transfer_is_not_reported_effective(world, change):
    world.mailbox("one", 0)
    created = world.store.add_alias(AliasCommand("one", "a", "one-domain", "a", ("user@one.test",), 3, "a"))
    operation, revision = created, 4
    if change == "retarget":
        world.drain()
        retarget = AliasTargetsCommand("one", "a", ("user@one.test",), 4, "retarget")
        operation, revision = world.store.set_alias_targets(retarget), 5
    world.store.delete_alias(DeleteCommand("one", "a", revision, "gone"))
    world.drain()
    state = world.store.operation_state("one", operation.operation_id)
    check.assertEqual(state, {"state": "not_effective", "reason": "deleted"})


def test_delete_committed_after_the_install_does_not_revoke_the_finished_job(world, monkeypatch):
    world.mailbox("one", 0)
    world.drain()
    created = world.store.add_alias(AliasCommand("one", "a", "one-domain", "a", ("user@one.test",), 3, "a"))
    delete = DeleteCommand("one", "a", 4, "gone")
    commit_before_completion(world, monkeypatch, lambda: world.store.delete_alias(delete))
    world.dispatcher.run_once()
    state = world.store.operation_state("one", created.operation_id)
    check.assertEqual(state, {"state": "applied", "reason": None})


def test_alias_list_is_one_read_while_another_connection_deletes(world):
    world.mailbox("one", 0)
    for revision, name in enumerate(("a", "b"), 3):
        world.store.add_alias(AliasCommand("one", name, "one-domain", name, ("user@one.test",), revision, name))
    other = open_store(world.root / "management.sqlite").acting(SYSTEM)
    deleted = []

    def delete_the_second(statement):
        if "FROM alias_targets" in statement and not deleted:
            deleted.append(other.delete_alias(DeleteCommand("one", "b", 5, "gone")))

    world.store.connection.set_trace_callback(delete_the_second)
    try:
        listed = world.store.alias_page("one", limit=10)
    finally:
        world.store.connection.set_trace_callback(None)
        close_store(other)
    check.assertEqual(len(deleted), 1)
    check.assertEqual([row["targets"] for row in listed], [["user@one.test"]] * 2)


def test_delete_overtakes_stuck_jobs_of_its_tenant(world, monkeypatch):
    world.mailbox("one", 0)
    world.store.add_alias(AliasCommand("one", "a", "one-domain", "a", ("user@one.test",), 3, "a"))
    world.drain()
    fail_engine(monkeypatch, "dovecot")
    world.store.add_domain(DomainCommand("one", "other", "other.test", 4, "other"))
    with pytest.raises(ApplyFailedError):
        world.dispatcher.run_once()
    check.assertIsNone(world.dispatcher.run_once())
    world.store.delete_alias(DeleteCommand("one", "a", 5, "gone"))
    with pytest.raises(ApplyFailedError, match="dovecot"):
        world.dispatcher.run_once()
    check.assertEqual(world.projected("kumomta"), ["user@one.test"])
    check.assertEqual(world.open_jobs(), 2)


@pytest.mark.parametrize("deferred", [False, True])
def test_removing_an_alias_target_reaches_kumomta_despite_a_dovecot_failure(world, monkeypatch, deferred):
    world.mailbox("one", 0)
    world.mailbox("one", 3, "second")
    world.store.add_alias(AliasCommand("one", "a", "one-domain", "a", ("user@one.test", "second@one.test"), 5, "a"))
    world.drain()
    revision = 6
    if deferred:
        world.store.add_alias(AliasCommand("one", "old", "one-domain", "old", ("user@one.test",), revision, "old"))
        world.drain()
        revision += 1
    fail_engine(monkeypatch, "dovecot")
    if deferred:
        world.store.delete_alias(DeleteCommand("one", "old", revision, "remove-old"))
        revision += 1
        with pytest.raises(ApplyFailedError):
            world.dispatcher.run_once()
    narrowed = AliasTargetsCommand("one", "a", ("user@one.test",), revision, "narrow")
    first = world.store.set_alias_targets(narrowed)
    check.assertEqual(world.store.set_alias_targets(narrowed), first)
    world.restart()
    with pytest.raises(ApplyFailedError, match="dovecot"):
        world.dispatcher.run_once()
    path = world.config.projection_root / "kumomta/current/policy.sqlite"
    with closing(sqlite3.connect(f"file:{path}?mode=ro", uri=True)) as database:
        targets = database.execute(
            "SELECT target FROM recipients WHERE address = 'a@one.test' ORDER BY target"
        ).fetchall()
    check.assertEqual(targets, [("user@one.test",)])


def test_adding_an_alias_target_does_not_bypass_a_failed_dovecot_update(world, monkeypatch):
    world.mailbox("one", 0)
    world.mailbox("one", 3, "second")
    world.store.add_alias(AliasCommand("one", "a", "one-domain", "a", ("user@one.test",), 5, "a"))
    world.drain()
    fail_engine(monkeypatch, "dovecot")
    world.store.set_alias_targets(AliasTargetsCommand("one", "a", ("user@one.test", "second@one.test"), 6, "expand"))
    with pytest.raises(ApplyFailedError, match="dovecot"):
        world.dispatcher.run_once()
    path = world.config.projection_root / "kumomta/current/policy.sqlite"
    with closing(sqlite3.connect(f"file:{path}?mode=ro", uri=True)) as database:
        targets = database.execute(
            "SELECT target FROM recipients WHERE address = 'a@one.test' ORDER BY target"
        ).fetchall()
    check.assertEqual(targets, [("user@one.test",)])


def test_alias_narrowing_does_not_publish_a_mailbox_missing_from_dovecot(world, monkeypatch):
    world.mailbox("one", 0)
    world.mailbox("one", 3, "second")
    world.store.add_alias(AliasCommand("one", "a", "one-domain", "a", ("user@one.test", "second@one.test"), 5, "a"))
    world.drain()
    original = vars(Generations)["_build"]
    fail_engine(monkeypatch, "dovecot")
    world.mailbox("one", 6, "third")
    with pytest.raises(ApplyFailedError):
        world.dispatcher.run_once()
    world.store.set_alias_targets(AliasTargetsCommand("one", "a", ("user@one.test",), 8, "narrow"))
    world.restart()
    with pytest.raises(ApplyFailedError, match="dovecot"):
        world.dispatcher.run_once()
    path = world.config.projection_root / "kumomta/current/policy.sqlite"
    with closing(sqlite3.connect(f"file:{path}?mode=ro", uri=True)) as database:
        targets = database.execute("SELECT target FROM recipients WHERE address = 'a@one.test'").fetchall()
        third = database.execute("SELECT target FROM recipients WHERE address = 'third@one.test'").fetchall()
    check.assertEqual(sorted(targets), [("second@one.test",), ("user@one.test",)])
    check.assertEqual(third, [])
    monkeypatch.setattr(Generations, "_build", original)
    world.store.connection.execute("UPDATE outbox_jobs SET retry_at = 0")
    world.drain()
    with closing(sqlite3.connect(f"file:{path}?mode=ro", uri=True)) as database:
        check.assertEqual(
            database.execute("SELECT target FROM recipients WHERE address = 'a@one.test'").fetchall(),
            [("user@one.test",)],
        )
        check.assertEqual(
            database.execute("SELECT target FROM recipients WHERE address = 'third@one.test'").fetchall(),
            [("third@one.test",)],
        )


def test_mailbox_added_after_the_narrowing_order_check_cannot_enter_the_snapshot(world, monkeypatch):
    world.mailbox("one", 0)
    world.mailbox("one", 3, "second")
    world.store.add_alias(AliasCommand("one", "a", "one-domain", "a", ("user@one.test", "second@one.test"), 5, "a"))
    world.drain()
    world.store.set_alias_targets(AliasTargetsCommand("one", "a", ("user@one.test",), 6, "narrow"))
    checked = world.store.shrinking_transfer_is_safe

    def race():
        safe = checked()
        world.mailbox("one", 7, "third")
        return safe

    monkeypatch.setattr(world.store, "shrinking_transfer_is_safe", race)
    fail_engine(monkeypatch, "dovecot")
    with pytest.raises(ApplyFailedError):
        world.dispatcher.run_once()
    path = world.config.projection_root / "kumomta/current/policy.sqlite"
    with closing(sqlite3.connect(f"file:{path}?mode=ro", uri=True)) as database:
        check.assertEqual(
            database.execute("SELECT target FROM recipients WHERE address = 'third@one.test'").fetchall(), []
        )


def test_restored_manager_state_cannot_narrow_before_a_foreign_dovecot_generation(world, monkeypatch):
    world.mailbox("one", 0)
    world.mailbox("one", 3, "second")
    world.store.add_alias(AliasCommand("one", "a", "one-domain", "a", ("user@one.test", "second@one.test"), 5, "a"))
    world.drain()
    with closing(sqlite3.connect(":memory:")) as preserved:
        world.store.connection.backup(preserved)
        with monkeypatch.context() as patch:
            fail_engine(patch, "kumomta")
            world.store.set_mailbox_enabled(EnabledCommand("one", "one-user", False, 6, "disable-user"))
            with pytest.raises(ApplyFailedError):
                world.dispatcher.run_once()
        check.assertEqual(world.projected("dovecot"), ["second@one.test"])
        preserved.backup(world.store.connection)
    world.restart()
    world.store.add_alias(AliasCommand("one", "b", "one-domain", "b", ("user@one.test",), 6, "b"))
    with pytest.raises(ApplyFailedError, match="foreign_generation"):
        world.dispatcher.run_once()
    world.store.set_alias_targets(AliasTargetsCommand("one", "a", ("user@one.test",), 7, "narrow"))
    with pytest.raises(ApplyFailedError, match="foreign_generation"):
        world.dispatcher.run_once()
    path = world.config.projection_root / "kumomta/current/policy.sqlite"
    with closing(sqlite3.connect(f"file:{path}?mode=ro", uri=True)) as database:
        check.assertEqual(database.execute("SELECT target FROM recipients WHERE address = 'b@one.test'").fetchall(), [])


def alias_chain(world, end, *, revision):
    """Eight alias levels down to `end`; the top one also delivers to the live first mailbox."""
    target = end
    for level in range(MAX_ALIAS_DEPTH):
        name = f"a{level}"
        targets = (target, "user@one.test") if level == MAX_ALIAS_DEPTH - 1 else (target,)
        world.store.add_alias(AliasCommand("one", name, "one-domain", name, targets, revision + level, name))
        target = f"{name}@one.test"


@pytest.mark.parametrize("end", ["disabled", "passwordless"])
def test_dead_end_of_the_deepest_chain_keeps_the_alias_with_another_live_target(world, end):
    world.mailbox("one", 0)
    if end == "disabled":
        world.mailbox("one", 3, "end")
        alias_chain(world, "end@one.test", revision=5)
        world.store.set_mailbox_enabled(EnabledCommand("one", "one-end", False, 13, "off"))
    else:
        world.store.add_mailbox(MailboxCommand("one", "one-end", "one-domain", "end", 0, True, 3, "end"))
        alias_chain(world, "end@one.test", revision=4)
    world.drain()
    check.assertEqual(world.projected("kumomta"), ["a7@one.test", "user@one.test"])


def long_address(local_part):
    """A 254 character address, the longest the projection schema admits."""
    return f"{local_part}@{'.'.join(['d' * 60] * 4)}"[:249] + ".test"


def test_largest_admitted_recipient_table_still_builds(world):
    ends = [long_address(f"m{index:03}") for index in range(100)]
    mailboxes = tuple(("t" * 64, f"m{index}", address, VERIFIER, 0) for index, address in enumerate(ends))

    def snapshot(count):
        aliases = tuple(
            ("t" * 64, f"a{index}", long_address(f"a{index:03}"), target, 1)
            for index in range(count)
            for target in ends
        )
        return State(1, (("t" * 64, "d", ends[0].partition("@")[2]),), mailboxes, aliases)

    def rendered(count):
        return render("kumomta", snapshot(count))

    admitted, refused = 0, 999
    while refused - admitted > 1:
        middle = (admitted + refused) // 2
        try:
            rendered(middle)
            admitted = middle
        except LimitError:
            refused = middle
    data = rendered(admitted).data
    check.assertLess(len(data), projections.MAX_DATA_FILE, "The database estimate is the binding limit")
    database = builder.build("kumomta", json.loads(data))
    check.assertGreater(len(database), builder.MAX_DATABASE // 2)
    require_capacity(snapshot(admitted))
    with pytest.raises(LimitError):
        require_capacity(snapshot(refused))

    tenant, domain = "t" * 64, ends[0].partition("@")[2]
    connection = world.store.connection
    world.store.create_tenant(tenant, "limit")
    connection.execute("INSERT INTO domains(id, tenant_id, name) VALUES ('d', ?, ?)", (tenant, domain))
    connection.executemany(
        "INSERT INTO mailboxes(id, tenant_id, domain_id, local_part, quota_bytes, enabled, password_hash)"
        " VALUES (?, ?, 'd', ?, 0, 1, ?)",
        [(f"m{index}", tenant, address.partition("@")[0], VERIFIER) for index, address in enumerate(ends)],
    )
    names = [(f"a{index}", tenant, f"a{index:03}") for index in range(admitted)]
    connection.executemany("INSERT INTO aliases VALUES (?, ?, 'd', ?)", names)
    connection.executemany(
        "INSERT INTO alias_targets VALUES (?, ?)", [(name[0], target) for name in names for target in ends]
    )
    require_capacity(world.store.state())
    dump = list(connection.iterdump())
    command = AliasCommand(tenant, "next", "d", f"a{admitted:03}", tuple(ends), 0, "next")
    with pytest.raises(LimitError):
        world.store.add_alias(command)
    check.assertEqual(list(connection.iterdump()), dump)


def test_complete_occupied_namespace_and_send_only_authentication_are_projected(world):
    world.mailbox("one", 0)
    world.mailbox("one", 3, "catch")
    world.store.set_domain_catchall(DomainCatchallCommand("one", "one-domain", "one-catch", 5, "catchall"))
    world.store.set_mailbox_reception(MailboxReceptionCommand("one", "one-user", True, 6, "block"))
    world.store.add_mailbox(MailboxCommand("one", "empty", "one-domain", "empty", 0, True, 7, "empty"))
    world.store.add_alias(AliasCommand("one", "dead", "one-domain", "dead", ("empty@one.test",), 8, "dead"))
    state = world.store.state()
    kumo = json.loads(render("kumomta", state).data)
    dove = json.loads(render("dovecot", state).data)
    check.assertIn("user@one.test", [row["address"] for row in dove["users"]])
    check.assertNotIn("user@one.test", [row["address"] for row in kumo["recipients"]])
    check.assertIn({"tenant_id": "one", "address": "user@one.test", "mailbox": "user@one.test"}, kumo["senders"])
    check.assertEqual(
        {row["address"]: row["receive_state"] for row in kumo["occupied"]},
        {
            "catch@one.test": "ready",
            "user@one.test": "receive_blocked",
            "empty@one.test": "no_password",
            "dead@one.test": "no_live_target",
        },
    )
    check.assertEqual(kumo["catchalls"], [{"tenant_id": "one", "domain": "one.test", "target": "catch@one.test"}])
    with closing(sqlite3.connect(":memory:")) as db:
        db.deserialize(builder.build("kumomta", kumo))
        check.assertEqual(db.execute("SELECT count(*) FROM occupied").fetchone()[0], 4)
    world.store.connection.execute("DELETE FROM alias_targets WHERE alias_id = 'dead'")
    world.store.set_domain_enabled(EnabledCommand("one", "one-domain", False, 9, "off"))
    disabled = json.loads(render("kumomta", world.store.state()).data)
    check.assertEqual(disabled["domains"], [{"tenant_id": "one", "name": "one.test", "enabled": False}])
    check.assertEqual(len(disabled["occupied"]), 4)
    check.assertTrue(all(row["receive_state"] == "domain_disabled" for row in disabled["occupied"]))
    check.assertEqual((disabled["catchalls"], disabled["recipients"], disabled["senders"]), ([], [], []))


def test_catchall_does_not_replace_explicit_roles_and_reception_keeps_the_last_role_path(world):
    world.store.create_tenant("one", "One")
    world.store.add_domain(DomainCommand("one", "one-domain", "one.test", 0, "domain"))
    world.mailbox("one", 1)
    world.store.set_domain_catchall(DomainCatchallCommand("one", "one-domain", "one-user", 3, "catchall"))
    with pytest.raises(RoleAddressError):
        world.store.set_domain_enabled(EnabledCommand("one", "one-domain", True, 4, "enable"))
    for revision, role in enumerate(("postmaster", "abuse"), 4):
        world.store.add_alias(AliasCommand("one", role, "one-domain", role, ("user@one.test",), revision, role))
    world.store.set_domain_enabled(EnabledCommand("one", "one-domain", True, 6, "enable"))
    world.store.set_domain_catchall(DomainCatchallCommand("one", "one-domain", None, 7, "clear"))
    with pytest.raises(RoleAddressError):
        world.store.set_mailbox_reception(MailboxReceptionCommand("one", "one-user", True, 8, "block"))


def test_namespace_releasing_delete_under_catchall_cannot_overtake_a_deferred_job(world):
    world.mailbox("one", 0)
    world.store.add_mailbox(MailboxCommand("one", "empty", "one-domain", "empty", 0, True, 3, "empty"))
    world.store.add_alias(AliasCommand("one", "dead", "one-domain", "dead", ("empty@one.test",), 4, "dead"))
    world.store.set_domain_catchall(DomainCatchallCommand("one", "one-domain", "one-user", 5, "catchall"))
    world.drain()
    world.store.add_domain(DomainCommand("one", "other", "other.test", 6, "other"))
    prior = world.store.lease_job(now=world.now, lease_seconds=10)
    world.store.defer_job(prior.job_id, prior.lease_token, "failure", now=world.now)
    command = DeleteCommand("one", "dead", 7, "delete")
    result = world.store.delete_alias(command)
    check.assertEqual(world.store.delete_alias(command), result)
    check.assertIsNone(world.store.lease_job(now=world.now, lease_seconds=10))
    request = world.store.connection.execute(
        "SELECT request_json FROM operations WHERE id = ?", (result.operation_id,)
    ).fetchone()[0]
    check.assertIs(json.loads(request)["_delivery_shrinks"], False)


def test_alias_without_a_live_target_and_mailbox_in_a_disabled_domain_are_not_effective(world):
    world.store.create_tenant("one", "one")
    world.store.add_domain(DomainCommand("one", "one-domain", "one.test", 0, "domain"))
    seed_enabled(world.store, "one-domain")
    world.store.add_mailbox(MailboxCommand("one", "m", "one-domain", "m", 0, True, 1, "m"))
    alias = world.store.add_alias(AliasCommand("one", "a", "one-domain", "a", ("m@one.test",), 2, "a"))
    world.drain()
    state = world.store.operation_state("one", alias.operation_id)
    check.assertEqual(state, {"state": "not_effective", "reason": "no_live_target"})
    world.store.set_mailbox_password(PasswordCommand("one", "m", VERIFIER, 3, "pw"))
    world.store.set_domain_enabled(EnabledCommand("one", "one-domain", False, 4, "domain-off"))
    enabled = world.store.set_mailbox_enabled(EnabledCommand("one", "m", True, 5, "on"))
    world.drain()
    state = world.store.operation_state("one", enabled.operation_id)
    check.assertEqual(state, {"state": "not_effective", "reason": "domain_disabled"})


def test_disable_overtakes_several_stuck_jobs_of_its_tenant(world, monkeypatch):
    world.mailbox("one", 0)
    world.drain()
    fail_engine(monkeypatch, "kumomta")
    for revision in range(3, 6):
        name = f"d{revision}"
        world.store.add_domain(DomainCommand("one", name, f"{name}.test", revision, name))
        seed_enabled(world.store, name)
    with pytest.raises(ApplyFailedError):
        world.dispatcher.run_once()
    check.assertIsNone(world.dispatcher.run_once())
    world.store.set_mailbox_enabled(EnabledCommand("one", "one-user", False, 6, "off"))
    with pytest.raises(ApplyFailedError, match="kumomta"):
        world.dispatcher.run_once()
    check.assertEqual(world.projected("dovecot"), [])
    check.assertEqual(world.open_jobs(), 4)


def commit_before_completion(world, monkeypatch, commit):
    """Run `commit` after the next job's generations are installed and before it is completed."""
    complete = world.store.complete_job

    def committing(*args, **kwargs):
        commit()
        complete(*args, **kwargs)

    monkeypatch.setattr(world.store, "complete_job", committing)


def test_password_committed_after_the_install_does_not_make_the_job_effective(world, monkeypatch):
    world.store.create_tenant("one", "one")
    world.store.add_domain(DomainCommand("one", "one-domain", "one.test", 0, "domain"))
    seed_enabled(world.store, "one-domain")
    world.drain()
    created = world.store.add_mailbox(MailboxCommand("one", "m", "one-domain", "m", 0, True, 1, "m"))
    password = PasswordCommand("one", "m", VERIFIER, 2, "pw")
    commit_before_completion(world, monkeypatch, lambda: world.store.set_mailbox_password(password))
    world.dispatcher.run_once()
    state = world.store.operation_state("one", created.operation_id)
    check.assertEqual(state, {"state": "not_effective", "reason": "no_password"})


def test_disable_committed_after_the_install_does_not_revoke_the_finished_job(world, monkeypatch):
    world.mailbox("one", 0)
    world.dispatcher.run_once()
    disable = EnabledCommand("one", "one-user", False, 3, "off")
    commit_before_completion(world, monkeypatch, lambda: world.store.set_mailbox_enabled(disable))
    job = world.dispatcher.run_once()
    check.assertEqual(job.request["kind"], "mailbox.create")
    state = world.store.operation_state("one", job.operation_id)
    check.assertEqual(state, {"state": "applied", "reason": None})


def test_a_mail_size_change_reaches_the_mail_engine_without_a_tenant(world):
    world.mailbox("one", 0)
    world.drain()
    installed = len(world.broker.installs)
    world.store.set_mail_size(MailSizeCommand(40 * 1024 * 1024, 0, "size"))
    world.drain()
    path = world.config.projection_root / "kumomta" / "current" / "policy.sqlite"
    with closing(sqlite3.connect(f"file:{path}?mode=ro", uri=True)) as database:
        rows = database.execute("SELECT max_message_bytes FROM policy_settings").fetchall()
    check.assertEqual(rows, [(40 * 1024 * 1024,)])
    check.assertEqual((len(world.broker.installs) - installed, world.open_jobs()), (3, 0))
