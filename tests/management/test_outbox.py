#!/usr/bin/env python3
#
# tests/management/test_outbox.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Application apply retries preserve leases, ordering and exact operation identity."""

import asyncio
import json
import os
import struct
import threading
from contextlib import contextmanager
from dataclasses import replace
from functools import partial
from unittest import TestCase
from unittest.mock import Mock, call, patch

import pytest

from app.broker.errors import Status
from app.broker.protocol import ENGINES
from app.manager import app as app_module
from app.manager.access import SYSTEM
from app.manager.broker import BrokerClient, BrokerReply, BrokerUnavailableError
from app.manager.database import close_store, open_store
from app.manager.outbox import (
    ApplyReceipt,
    ApplyUnconfirmedError,
    GenerationPublisher,
    OutboxDispatcher,
    OwnershipRequiredError,
)
from app.manager.planner import ApplyFailedError, Planner
from app.manager.store import Attempt, DomainCommand, LeaseConflictError, ManagementStore
from app.manager.worker import Worker

check = TestCase()


@pytest.fixture
def store(tmp_path):
    value = open_store(tmp_path / "management.sqlite").acting(SYSTEM)
    value.create_tenant("one", "One")
    value.add_domain(DomainCommand("one", "domain", "example.test", 0, "request"))
    yield value
    close_store(value)


def owned():
    broker = Mock()
    broker.ownership.return_value = BrokerReply(Status.SUCCEEDED, None, {"claim": "claimed", "available": True}, None)
    return broker


def test_unclaimed_or_unknown_ownership_never_leases_or_applies(store):
    broker = owned()
    port = Mock()
    for state in ({"claim": "unclaimed", "available": True}, {"claim": "claimed", "available": False}):
        broker.ownership.return_value = BrokerReply(Status.SUCCEEDED, None, state, None)
        with pytest.raises(OwnershipRequiredError):
            OutboxDispatcher(store, broker, port, lambda: 100).run_once()
    port.apply.assert_not_called()
    check.assertEqual(store.lease_job(now=100, lease_seconds=10).attempts, 1)


def test_apply_failure_retries_same_operation_only_after_lease_expiry(store):
    port = Mock()
    jobs = []

    def apply(job):
        jobs.append(job)
        check.assertFalse(store.connection.in_transaction)
        check.assertTrue(store.lock.acquire(blocking=False))
        store.lock.release()
        if len(jobs) == 1:
            raise ApplyUnconfirmedError
        return ApplyReceipt(job.operation_id, job.revision)

    port.apply.side_effect = apply
    with pytest.raises(ApplyUnconfirmedError):
        OutboxDispatcher(store, owned(), port, lambda: 100, 10).run_once()
    check.assertIsNone(OutboxDispatcher(store, owned(), port, lambda: 109, 10).run_once())
    result = OutboxDispatcher(store, owned(), port, lambda: 110, 10).run_once()
    check.assertEqual(result.operation_id, jobs[0].operation_id)
    check.assertNotEqual(result.lease_token, jobs[0].lease_token)
    check.assertIsNone(store.lease_job(now=111, lease_seconds=10))


def test_expired_apply_completion_is_refused(store):
    clock = iter((100, 111))
    port = Mock()
    port.apply.side_effect = lambda job: ApplyReceipt(job.operation_id, job.revision)
    with pytest.raises(LeaseConflictError):
        OutboxDispatcher(store, owned(), port, lambda: next(clock), 10).run_once()
    check.assertEqual(store.lease_job(now=111, lease_seconds=10).attempts, 2)


def publisher(store, reply_status, observed, fault=None):
    """A staged Kumo attempt with Dovecot and Rspamd already containing the job."""
    attempt = Attempt("a" * 32, "kumomta", 1, 0, "sha256:" + "0" * 64, 1)
    contained = Attempt("b" * 32, "dovecot", 1, 0, "sha256:" + "2" * 64, 1)
    store.record_attempt(contained)
    store.settle_attempt(contained.request_key, applied=True)
    rspamd_attempt = Attempt("c" * 32, "rspamd", 1, 0, "sha256:" + "3" * 64, 1)
    store.record_attempt(rspamd_attempt)
    store.settle_attempt(rspamd_attempt.request_key, applied=True)
    broker = owned()
    broker.install_generation.return_value = BrokerReply(reply_status, "broker-op", {}, None)
    empty = {"engine": "kumomta", "generation": 0, "desired_revision": None, "manifest_digest": None}
    dovecot = {"engine": "dovecot", "generation": 1, "desired_revision": 1, "manifest_digest": "sha256:" + "2" * 64}
    rspamd = {"engine": "rspamd", "generation": 1, "desired_revision": 1, "manifest_digest": "sha256:" + "3" * 64}
    replies = [BrokerReply(Status.SUCCEEDED, None, result, None) for result in (dovecot, empty, observed, rspamd)]
    broker.observe_generation.side_effect = [*replies[:2], OSError()] if fault == "unavailable" else replies
    planner = Mock()

    def prepare(_engine, _current):
        store.record_attempt(attempt)
        return attempt

    planner.prepare.side_effect = prepare
    return GenerationPublisher(store, broker, planner), broker


INSTALLED = {"engine": "kumomta", "generation": 1, "desired_revision": 1, "manifest_digest": "sha256:" + "0" * 64}


@pytest.mark.parametrize("fault", ["accepted", "wrong-revision", "wrong-digest", "unavailable"])
def test_publisher_requires_positive_observation_before_outbox_completion(store, fault):
    job = store.lease_job(now=100, lease_seconds=10)
    status = Status.ACCEPTED if fault == "accepted" else Status.SUCCEEDED
    observed = dict(INSTALLED)
    if fault == "wrong-revision":
        observed["desired_revision"] = 2
    elif fault == "wrong-digest":
        observed["manifest_digest"] = "sha256:" + "1" * 64
    value, broker = publisher(store, status, observed, fault)
    with pytest.raises((ApplyUnconfirmedError, OSError)):
        value.apply(job)
    broker.install_generation.assert_called_once()


def test_publisher_confirms_the_exact_revision_and_digest(store):
    job = store.lease_job(now=100, lease_seconds=10)
    value, broker = publisher(store, Status.SUCCEEDED, dict(INSTALLED))
    check.assertEqual(value.apply(job), ApplyReceipt(job.operation_id, 1))
    check.assertEqual(
        broker.observe_generation.call_args_list,
        [call("dovecot"), call("kumomta"), call("kumomta"), call("rspamd")],
    )
    broker.install_generation.assert_called_once()
    value.planner.prepare.assert_called_once_with("kumomta", 0)


@pytest.mark.parametrize(
    "reply",
    [
        {"protocol": 1, "request_id": "different", "status": "succeeded", "result": {}},
        {"protocol": True, "request_id": "request", "status": "succeeded", "result": {}},
        {"protocol": 1, "request_id": "request", "status": "succeeded"},
        {"protocol": 1, "request_id": "request", "status": "failed", "result": {}},
        {"protocol": 1, "request_id": "request", "status": "succeeded", "result": {}, "extra": "field"},
    ],
)
def test_client_refuses_malformed_or_uncorrelated_broker_replies(reply):
    with (
        patch("app.manager.broker.uuid.uuid4", return_value=Mock(hex="request")),
        patch("app.manager.broker.socket.socket") as factory,
        patch("app.manager.broker.read_frame", return_value=json.dumps(reply).encode()),
    ):
        factory.return_value.__enter__.return_value.getsockopt.return_value = struct.pack("3i", 1, os.getuid(), 0)
        with pytest.raises(BrokerUnavailableError):
            BrokerClient(expected_uid=os.getuid()).ownership()


@pytest.mark.parametrize("error", [ApplyUnconfirmedError(), BrokerUnavailableError()])
def test_unsettled_dovecot_disable_wins_over_a_definite_kumomta_failure(store, error):
    job = replace(store.lease_job(now=100, lease_seconds=10), request={"kind": "domain.set_enabled", "enabled": False})

    def ensure(_self, engine, _job):
        raise ApplyFailedError("internal_error") if engine == "kumomta" else error

    with patch.object(GenerationPublisher, "_ensure", ensure), pytest.raises(type(error)):
        GenerationPublisher(store, owned(), Mock()).apply(job)


@pytest.mark.parametrize(
    ("error", "reason"),
    [(ApplyUnconfirmedError(), "unconfirmed"), (BrokerUnavailableError(), "broker_unavailable")],
)
def test_unsettled_apply_is_not_reported_as_failed(store, error, reason):
    port = Mock()
    port.apply.side_effect = error
    with pytest.raises(type(error)):
        OutboxDispatcher(store, owned(), port, lambda: 100).run_once()
    operation_id = store.connection.execute("SELECT id FROM operations").fetchone()[0]
    check.assertEqual(store.operation_state("one", operation_id), {"state": "unconfirmed", "reason": reason})


@contextmanager
def working(store, port, *, clock=lambda: 100, broker=None):
    broker = broker or owned()
    worker = Worker(store, lambda: OutboxDispatcher(store, broker, port, clock, 10), clock, interval=0.01)
    store.on_commit = worker.wake
    worker.start()
    try:
        yield worker
    finally:
        worker.stop()


def applying(done, *, failures=()):
    """Raise the given errors first, then confirm and signal."""
    pending = list(failures)

    def apply(job):
        if pending:
            raise pending.pop(0)
        done.release()
        return ApplyReceipt(job.operation_id, job.revision)

    return Mock(apply=Mock(side_effect=apply))


def test_a_commit_wakes_the_worker_of_the_running_application(tmp_path, monkeypatch):
    idle, done = threading.Semaphore(0), threading.Semaphore(0)
    open_jobs = ManagementStore.open_jobs

    def observed(store):
        jobs = open_jobs(store)
        idle.release()
        return jobs

    broker, port = owned(), applying(done)
    monkeypatch.setattr(ManagementStore, "open_jobs", observed)
    # Far longer than the waits below, so that only the commit event can start the transfer.
    monkeypatch.setattr(app_module, "Worker", partial(Worker, interval=600))
    monkeypatch.setattr(app_module, "engine_versions", lambda _artifacts: {})
    monkeypatch.setattr(
        app_module,
        "build_dispatcher",
        lambda _broker, planner: OutboxDispatcher(planner.store, broker, port, planner.clock),
    )

    async def exercise():
        app = app_module.create_app(tmp_path / "management.sqlite")
        async with app.router.lifespan_context(app):
            store = app.state.store.acting(SYSTEM)
            check.assertTrue(await asyncio.to_thread(idle.acquire, timeout=5))
            broker.ownership.assert_not_called()
            store.create_tenant("one", "One")
            store.add_domain(DomainCommand("one", "domain", "example.test", 0, "request"))
            check.assertTrue(await asyncio.to_thread(done.acquire, timeout=5))

    asyncio.run(exercise())


def test_a_job_behind_a_deferred_one_is_not_leasable(store):
    store.add_domain(DomainCommand("one", "second", "second.test", 1, "second"))
    job = store.lease_job(now=100, lease_seconds=10)
    store.defer_job(job.job_id, job.lease_token, "staging_failed", now=100)
    check.assertFalse(store.has_leasable_job(101))
    check.assertTrue(store.has_leasable_job(100_000))


@pytest.mark.parametrize(
    ("failure", "state"),
    [
        (ApplyFailedError("staging_failed"), "apply_failed"),
        (BrokerUnavailableError(), "broker_unavailable"),
        (RuntimeError("someone@example.test"), "error"),
    ],
)
def test_worker_survives_a_failure_and_retries_by_time(store, caplog, failure, state):
    now = [100]
    failed, done = threading.Event(), threading.Semaphore(0)
    port = applying(done, failures=[failure])
    apply = port.apply.side_effect

    def observed(job):
        try:
            return apply(job)
        finally:
            failed.set()

    port.apply.side_effect = observed
    with working(store, port, clock=lambda: now[0]) as worker:
        check.assertTrue(failed.wait(timeout=5))
        now[0] = 100_000
        check.assertTrue(done.acquire(timeout=5))
        check.assertTrue(worker.alive)
    check.assertEqual(store.open_jobs(), [])
    check.assertIn(f"state={state}", caplog.text)
    check.assertNotIn("example.test", caplog.text)


def test_worker_stop_does_not_wait_for_a_stuck_send(store):
    entered, release = threading.Event(), threading.Event()

    def apply(_job):
        entered.set()
        release.wait(timeout=30)
        raise BrokerUnavailableError

    port = Mock(apply=Mock(side_effect=apply))
    worker = Worker(store, lambda: OutboxDispatcher(store, owned(), port, lambda: 100), lambda: 100, stop_seconds=0.05)
    worker.start()
    try:
        check.assertTrue(entered.wait(timeout=5))
        worker.stop()
        check.assertTrue(worker.alive)
    finally:
        thread = next((thread for thread in threading.enumerate() if thread.name == "outbox"), None)
        release.set()
        if thread:
            thread.join(timeout=5)
    check.assertFalse(worker.alive)
    check.assertEqual(len(store.open_jobs()), 1)


class EngineBroker:
    """Installs on the expected generation only; a held generation becomes visible when released."""

    def __init__(self, store):
        self.store = store
        empty = {"desired_revision": None, "manifest_digest": None, "generation": 0}
        self.active = {engine: {"engine": engine, **empty} for engine in ENGINES}
        self.hold = False
        self.held = None
        self.release_on_install = False

    def ownership(self):
        return owned().ownership()

    def install_generation(self, request, _key):
        if self.release_on_install and self.held:
            self.release()
        if request.expected_generation != self.active[request.engine]["generation"]:
            return BrokerReply(Status.REJECTED, "op", {}, None)
        attempt = next(a for a in self.store.pending_attempts() if a.engine == request.engine)
        installed = {
            "engine": attempt.engine,
            "generation": attempt.generation,
            "desired_revision": attempt.sequence,
            "manifest_digest": attempt.manifest_digest,
        }
        if self.hold:
            self.hold, self.held = False, installed
        else:
            self.active[request.engine] = installed
        return BrokerReply(Status.SUCCEEDED, "op", {}, None)

    def release(self):
        self.active[self.held["engine"]], self.held = self.held, None

    def observe_generation(self, engine):
        return BrokerReply(Status.SUCCEEDED, None, dict(self.active[engine]), None)


@pytest.mark.parametrize("visible", ["never", "before-next-cycle", "during-next-install"])
def test_a_success_that_is_not_yet_visible_never_blocks_the_engine(store, tmp_path, visible):
    staging = tmp_path / "staging"
    staging.mkdir()
    broker = EngineBroker(store)
    planner = Planner(store, dict.fromkeys(ENGINES, "1"), lambda: 100, staging)
    publisher_ = GenerationPublisher(store, broker, planner)
    now = [100]
    dispatcher = OutboxDispatcher(store, broker, publisher_, lambda: now[0], 10)
    check.assertIsNotNone(dispatcher.run_once())
    store.add_domain(DomainCommand("one", "second", "second.test", 1, "second"))
    broker.hold = True
    with pytest.raises(ApplyUnconfirmedError):
        dispatcher.run_once()
    engine = broker.held["engine"]
    first = broker.active[engine]
    check.assertIsNotNone(store.find_attempt(engine, first["generation"], first["manifest_digest"]))
    if visible == "before-next-cycle":
        broker.release()
    broker.release_on_install = visible == "during-next-install"
    for _ in range(4):
        now[0] += 10_000
        try:
            dispatcher.run_once()
        except ApplyFailedError as error:
            check.assertNotIn("foreign_generation", error.reason)
    check.assertEqual(store.open_jobs(), [])


def test_a_refused_install_is_settled_without_observing_again(store):
    job = store.lease_job(now=100, lease_seconds=10)
    value, broker = publisher(store, Status.REJECTED, dict(INSTALLED), "unavailable")
    with pytest.raises(ApplyFailedError):
        value.apply(job)
    check.assertEqual(store.pending_attempts(), [])
    check.assertEqual(broker.observe_generation.call_count, 2)


def test_an_unsettled_apply_backs_off_exponentially(store):
    port = Mock()
    port.apply.side_effect = ApplyUnconfirmedError
    now = [100]
    dispatcher = OutboxDispatcher(store, owned(), port, lambda: now[0], 10)
    for wait in (10, 20, 40):
        with pytest.raises(ApplyUnconfirmedError):
            dispatcher.run_once()
        now[0] += wait - 1
        check.assertIsNone(dispatcher.run_once())
        now[0] += 1


def test_the_worker_backs_off_while_the_broker_is_unreachable(store):
    broker = owned()
    broker.ownership.side_effect = BrokerUnavailableError
    worker = Worker(store, lambda: OutboxDispatcher(store, broker, Mock(), lambda: 100), lambda: 100, interval=0.05)
    worker.start()
    try:
        threading.Event().wait(1.2)
    finally:
        worker.stop()
    # Waits of 0.05, 0.1, 0.2, 0.4 and 0.8 s allow five calls; a fixed interval would give about 24.
    check.assertLessEqual(broker.ownership.call_count, 7)
