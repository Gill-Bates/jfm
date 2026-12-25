#!/usr/bin/env python3
#
# app/manager/outbox.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Lease-bound apply execution; committed desired state is never reported as engine effectiveness."""

from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol

from app.broker.errors import Status

from .broker import BrokerClient, BrokerUnavailableError, GenerationRequest
from .planner import ApplyFailedError, Planner
from .store import Attempt, ManagementStore, OutboxJob


class ApplyUnconfirmedError(RuntimeError):
    """The broker did not positively confirm the planned revision; retain the lease for recovery."""


class OwnershipRequiredError(RuntimeError):
    """Apply is unavailable before verified installation ownership."""


@dataclass(frozen=True)
class ApplyReceipt:
    operation_id: str
    revision: int


class ApplyPort(Protocol):
    def apply(self, job: OutboxJob) -> ApplyReceipt: ...


@dataclass(frozen=True)
class GenerationPublisher:
    """Bring every projected engine to a generation that contains the job; never installs blindly."""

    store: ManagementStore
    broker: BrokerClient
    planner: Planner

    def apply(self, job: OutboxJob) -> ApplyReceipt:
        # A shrinking change stops SMTP acceptance before the login disappears; others run the other way round.
        shrinking = job.shrinks and self.store.shrinking_transfer_is_safe()
        if shrinking:
            observed = self._observe("dovecot")
            if observed["generation"]:
                active = self.store.find_attempt("dovecot", observed["generation"], observed["manifest_digest"])
                if active is None or not self._is_active(active, observed):
                    raise ApplyFailedError("dovecot:foreign_generation")
                shrinking = active.state == "applied"
            elif self.store.applied_attempt("dovecot") is not None:
                raise ApplyFailedError("dovecot:foreign_generation")
        engines = ("kumomta", "dovecot", "rspamd") if shrinking else ("dovecot", "kumomta", "rspamd")
        failure: Exception | None = None
        for engine in engines:
            try:
                self._ensure(engine, job)
            except (ApplyFailedError, ApplyUnconfirmedError, BrokerUnavailableError) as error:
                if isinstance(error, ApplyFailedError):
                    # Earlier engines keep their generation; the stored reason names the one that lags.
                    error = ApplyFailedError(f"{engine}:{error.reason}")
                # An unsettled engine wins: only the lease retries it soon, a definite failure backs off.
                if failure is None or (
                    isinstance(failure, ApplyFailedError) and not isinstance(error, ApplyFailedError)
                ):
                    failure = error
                # A shrinking change must reach every engine that can take it; others stop at the first failure.
                if not shrinking:
                    break
        if failure:
            raise failure
        return ApplyReceipt(job.operation_id, job.revision)

    def _ensure(self, engine: str, job: OutboxJob) -> None:
        self.planner.require_projectable(engine, job)
        # An install without a known outcome is replayed under its key, which cannot execute it twice.
        for pending in self.store.pending_attempts():
            if pending.engine == engine:
                self._send(pending)
        observed = self._observe(engine)
        current = observed["generation"]
        if current:
            active = self.store.find_attempt(engine, current, observed["manifest_digest"])
            if active is None:
                # A reset or restored database must not replace state it knows nothing about.
                raise ApplyFailedError("foreign_generation")
            if active.state == "applied" and active.sequence >= job.sequence:
                return
        attempt = (
            self.planner.prepare(engine, current, require_dovecot=True)
            if engine == "kumomta" and job.shrinks
            else self.planner.prepare(engine, current)
        )
        self._send(attempt)

    def _send(self, attempt: Attempt) -> None:
        request = GenerationRequest(
            attempt.engine,
            attempt.request_key,
            attempt.manifest_digest,
            attempt.generation,
            attempt.expected_generation,
        )
        reply = self.broker.install_generation(request, attempt.request_key)
        if reply.status == Status.ACCEPTED or reply.retry == "same_key":
            raise ApplyUnconfirmedError
        # A generation the broker refused or could not reload is installed again, so it is not read back.
        reason = None if reply.status == Status.SUCCEEDED else str(reply.error_code or reply.status)
        unseen = reason is None and not self._is_active(attempt, self._observe(attempt.engine))
        if unseen:
            reason = "unconfirmed"
        self.store.settle_attempt(attempt.request_key, applied=reason is None, reason=reason)
        self.planner.discard(attempt.request_key)
        if unseen:
            raise ApplyUnconfirmedError
        if reason is not None:
            raise ApplyFailedError(reason)

    def _observe(self, engine: str) -> dict:
        reply = self.broker.observe_generation(engine)
        if reply.status == Status.FAILED:
            raise ApplyFailedError("active_generation_unverifiable")
        if reply.status != Status.SUCCEEDED or reply.error_code is not None or reply.result is None:
            raise ApplyUnconfirmedError
        if reply.result.get("engine") != engine or type(reply.result.get("generation")) is not int:
            raise ApplyUnconfirmedError
        return reply.result

    @staticmethod
    def _is_active(attempt: Attempt, observed: dict) -> bool:
        return observed == {
            "engine": attempt.engine,
            "generation": attempt.generation,
            "desired_revision": attempt.sequence,
            "manifest_digest": attempt.manifest_digest,
        }


@dataclass(frozen=True)
class OutboxDispatcher:
    store: ManagementStore
    broker: BrokerClient
    apply_port: ApplyPort
    clock: Callable[[], int]
    lease_seconds: int = 30

    def run_once(self) -> OutboxJob | None:
        ownership = self.broker.ownership()
        if (
            ownership.status != Status.SUCCEEDED
            or ownership.error_code is not None
            or ownership.result.get("claim") != "claimed"
            or ownership.result.get("available") is not True
        ):
            raise OwnershipRequiredError
        job = self.store.lease_job(now=self.clock(), lease_seconds=self.lease_seconds)
        if job is None:
            return None
        try:
            receipt = self.apply_port.apply(job)
        except ApplyFailedError as error:
            self.store.defer_job(job.job_id, job.lease_token, error.reason, now=self.clock())
            raise
        except ApplyUnconfirmedError:
            self._note(job, "unconfirmed")
            raise
        except BrokerUnavailableError:
            self._note(job, "broker_unavailable")
            raise
        if receipt != ApplyReceipt(job.operation_id, job.revision):
            raise ApplyUnconfirmedError
        self.store.complete_job(job.job_id, job.lease_token, now=self.clock())
        return job

    def _note(self, job: OutboxJob, reason: str) -> None:
        self.store.note_job(job.job_id, job.lease_token, reason, now=self.clock(), lease_seconds=self.lease_seconds)


def build_dispatcher(broker: BrokerClient, planner: Planner) -> OutboxDispatcher:
    """Entry point for the worker that calls `run_once`; run at most one per installation."""
    publisher = GenerationPublisher(planner.store, broker, planner)
    return OutboxDispatcher(planner.store, broker, publisher, planner.clock)
