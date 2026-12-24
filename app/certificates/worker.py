#!/usr/bin/env python3
#
# app/certificates/worker.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""State decisions: when to order, publish, renew and what to report."""

import logging
import secrets
import signal
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from cryptography import x509

from .broker import Broker, BrokerUnavailableError
from .challenge import Responder, receive
from .issuer import ORDER, IssueError, Issuer
from .store import Store

log = logging.getLogger("jfm_cert")

POLL_SECONDS = 10.0
# Waits after the 1st, 2nd, ... attempt: at most 3 failed validations in an hour (Let's Encrypt allows 5).
DELAYS = (300, 900, 3600, 3 * 3600, 12 * 3600, 24 * 3600)
RATE_LIMIT_SECONDS = 3600
MIN_USABLE_SECONDS = 7 * 86400
STATE = "state.json"
ISSUED = "issued.json"
_jitter = secrets.SystemRandom()


def validity(chain: bytes) -> tuple[float, float]:
    leaf = x509.load_pem_x509_certificate(chain)
    return leaf.not_valid_before_utc.timestamp(), leaf.not_valid_after_utc.timestamp()


def fallback_renewal(not_before: float, not_after: float, spread: float) -> float:
    """At a third of the remaining lifetime; `spread` in [0, 1) moves it earlier by up to 5 percent."""
    lifetime = not_after - not_before
    return not_after - lifetime / 3 - spread * lifetime / 20


def _timestamp(moment: float) -> str:
    return datetime.fromtimestamp(moment, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True)
class Timing:
    """Only tests set other values."""

    delays: tuple[float, ...] = DELAYS
    rate_limit_seconds: float = RATE_LIMIT_SECONDS
    clock: Callable[[], float] = time.time


class Worker:
    def __init__(
        self,
        broker: Broker,
        store: Store,
        issuer: Issuer,
        responder: Responder,
        timing: Timing | None = None,
    ) -> None:
        self._broker = broker
        self._store = store
        self._issuer = issuer
        self._responder = responder
        timing = timing or Timing()
        self._delays = timing.delays
        self._rate_limit = timing.rate_limit_seconds
        self._clock = timing.clock

    def step(self) -> None:
        """Observe the installation and do the one thing that is due."""
        observed = self._broker.call("setup.observe", {})
        if not observed.succeeded:
            return
        setup = observed.result
        acme = setup.get("acme")
        if setup.get("tls_mode") != "acme-http-01" or not acme or not setup.get("setup_available"):
            self._responder.close()
            return
        self._responder.open()
        state = self._store.load(STATE)
        if state.get("revision") != setup["revision"]:
            # Saved at once, so that a crash loop cannot repeat the immediate attempt.
            state = {"revision": setup["revision"], "rate_until": state.get("rate_until", {})}
            self._store.save(STATE, state)
        issued = self._usable_issued(acme["directory"], setup["host_name"])
        if issued is not None and self._store.load(ORDER).get("key") == issued["key"]:
            self._store.delete(ORDER)
        if issued is not None and not state.get("published"):
            self._publish(state, issued)
        elif self._order_due(state, setup, issued):
            self._order(state, setup, acme)

    def _usable_issued(self, directory: str, host_name: str) -> dict[str, Any] | None:
        issued = self._store.load(ISSUED)
        if (issued.get("directory"), issued.get("host_name")) != (directory, host_name):
            return None
        return issued if issued["not_after"] - self._clock() >= MIN_USABLE_SECONDS else None

    def _order_due(self, state: dict[str, Any], setup: dict[str, Any], issued: dict[str, Any] | None) -> bool:
        now = self._clock()
        directory = setup["acme"]["directory"]
        if now < state.get("rate_until", {}).get(directory, 0) or now < state.get("next_attempt", 0):
            return False
        if state.get("staging_issued"):
            return False
        if issued is not None:
            return self._renewal_due(state, issued)
        if state.get("published") or setup.get("certificate_state") == "published":
            # The local copy is gone; the broker's expiry is all that is left to judge by.
            expiry = setup.get("certificate_not_after")
            return bool(expiry) and datetime.fromisoformat(expiry).timestamp() - now < MIN_USABLE_SECONDS * 4
        return True

    def _renewal_due(self, state: dict[str, Any], issued: dict[str, Any]) -> bool:
        now = self._clock()
        if now >= state.get("ari_again", 0):
            try:
                moment, again = self._issuer.renewal_info(issued["directory"], issued["chain"].encode())
            except IssueError as error:
                moment, again = state.get("ari_renewal"), error.retry_after or now + 6 * 3600
            state |= {"ari_renewal": moment, "ari_again": max(again, now + 60)}
            self._store.save(STATE, state)
        moment = state.get("ari_renewal")
        if moment is None:
            if "spread" not in state:
                state["spread"] = _jitter.random()
                self._store.save(STATE, state)
            moment = fallback_renewal(issued["not_before"], issued["not_after"], state["spread"])
        return now >= moment

    def _delay(self, attempts: int) -> float:
        base = self._delays[min(attempts, len(self._delays)) - 1]
        return base * _jitter.uniform(1.0, 1.1)

    def _order(self, state: dict[str, Any], setup: dict[str, Any], acme: dict[str, Any]) -> None:
        directory, host_name = acme["directory"], setup["host_name"]
        # Counted before the attempt, so that a killed worker waits like a failed one.
        state["attempts"] = state.get("attempts", 0) + 1
        state["next_attempt"] = self._clock() + self._delay(state["attempts"])
        self._store.save(STATE, state)
        self._report(state, "pending")
        try:
            chain, key = self._issuer.issue(directory, host_name, acme["contact"].strip())
        except IssueError as error:
            self._failed(state, directory, error)
            return
        log.info("event=certificate_issued directory=%s", directory)
        if directory == "letsencrypt-staging":
            # A test order: nothing of it is kept or published.
            self._store.delete(ORDER)
            state |= {"staging_issued": True, "attempts": 0}
            self._store.save(STATE, state)
            self._report(state, "staging_issued")
            return
        not_before, not_after = validity(chain)
        self._store.save(
            ISSUED,
            {
                "directory": directory,
                "host_name": host_name,
                "chain": chain.decode(),
                "key": key.decode(),
                "not_before": not_before,
                "not_after": not_after,
            },
        )
        self._store.delete(ORDER)
        for name in ("published", "ari_again", "ari_renewal", "spread", "next_attempt"):
            state.pop(name, None)
        self._store.save(STATE, state)
        self._publish(state, self._store.load(ISSUED))

    def _failed(self, state: dict[str, Any], directory: str, error: IssueError) -> None:
        now = self._clock()
        if error.error == "rate_limited":
            until = max(error.retry_after or 0, now + self._rate_limit)
            state.setdefault("rate_until", {})[directory] = until
            state["next_attempt"] = until
        elif error.retry_after:
            state["next_attempt"] = max(state["next_attempt"], error.retry_after)
        self._store.save(STATE, state)
        log.warning("event=certificate_order_failed error=%s", error.error)
        self._report(state, "failed", error.error, state["next_attempt"])

    def _publish(self, state: dict[str, Any], issued: dict[str, Any]) -> None:
        if self._clock() < state.get("publish_after", 0):
            return
        try:
            reply = self._broker.publish(issued["chain"].encode(), issued["key"].encode(), state["revision"])
        except BrokerUnavailableError:
            reply = None
        if reply is not None and reply.succeeded:
            state |= {"published": True, "attempts": 0}
            for name in ("next_attempt", "publish_after", "publish_failures"):
                state.pop(name, None)
            self._store.save(STATE, state)
            log.info("event=certificate_published revision=%d", state["revision"])
            return
        lasting = reply is not None and reply.status == "rejected" and reply.retry == "never"
        refused = reply is not None and reply.code in ("validation_failed", "artifact_rejected")
        error = "invalid_pair" if refused else "internal_error"
        state["publish_failures"] = state.get("publish_failures", 0) + 1
        if lasting:
            # This pair is never published; a new order waits like after any failed attempt.
            self._store.delete(ISSUED)
            state["next_attempt"] = self._clock() + self._delay(max(state.get("attempts", 0), 1))
            next_attempt = state["next_attempt"]
        else:
            # The same pair again: it costs nothing at the CA.
            state["publish_after"] = self._clock() + min(self._delay(state["publish_failures"]), 900)
            next_attempt = state["publish_after"]
        self._store.save(STATE, state)
        log.warning("event=certificate_publish_failed code=%s", reply.code if reply else "transport")
        self._report(state, "failed", error, next_attempt)

    def _report(self, state: dict[str, Any], name: str, error: str | None = None, until: float | None = None) -> None:
        params: dict[str, Any] = {"revision": state["revision"], "state": name}
        if error:
            params["error"] = error
        if until:
            params["next_attempt_at"] = _timestamp(until)
        try:
            reply = self._broker.call("certificate.report", params, f"report-{time.time_ns():x}")
        except BrokerUnavailableError:
            reply = None
        if reply is None or not reply.succeeded:
            log.warning("event=certificate_report_not_accepted state=%s", name)


def run(worker: Worker, poll: float = POLL_SECONDS) -> None:
    failed: str | None = None
    while True:
        try:
            worker.step()
            failed = None
        except (OSError, ValueError, KeyError, TypeError, AttributeError, RuntimeError) as error:
            # The type only: exception text can carry tokens or key material.
            if failed != type(error).__name__:
                failed = type(error).__name__
                log.warning("event=certificate_step_failed type=%s", failed)
        time.sleep(poll)


def main() -> None:
    logging.basicConfig(stream=sys.stdout, format="%(name)s %(levelname)s %(message)s")
    log.setLevel(logging.INFO)
    # Raised in the main thread, so a blocking CA or broker call ends too; every write is atomic.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    store = Store()
    responder = Responder(receive())
    responder.start()
    broker = Broker()
    broker.clear_staging()
    run(Worker(broker, store, Issuer(store, responder), responder))
