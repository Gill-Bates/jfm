#!/usr/bin/env python3
#
# app/certificates/worker.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""State decisions: when to order, publish, renew and what to report."""

import contextlib
import hashlib
import logging
import secrets
import signal
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from gillbates_acme_client import (
    LETSENCRYPT,
    LETSENCRYPT_STAGING,
    ORDER_BACKOFF,
    RATE_LIMIT_BACKOFF,
    AcmeClient,
    AcmeError,
    Backoff,
    Certificate,
    KeyType,
    fallback_renewal_time,
)

from .broker import Broker, BrokerUnavailableError
from .challenge import Responder, receive
from .store import AcmeStore, Store

log = logging.getLogger("jfm_cert")

POLL_SECONDS = 10.0
DIRECTORIES = {"letsencrypt": LETSENCRYPT, "letsencrypt-staging": LETSENCRYPT_STAGING}
USER_AGENT = "jfm-cert"
# certificate.report errors; every reason not listed is internal_error.
REPORTS = {
    "rate_limited": "rate_limited",
    "dns": "dns_mismatch",
    "connection": "port80_unreachable",
    "unauthorized": "ca_refused",
    "caa": "ca_refused",
    "refused": "ca_refused",
}
# A new order rarely changes what the broker refused, and each one counts as a duplicate certificate.
REFUSALS = Backoff(48 * 3600, 2, 7 * 24 * 3600)
RENEWAL_INFO = Backoff(3600, 2, 24 * 3600)
# The same pair or report again costs nothing at the CA.
BROKER_RETRIES = Backoff(30, 2, 900)
# Short, so that a new setup revision is not missed for long.
STEP_FAILURES = Backoff(POLL_SECONDS, 2, 120)
RENEWAL_INFO_MAX_SECONDS = 24 * 3600
MIN_USABLE_SECONDS = 7 * 86400
STATE = "state.json"
ISSUED = "issued.json"
# Written by the worker before gillbates-acme-client; its format cannot be resumed.
OBSOLETE_ORDER = "order.json"
_jitter = secrets.SystemRandom()


Clients = Callable[..., AcmeClient]


def acme_clients(
    store: Store, responder: Responder, directories: dict[str, str] = DIRECTORIES, ca_bundle: str | None = None
) -> Clients:
    """Return a factory of clients by directory name; only tests pass other directories or a CA file."""

    def client(directory: str, contact: str | None = None, *, terms_agreed: bool = False) -> AcmeClient:
        return AcmeClient(
            directories[directory],
            AcmeStore(store, directory),
            responder,
            terms_agreed=terms_agreed,
            contact=contact,
            user_agent=USER_AGENT,
            ca_bundle=ca_bundle,
        )

    return client


def _digest(issued: dict[str, Any]) -> str:
    return hashlib.sha256(issued["chain"].encode()).hexdigest()


def _timestamp(moment: float) -> str:
    return datetime.fromtimestamp(moment, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True)
class Timing:
    """Only tests set other values."""

    orders: Backoff = ORDER_BACKOFF
    clock: Callable[[], float] = time.time
    spread: Callable[[], float] = _jitter.random


class Worker:
    def __init__(
        self,
        broker: Broker,
        store: Store,
        clients: Clients,
        responder: Responder,
        timing: Timing | None = None,
    ) -> None:
        self._broker = broker
        self._store = store
        self._clients = clients
        self._responder = responder
        timing = timing or Timing()
        self._orders = timing.orders
        self._clock = timing.clock
        self._spread = timing.spread
        self._cleaned = False

    def step(self) -> None:
        """Observe the installation and do the one thing that is due."""
        if not self._cleaned:
            self._store.delete(OBSOLETE_ORDER)
            self._cleaned = True
        self._store.expire_orders(self._clock())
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
            kept = {name: state[name] for name in ("rate_until", "rate_failures") if name in state}
            state = {"revision": setup["revision"]} | kept
            self._store.save(STATE, state)
        self._resend(state)
        issued = self._usable_issued(acme["directory"], setup["host_name"])
        if issued is not None and state.get("published") != _digest(issued):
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
        if state.get("renewal_of") != _digest(issued):
            # What was learnt about another pair says nothing about this one.
            for name in ("ari_again", "ari_renewal", "ari_failures", "spread"):
                state.pop(name, None)
            state["renewal_of"] = _digest(issued)
            self._store.save(STATE, state)
        if now >= state.get("ari_again", 0):
            try:
                info = self._clients(issued["directory"]).renewal_info(issued["chain"].encode())
            except AcmeError as error:
                state["ari_failures"] = state.get("ari_failures", 0) + 1
                moment = state.get("ari_renewal")
                again = max(error.retry_after or 0, now + RENEWAL_INFO.delay(state["ari_failures"], self._spread()))
            else:
                state.pop("ari_failures", None)
                moment = info.renew_at
                again = min(max(info.check_again_at, now + 60), now + RENEWAL_INFO_MAX_SECONDS)
            state |= {"ari_renewal": moment, "ari_again": again}
            self._store.save(STATE, state)
        moment = state.get("ari_renewal")
        if moment is None:
            if "spread" not in state:
                state["spread"] = self._spread()
                self._store.save(STATE, state)
            moment = fallback_renewal_time(issued["not_before"], issued["not_after"], state["spread"])
        return now >= moment

    def _order(self, state: dict[str, Any], setup: dict[str, Any], acme: dict[str, Any]) -> None:
        directory, host_name = acme["directory"], setup["host_name"]
        # Counted before the attempt, so that a killed worker waits like a failed one.
        state["attempts"] = state.get("attempts", 0) + 1
        state["next_attempt"] = self._clock() + self._orders.delay(state["attempts"], self._spread())
        self._store.save(STATE, state)
        self._report(state, "pending")
        try:
            client = self._clients(directory, acme["contact"].strip(), terms_agreed=acme["terms_agreed"])
            client.issue([host_name], lambda pair: self._keep(directory, host_name, pair), key_type=KeyType.EC_P256)
        except AcmeError as error:
            self._failed(state, directory, REPORTS.get(error.reason, "internal_error"), error.retry_after)
            return
        except OSError, ValueError:
            self._failed(state, directory, "internal_error")
            return
        log.info("event=certificate_issued directory=%s", directory)
        state.get("rate_failures", {}).pop(directory, None)
        if directory == "letsencrypt-staging":
            state |= {"staging_issued": True, "attempts": 0}
            self._store.save(STATE, state)
            self._report(state, "staging_issued")
            return
        issued = self._store.load(ISSUED)
        state.pop("next_attempt", None)
        self._store.save(STATE, state)
        # The order took a while: publish only for the installation it was made for.
        observed = self._broker.call("setup.observe", {})
        current = observed.result
        if observed.succeeded and (current.get("revision"), current.get("host_name")) == (state["revision"], host_name):
            self._publish(state, issued)

    def _keep(self, directory: str, host_name: str, pair: Certificate) -> None:
        """Persist the pair; the client forgets its order only once this returns."""
        if directory == "letsencrypt-staging":
            # A test order: nothing of it is kept or published.
            return
        issued = {
            "directory": directory,
            "host_name": host_name,
            "chain": pair.chain_pem.decode(),
            "key": pair.key_pem.decode(),
            "not_before": pair.not_before,
            "not_after": pair.not_after,
        }
        self._store.save(ISSUED, issued)

    def _failed(self, state: dict[str, Any], directory: str, error: str, retry_after: float | None = None) -> None:
        now = self._clock()
        if error == "rate_limited":
            failures = state.setdefault("rate_failures", {})
            failures[directory] = failures.get(directory, 0) + 1
            # The growing floor applies only when the CA names no time.
            until = retry_after or now + RATE_LIMIT_BACKOFF.delay(failures[directory], self._spread())
            state.setdefault("rate_until", {})[directory] = until
            retry_after = until
        if retry_after:
            state["next_attempt"] = max(state["next_attempt"], retry_after)
        self._store.save(STATE, state)
        log.warning("event=certificate_order_failed error=%s", error)
        self._report(state, "failed", error, state["next_attempt"])

    def _publish(self, state: dict[str, Any], issued: dict[str, Any]) -> None:
        if self._clock() < state.get("publish_after", 0):
            return
        try:
            reply = self._broker.publish(
                issued["chain"].encode(), issued["key"].encode(), state["revision"], state.get("publish_key", 0)
            )
        except BrokerUnavailableError, OSError:
            # OSError: the staging directory could not be written.
            reply = None
        if reply is not None and reply.succeeded:
            state |= {"published": _digest(issued), "attempts": 0}
            for name in ("next_attempt", "publish_after", "publish_failures", "publish_key", "refusals"):
                state.pop(name, None)
            self._store.save(STATE, state)
            log.info("event=certificate_published revision=%d", state["revision"])
            self._report(state, "published")
            return
        # A rejected artifact is about the staged files, which a stopped worker removes, not about the pair.
        staging = reply is not None and reply.code == "artifact_rejected"
        lasting = reply is not None and reply.status == "rejected" and reply.retry == "never" and not staging
        error = "invalid_pair" if reply is not None and reply.code == "validation_failed" else "internal_error"
        if lasting:
            # This pair is never published.
            self._store.delete(ISSUED)
            state.pop("published", None)
            state["refusals"] = state.get("refusals", 0) + 1
            next_attempt = state["next_attempt"] = self._clock() + REFUSALS.delay(state["refusals"], self._spread())
        else:
            if staging:
                # The broker replays a rejection for its key.
                state["publish_key"] = state.get("publish_key", 0) + 1
            state["publish_failures"] = state.get("publish_failures", 0) + 1
            wait = BROKER_RETRIES.delay(state["publish_failures"], self._spread())
            next_attempt = state["publish_after"] = self._clock() + wait
        self._store.save(STATE, state)
        log.warning("event=certificate_publish_failed code=%s", reply.code if reply else "transport")
        self._report(state, "failed", error, next_attempt)

    def _report(self, state: dict[str, Any], name: str, error: str | None = None, until: float | None = None) -> None:
        params: dict[str, Any] = {"revision": state["revision"], "state": name}
        if error:
            params["error"] = error
        if until:
            params["next_attempt_at"] = _timestamp(until)
        # Stored before sending, so that a superseded report cannot come back, even after a kill.
        state.pop("report_after", None)
        state.pop("report_failures", None)
        state.pop("report_key", None)
        state["unsent"] = params
        self._store.save(STATE, state)
        self._send(state, params)

    def _resend(self, state: dict[str, Any]) -> None:
        if "unsent" in state and self._clock() >= state.get("report_after", 0):
            self._send(state, state["unsent"])

    def _send(self, state: dict[str, Any], params: dict[str, Any]) -> None:
        """Keep a report that did not arrive; only the latest one counts."""
        if "report_key" not in state:
            state["report_key"] = f"report-{secrets.token_hex(16)}"
            self._store.save(STATE, state)
        try:
            reply = self._broker.call("certificate.report", params, state["report_key"])
        except BrokerUnavailableError:
            reply = None
        if reply is not None and (reply.succeeded or reply.retry == "never"):
            if not reply.succeeded:
                log.warning("event=certificate_report_refused state=%s", params["state"])
            for field in ("unsent", "report_after", "report_failures", "report_key"):
                state.pop(field, None)
            self._store.save(STATE, state)
            return
        log.warning("event=certificate_report_not_accepted state=%s", params["state"])
        state["report_failures"] = state.get("report_failures", 0) + 1
        state["report_after"] = self._clock() + BROKER_RETRIES.delay(state["report_failures"], self._spread())
        self._store.save(STATE, state)


def run(worker: Worker, poll: float = POLL_SECONDS, failures: Backoff = STEP_FAILURES) -> None:
    failed: str | None = None
    count = 0
    while True:
        try:
            worker.step()
            failed, count = None, 0
        except (OSError, ValueError, KeyError, TypeError, AttributeError, RuntimeError) as error:
            count += 1
            # The type only: exception text can carry tokens or key material.
            if failed != type(error).__name__:
                failed = type(error).__name__
                log.warning("event=certificate_step_failed type=%s", failed)
        time.sleep(failures.delay(count, _jitter.random()) if count else poll)


def main() -> None:
    logging.basicConfig(stream=sys.stdout, format="%(name)s %(levelname)s %(message)s")
    log.setLevel(logging.INFO)
    # Raised in the main thread, so a blocking CA or broker call ends too; every write is atomic.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    store = Store()
    responder = Responder(receive())
    responder.start()
    broker = Broker()
    # Publishing clears it again; a failure here must not end in a restart loop.
    with contextlib.suppress(OSError):
        broker.clear_staging()
    run(Worker(broker, store, acme_clients(store, responder), responder))
