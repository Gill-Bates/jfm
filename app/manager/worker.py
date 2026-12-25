#!/usr/bin/env python3
#
# app/manager/worker.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""The one background thread that carries committed changes to the mail engines."""

import logging
import threading
from collections.abc import Callable

from .broker import BrokerUnavailableError
from .outbox import ApplyUnconfirmedError, OutboxDispatcher, OwnershipRequiredError
from .planner import ApplyFailedError
from .store import LeaseConflictError, ManagementStore

INTERVAL_SECONDS = 5.0
MAX_BACKOFF_SECONDS = 60.0
# Below Supervisor's stop time; an abandoned send is replayed under its key after the restart.
STOP_SECONDS = 5.0

_EXPECTED = {
    ApplyFailedError: "apply_failed",
    ApplyUnconfirmedError: "unconfirmed",
    BrokerUnavailableError: "broker_unavailable",
    LeaseConflictError: "lease_lost",
    OwnershipRequiredError: "waiting_for_ownership",
}

# A child of uvicorn's logger, whose handler also shows INFO.
log = logging.getLogger("uvicorn.error.outbox")


def _without_message(record: logging.LogRecord) -> bool:
    # Keep the traceback's locations; an exception message may carry addresses or content.
    if record.exc_info and record.exc_info[0]:
        kind, _, trace = record.exc_info
        record.exc_info = (RuntimeError, RuntimeError(f"{kind.__name__} (message withheld)"), trace)
    return True


log.addFilter(_without_message)


class Worker:
    """`state` and `since` are read by the status page from another thread."""

    def __init__(
        self,
        store: ManagementStore,
        dispatcher: Callable[[], OutboxDispatcher],
        clock: Callable[[], float],
        *,
        interval: float = INTERVAL_SECONDS,
        stop_seconds: float = STOP_SECONDS,
    ):
        self._store = store
        self._dispatcher = dispatcher
        self._clock = clock
        self._interval = interval
        self._stop_seconds = stop_seconds
        self._stopping = threading.Event()
        self._wake = threading.Event()
        # A daemon, so that a send stuck in a slow broker cannot hold the process open.
        self._thread = threading.Thread(target=self._run, name="outbox", daemon=True)
        self.state = "ok"
        self.since: int | None = None

    @property
    def alive(self) -> bool:
        return self._thread.is_alive()

    def start(self) -> None:
        self._thread.start()

    def wake(self) -> None:
        self._wake.set()

    def stop(self) -> None:
        self._stopping.set()
        self._wake.set()
        self._thread.join(self._stop_seconds)
        if self._thread.is_alive():
            log.warning("event=outbox_worker_abandoned")

    def _run(self) -> None:
        failures = 0
        while True:
            # Cleared before the check, so that a stop() in between keeps its wake.
            self._wake.clear()
            if self._stopping.is_set():
                break
            try:
                unreachable = self._cycle()
            except Exception:
                if self._stopping.is_set():
                    break
                failures += 1
                if self.state != "error":
                    log.exception("event=outbox_cycle_failed")
                self._note("error")
                self._back_off(failures)
                continue
            if unreachable:
                failures += 1
                self._back_off(failures)
                continue
            failures = 0
            self._wake.wait(self._interval)

    def _back_off(self, failures: int) -> None:
        # A commit does not shorten the backoff.
        self._stopping.wait(min(self._interval * 2 ** min(failures - 1, 6), MAX_BACKOFF_SECONDS))

    def _cycle(self) -> bool:
        """True when the broker could not be reached."""
        now = int(self._clock())
        unreachable = self._store.has_leasable_job(now) and self._drain()
        jobs = self._store.open_jobs()
        if not jobs:
            self.since = None
            self._note("ok")
        elif self.since is None:
            self.since = now
        return unreachable

    def _drain(self) -> bool:
        dispatcher = self._dispatcher()
        outcome = None
        while not self._stopping.is_set():
            try:
                if dispatcher.run_once() is None:
                    break
                outcome = outcome or "ok"
            except ApplyFailedError:
                # The job is deferred, so the next due one can still be transferred.
                outcome = "apply_failed"
            except tuple(_EXPECTED) as error:
                outcome = _EXPECTED[type(error)]
                break
        if outcome:
            self._note(outcome)
        return outcome == _EXPECTED[BrokerUnavailableError]

    def _note(self, state: str) -> None:
        if state != self.state:
            level = logging.INFO if state == "ok" else logging.WARNING
            if state == "error":
                level = logging.ERROR
            log.log(level, "event=outbox_state state=%s previous=%s", state, self.state)
            self.state = state
