#!/usr/bin/env python3
#
# app/manager/observer.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""One shared, briefly cached broker observation, so that requests cannot use up the broker's connections."""

import asyncio
import logging
import time
from collections.abc import Callable

from .broker import BrokerClient

OBSERVATION_SECONDS = 1.5
STALE_SECONDS = 60.0

log = logging.getLogger("uvicorn.error.observer")


class BrokerObserver[T]:
    def __init__(self, observe: Callable[[BrokerClient], T]):
        self._observe = observe
        self.invalidate()

    def invalidate(self) -> None:
        self._task: asyncio.Task | None = None
        self._reply: T | None = None
        self._expires = 0.0
        self._answered = 0.0

    async def read(self, broker: BrokerClient) -> T | None:
        if time.monotonic() < self._expires:
            return self._reply
        return await asyncio.shield(self._running(broker))

    async def latest(self, broker: BrokerClient, wait: float, *, stale: bool = False) -> T | None:
        """Like `read`, but bounded and without raising; `stale` allows a recent earlier answer after `wait`."""
        if time.monotonic() < self._expires:
            return self._reply
        task = self._running(broker)
        # Unlike wait_for(shield()), wait() leaves the task alone and reports nothing to the loop.
        done, _ = await asyncio.wait({task}, timeout=wait)
        if not done:
            recent = time.monotonic() - self._answered <= STALE_SECONDS
            return self._reply if stale and recent else None
        if task.cancelled():
            return None
        if error := task.exception():
            log.warning("event=broker_observation_failed error=%s", type(error).__name__)
            return None
        return task.result()

    def _running(self, broker: BrokerClient) -> asyncio.Task:
        if self._task is None:
            self._task = asyncio.create_task(asyncio.to_thread(self._observe, broker))
            self._task.add_done_callback(self._store)
        return self._task

    def _store(self, task: asyncio.Task) -> None:
        if task is not self._task:
            return
        self._task = None
        if task.cancelled() or task.exception() is not None:
            self._reply = None
            return
        self._reply = task.result()
        self._answered = time.monotonic()
        self._expires = self._answered + OBSERVATION_SECONDS
