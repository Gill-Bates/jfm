#!/usr/bin/env python3
#
# app/manager/passwords.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Argon2id password verifiers with bounded memory and parallelism."""

import asyncio
import re
import secrets
import threading
from concurrent.futures import ThreadPoolExecutor

from argon2 import PasswordHasher, Type
from argon2.exceptions import Argon2Error, InvalidHashError

MIN_PASSWORD = 8
MAX_PASSWORD = 64
# At most WORKERS * MEMORY_KIB (128 MiB) is in use, whatever the request rate.
MEMORY_KIB = 65536
TIME_COST = 3
WORKERS = 2
MAX_PENDING = 8
NAME = re.compile(r"[a-z0-9][a-z0-9._@-]{2,63}")


class HasherBusyError(RuntimeError):
    """Too many password operations are already waiting."""


def acceptable_name(name: str) -> bool:
    return NAME.fullmatch(name) is not None


def acceptable_password(password: str, name: str) -> bool:
    if not MIN_PASSWORD <= len(password) <= MAX_PASSWORD or password.casefold() == name:
        return False
    try:
        password.encode()
    except UnicodeEncodeError:
        return False
    return True


def new_hasher() -> PasswordHasher:
    return PasswordHasher(time_cost=TIME_COST, memory_cost=MEMORY_KIB, parallelism=1, type=Type.ID)


class Passwords:
    def __init__(self):
        self._hasher = new_hasher()
        # Unknown accounts are verified against this, so they cost the same as known ones.
        self._dummy = self._hasher.hash(secrets.token_urlsafe(32))
        self._pool = ThreadPoolExecutor(max_workers=WORKERS, thread_name_prefix="argon2")
        self._pending = 0
        self._lifecycle = threading.Lock()
        self._closed = False
        self._recovery: asyncio.Task | None = None

    def close(self) -> None:
        with self._lifecycle:
            if self._closed:
                return
            self._closed = True
            self._pool.shutdown(cancel_futures=True)

    def _replace_pool(self) -> None:
        with self._lifecycle:
            if not self._closed:
                # submit() may enqueue before Thread.start raises. Drain and join before reuse.
                self._pool.shutdown(cancel_futures=True)
                self._pool = ThreadPoolExecutor(max_workers=WORKERS, thread_name_prefix="argon2")

    def _recovered(self, task: asyncio.Task) -> None:
        if not task.cancelled() and task.exception() is None:
            self._finished()
            self._recovery = None

    async def _run(self, function, *args):
        if self._closed or self._recovery is not None or self._pending >= MAX_PENDING:
            raise HasherBusyError
        self._pending += 1
        loop = asyncio.get_running_loop()
        submitted = threading.Event()
        accepted = False

        def execute():
            # A worker can dequeue this before submit() fails while starting another thread.
            submitted.wait()
            if accepted:
                return function(*args)
            return None

        try:
            try:
                future = self._pool.submit(execute)
                accepted = True
            finally:
                submitted.set()
        except RuntimeError as error:
            self._recovery = asyncio.create_task(asyncio.to_thread(self._replace_pool))
            self._recovery.add_done_callback(self._recovered)
            try:
                await asyncio.shield(self._recovery)
            except RuntimeError as recovery_error:
                raise HasherBusyError from recovery_error
            raise HasherBusyError from error
        # Counted down when the work ends, not when a disconnected caller stops waiting.
        future.add_done_callback(lambda _: loop.call_soon_threadsafe(self._finished))
        return await asyncio.wrap_future(future)

    def _finished(self) -> None:
        self._pending -= 1

    async def hash(self, password: str) -> str:
        return await self._run(self._hasher.hash, password)

    def _verify(self, verifier: str, password: str) -> bool:
        try:
            return self._hasher.verify(verifier, password)
        except Argon2Error, InvalidHashError, UnicodeEncodeError:
            return False

    async def verify(self, verifier: str | None, password: str) -> bool:
        matched = await self._run(self._verify, verifier or self._dummy, password)
        return matched and verifier is not None
