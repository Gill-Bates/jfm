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
from concurrent.futures import ThreadPoolExecutor

from argon2 import PasswordHasher, Type
from argon2.exceptions import Argon2Error, InvalidHashError

MIN_PASSWORD = 12
MAX_PASSWORD = 128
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

    def close(self) -> None:
        self._pool.shutdown(cancel_futures=True)

    async def _run(self, function, *args):
        if self._pending >= MAX_PENDING:
            raise HasherBusyError
        self._pending += 1
        loop = asyncio.get_running_loop()
        future = self._pool.submit(function, *args)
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
