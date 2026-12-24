#!/usr/bin/env python3
#
# app/broker/ownership.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Root-owned first-install claim, independent of manager data and operation journals."""

import fcntl
import hashlib
import json
import logging
import os
import re
import secrets
import stat
import time
from contextlib import contextmanager
from enum import StrEnum
from pathlib import Path

from gillbates_sqlite_toolkit import keyed_digest, verify_keyed_digest

from .errors import BrokerError, Reason, Status
from .fsutil import UnsafePathError, fsync_dir, make_dir, open_trusted_dir, read_file, write_atomic, write_new
from .setup import initialize as initialize_setup

CLAIM_SECONDS = 3600
KEY_BYTES = 32
KEY_MODE = 0o600
DIRECTORY_MODE = 0o700
STATE_LIMIT = 4096
PURPOSE = "jfm.claim.v1"
LOCK_SECONDS = 2.0
TOKEN_FILES = ("issued-token", ".issued-token.tmp")

log = logging.getLogger("jfm_broker")


def _lock(descriptor: int) -> None:
    deadline = time.monotonic() + LOCK_SECONDS
    while True:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.02)
        else:
            return


def _is_dead(state: dict, now: float) -> bool:
    """An issuance file is useless once the claim is consumed or its token expired."""
    return state["claim"] == "claimed" or now >= state.get("expires", 0)


class RepairCause(StrEnum):
    INTACT = "the claim state is intact"
    UNSAFE = "state.json has an unsafe owner, mode, type, size or link count"
    UNREADABLE = "state.json cannot be read"


class RepairRefusedError(RuntimeError):
    """`repair` changed no claim file; the message names the cause and no secret."""


class Ownership:
    def __init__(self, directory: Path):
        self.directory = directory
        self._warned = False

    def _warn(self, event: str) -> None:
        """Once per failure streak, so the periodic expiry cannot flood the log."""
        if not self._warned:
            log.warning("event=%s", event)
            self._warned = True

    @contextmanager
    def locked(self):
        directory = open_trusted_dir(self.directory.parent, self.directory.name, os.geteuid())
        try:
            info = os.fstat(directory)
            if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != DIRECTORY_MODE:
                raise BrokerError(Reason.CLAIM_CANNOT_BE_CONSUMED)
            descriptor = os.open("lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=directory)
            try:
                info = os.fstat(descriptor)
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid():
                    raise BrokerError(Reason.CLAIM_CANNOT_BE_CONSUMED)
                _lock(descriptor)
                yield directory
            finally:
                os.close(descriptor)
        finally:
            os.close(directory)

    def read_state(self, directory: int) -> dict:
        state = json.loads(read_file(directory, "state.json", os.geteuid(), STATE_LIMIT))
        if not isinstance(state, dict) or state.get("claim") not in ("unclaimed", "claimed"):
            raise BrokerError(Reason.CLAIM_CANNOT_BE_CONSUMED)
        if state != {"claim": "unclaimed"}:
            expected = {"claim", "key_id", "expires", "verifier"}
            if state["claim"] == "claimed":
                expected.add("receipt")
            if (
                set(state) != expected
                or state.get("key_id") != "claim-v1"
                or type(state.get("expires")) is not int
                or not isinstance(state.get("verifier"), str)
                or (state["claim"] == "claimed" and not isinstance(state.get("receipt"), str))
            ):
                raise BrokerError(Reason.CLAIM_CANNOT_BE_CONSUMED)
        return state

    def key(self, directory: int) -> bytes:
        info = os.stat("verifier-key", dir_fd=directory, follow_symlinks=False)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != KEY_MODE:
            raise BrokerError(Reason.CLAIM_CANNOT_BE_CONSUMED)
        key = read_file(directory, "verifier-key", os.geteuid(), KEY_BYTES)
        if len(key) != KEY_BYTES:
            raise BrokerError(Reason.CLAIM_CANNOT_BE_CONSUMED)
        return key

    def discard_token(self) -> None:
        for name in TOKEN_FILES:
            (self.directory / name).unlink(missing_ok=True)
        fsync_dir(self.directory)

    def _has_token_file(self) -> bool:
        return any((self.directory / name).exists() for name in TOKEN_FILES)

    def _discard_dead_token(self, state: dict, now: float) -> bool:
        """Best effort: a failed removal never changes the answer and is retried by `expire`."""
        if _is_dead(state, now) and self._has_token_file():
            try:
                self.discard_token()
            except OSError:
                self._warn("claim_token_not_removed")
                return False
        return True

    def expire(self, *, now: int | None = None) -> None:
        """Remove a consumed, expired or orphaned issuance file without waiting for a caller."""
        try:
            if not self._has_token_file():
                self._warned = False
                return
            with self.locked() as directory:
                try:
                    state = self.read_state(directory)
                except FileNotFoundError, UnsafePathError, ValueError, BrokerError:
                    # No usable claim state means the token can never be consumed.
                    self.discard_token()
                    log.warning("event=claim_token_without_state_removed")
                    return
                if self._discard_dead_token(state, time.time() if now is None else now):
                    self._warned = False
        except BlockingIOError:
            return
        except OSError, UnsafePathError, BrokerError:
            self._warn("claim_expiry_failed")

    def observe(self) -> dict:
        try:
            with self.locked() as directory:
                state = self.read_state(directory)
                self.key(directory)
                self._discard_dead_token(state, time.time())
                return {"claim": state["claim"], "available": True}
        except OSError, UnsafePathError, ValueError, BrokerError:
            return {"claim": "claimed", "available": False}

    def _publish(self, key: bytes, now: int) -> str:
        """Store a new verifier and its issuance file; the caller holds the lock."""
        token = secrets.token_urlsafe(KEY_BYTES)
        state = {
            "claim": "unclaimed",
            "key_id": "claim-v1",
            "expires": now + CLAIM_SECONDS,
            "verifier": keyed_digest(key, PURPOSE, token),
        }
        # The old file goes first, so a crash never leaves a token that does not match the verifier.
        self.discard_token()
        write_atomic(self.directory / "state.json", json.dumps(state).encode())
        write_atomic(self.directory / "issued-token", token.encode())
        return token

    def issue(self, *, now: int | None = None) -> str:
        now = int(time.time()) if now is None else now
        with self.locked() as directory:
            if self.read_state(directory)["claim"] != "unclaimed":
                raise BrokerError(Reason.CLAIM_CANNOT_BE_CONSUMED)
            return self._publish(self.key(directory), now)

    def _stored_record(self, directory: int) -> object:
        """The parsed state file, None if absent or unparsable; an unreadable file is never judged."""
        try:
            data = read_file(directory, "state.json", os.geteuid(), STATE_LIMIT)
        except FileNotFoundError:
            return None
        except UnsafePathError as error:
            raise RepairRefusedError(RepairCause.UNSAFE) from error
        except OSError as error:
            raise RepairRefusedError(RepairCause.UNREADABLE, error.strerror or type(error).__name__) from error
        try:
            return json.loads(data)
        except ValueError:
            return None

    def repair(self, *, now: int | None = None) -> str | None:
        """Operator recovery; returns a new token, or None after restoring a claimed installation."""
        now = int(time.time()) if now is None else now
        with self.locked() as directory:
            record = self._stored_record(directory)
            try:
                self.read_state(directory)
                self.key(directory)
            except OSError, UnsafePathError, ValueError, BrokerError:
                key = secrets.token_bytes(KEY_BYTES)
            else:
                raise RepairRefusedError(RepairCause.INTACT)
            write_atomic(self.directory / "verifier-key", key)
            if not isinstance(record, dict) or record.get("claim") != "claimed":
                return self._publish(key, now)
            self.discard_token()
            # The verified token is discarded and no receipt digest is empty, so nothing can consume this.
            state = {
                "claim": "claimed",
                "key_id": "claim-v1",
                "expires": now,
                "verifier": keyed_digest(key, PURPOSE, secrets.token_urlsafe(KEY_BYTES)),
                "receipt": "",
            }
            write_atomic(self.directory / "state.json", json.dumps(state).encode())
            return None

    def consume(self, token: str, request_key: str, *, now: int | None = None) -> dict:
        now = int(time.time()) if now is None else now
        committing = False
        try:
            with self.locked() as directory:
                state = self.read_state(directory)
                key = self.key(directory)
                receipt = hashlib.sha256(request_key.encode()).hexdigest()
                valid = isinstance(token, str) and re.fullmatch(r"[A-Za-z0-9_-]{43}", token) is not None
                valid = valid and verify_keyed_digest(key, PURPOSE, token, state.get("verifier", ""))
                if state["claim"] == "claimed":
                    self._discard_dead_token(state, now)
                    # A replay resumes a lost reply only within the token's original validity.
                    if not valid or state.get("receipt") != receipt or now >= state["expires"]:
                        raise BrokerError(Reason.CLAIM_CANNOT_BE_CONSUMED)
                    # The first attempt may have stopped before the rename was durable.
                    committing = True
                    fsync_dir(self.directory)
                    return {"claim": "claimed"}
                if not valid or _is_dead(state, now):
                    self._discard_dead_token(state, now)
                    raise BrokerError(Reason.CLAIM_CANNOT_BE_CONSUMED)
                state.update(claim="claimed", receipt=receipt)
                committing = True
                write_atomic(self.directory / "state.json", json.dumps(state).encode())
                self._discard_dead_token(state, now)
                return {"claim": "claimed"}
        except BlockingIOError as error:
            raise BrokerError(Reason.ANOTHER_CHANGE_IS_RUNNING, retry="same_key") from error
        except (OSError, UnsafePathError, ValueError, TypeError) as error:
            if committing:
                raise BrokerError(
                    Reason.OUTCOME_WAS_NOT_RECORDED, status=Status.UNCERTAIN, retry="after_observe"
                ) from error
            raise BrokerError(Reason.CLAIM_CANNOT_BE_CONSUMED) from error


def _ownership_directory(state_root: Path) -> Ownership:
    directory = state_root / "broker"
    for path in (directory, directory / "ownership"):
        make_dir(path, DIRECTORY_MODE)
        fsync_dir(path.parent)
    return Ownership(directory / "ownership")


def repair(state_root: Path) -> str | None:
    return _ownership_directory(state_root).repair()


def initialize(state_root: Path) -> None:
    """Only an empty volume can acquire a new claim; a partial bootstrap fails closed."""
    state_root.mkdir(mode=0o755, parents=True, exist_ok=True)
    if not stat.S_ISDIR(state_root.lstat().st_mode):
        raise BrokerError(Reason.CLAIM_CANNOT_BE_CONSUMED)
    # A bind mount may arrive with a foreign owner or group write; nothing runs yet.
    os.chown(state_root, os.geteuid(), os.getegid())
    state_root.chmod(0o755)
    entries = list(state_root.iterdir())
    # Docker creates the empty staging tmpfs mountpoint before the entrypoint runs.
    if len(entries) == 1 and entries[0].name == "staging":
        staging = entries[0]
        info = staging.lstat()
        if stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and not any(staging.iterdir()):
            entries = []
    if entries:
        return
    owner = _ownership_directory(state_root)
    write_new(owner.directory / "verifier-key", secrets.token_bytes(KEY_BYTES), KEY_MODE)
    write_new(owner.directory / "state.json", b'{"claim":"unclaimed"}', KEY_MODE)
    fsync_dir(owner.directory)
    initialize_setup(owner.directory.parent)
    owner.issue()
