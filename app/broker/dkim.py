#!/usr/bin/env python3
#
# app/broker/dkim.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""dkim.generate, dkim.retire, dkim.observe and deletion of retired keys."""

import asyncio
import base64
import contextlib
import hashlib
import json
import logging
import os
import shutil
import stat
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .config import Config
from .errors import BrokerError, Reason, Status
from .fields import integer, is_domain, is_selector
from .fsutil import fsync_dir, make_dir, write_atomic, write_new
from .generations import Generations
from .journal import MAX_RECORDS_PER_UID
from .process import run

log = logging.getLogger("jfm_broker")

MAX_SELECTORS_PER_DOMAIN = 4
# As many as the journal keeps per caller, so every key's creating operation can still be recorded.
MAX_KEYS = MAX_RECORDS_PER_UID
# Keeps one dkim.observe reply well below the frame limit.
PAGE_KEYS = 32
RETENTION_SECONDS = 30 * 86400
_MIN_CREDIT_SECONDS = 60
# The last second that still formats as a four digit year.
_MAX_TIME = 253402300799
_KEY_BITS = 2048
_KEY_TYPE = "rsa"
_PRIVATE = "private.key"
_RECORD = "record.json"
_MAX_RECORD = 4096
_LEFTOVERS = (".tmp-", ".deleted-")
_NEW_DOMAIN = ".new-"
# The last one is write_atomic's temporary name of the record.
_KEY_FILES = frozenset({_PRIVATE, _RECORD, f".{_RECORD}.tmp"})
_now = time.time
_monotonic = time.monotonic


def _unsafe() -> BrokerError:
    return BrokerError(Reason.KEY_DIRECTORY_IS_UNSAFE, status=Status.FAILED)


def _timestamp(seconds: int) -> str:
    return datetime.fromtimestamp(seconds, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _leftover(name: str) -> bool:
    return any(name.startswith(prefix) and is_selector(name.removeprefix(prefix)) for prefix in _LEFTOVERS)


def _new_domain(name: str) -> bool:
    return name.startswith(_NEW_DOMAIN) and is_domain(name.removeprefix(_NEW_DOMAIN))


def _valid(record: Any) -> bool:
    return (
        isinstance(record, dict)
        and set(record) == {"public_key", "request", "retired_at", "waited"}
        and isinstance(record["public_key"], str)
        and isinstance(record["request"], str)
        and (record["retired_at"] is None or integer(0, _MAX_TIME)(record["retired_at"]))
        and integer(0)(record["waited"])
    )


def _request_digest(uid: int, key: str) -> str:
    return hashlib.sha256(f"{uid}\0{key}".encode()).hexdigest()


def _openssl(config: Config, arguments: tuple[str, ...], data: bytes, deadline: float) -> bytes:
    """Run openssl; key material passes through pipes only and its diagnostics are discarded."""
    failed = BrokerError(Reason.DKIM_KEY_GENERATION_FAILED, status=Status.FAILED, retry="after_observe")
    try:
        status, output = asyncio.run(run((config.openssl, *arguments), data, deadline))
    except (OSError, TimeoutError) as exc:
        raise failed from exc
    if status != 0:
        raise failed
    return output


class DkimKeys:
    """Keys lie in `<root>/<domain>/<selector>/`; the caller holds the broker lock for every change."""

    def __init__(self, config: Config, generations: Generations) -> None:
        self._config = config
        self._generations = generations
        self._root = config.dkim_root
        # Per retired key: the monotonic time up to which its retention has been counted.
        self._counted: dict[Path, float] = {}

    def prepare(self) -> None:
        # Only a missing root is created; an existing one with other rights is refused, not repaired.
        if not os.path.lexists(self._root):
            make_dir(self._root, 0o750, self._config.dkim_gid)
            fsync_dir(self._root.parent)

    def _require(self, path: Path, kind: int, mode: int, gid: int = -1) -> None:
        info = path.lstat()
        if (
            stat.S_IFMT(info.st_mode) != kind
            or stat.S_IMODE(info.st_mode) != mode
            or info.st_uid != os.geteuid()
            or gid not in (-1, info.st_gid)
            or (kind == stat.S_IFREG and info.st_nlink != 1)
        ):
            raise _unsafe()

    def _directory(self, path: Path) -> None:
        self._require(path, stat.S_IFDIR, 0o750, self._config.dkim_gid)

    def _domains(self) -> list[Path]:
        self._directory(self._root)
        paths = sorted(path for path in self._root.iterdir() if not _new_domain(path.name))
        if not all(is_domain(path.name) for path in paths):
            raise _unsafe()
        return paths

    def _selectors(self, domain: Path) -> list[Path]:
        """Key directories of one domain, without what an interrupted change left behind."""
        try:
            self._directory(domain)
            paths = sorted(path for path in domain.iterdir() if not _leftover(path.name))
        except FileNotFoundError:
            return []
        if not all(is_selector(path.name) for path in paths):
            raise _unsafe()
        return paths

    def _record(self, key: Path) -> dict[str, Any]:
        self._directory(key)
        if not _KEY_FILES.issuperset(path.name for path in key.iterdir()):
            raise _unsafe()
        self._require(key / _PRIVATE, stat.S_IFREG, 0o640, self._config.dkim_gid)
        self._require(key / _RECORD, stat.S_IFREG, 0o600)
        try:
            with (key / _RECORD).open("rb") as stream:
                record = json.loads(stream.read(_MAX_RECORD))
        except (ValueError, RecursionError) as exc:
            raise _unsafe() from exc
        if not _valid(record):
            raise _unsafe()
        return record

    def _count(self, domain: Path) -> int:
        """Keys of a domain; a damaged one counts as full and does not block the others."""
        try:
            return len(self._selectors(domain))
        except BrokerError, OSError:
            return MAX_SELECTORS_PER_DOMAIN

    @staticmethod
    def _public(key: Path, record: dict[str, Any]) -> dict[str, Any]:
        return {
            "domain": key.parent.name,
            "selector": key.name,
            "key_type": _KEY_TYPE,
            "public_key": record["public_key"],
        }

    @staticmethod
    def _retirement(key: Path, record: dict[str, Any]) -> dict[str, Any]:
        return {
            "domain": key.parent.name,
            "selector": key.name,
            "state": "retired",
            "retired_at": _timestamp(record["retired_at"]),
        }

    def generate(self, uid: int, request_key: str, params: dict[str, Any], deadline: float) -> dict[str, Any]:
        self.sweep()
        domain = self._root / params["domain"]
        key = domain / params["selector"]
        request = _request_digest(uid, request_key)
        if os.path.lexists(key):
            self._directory(domain)
            record = self._record(key)
            if record["request"] == request and record["retired_at"] is None:
                return self._public(key, record)
            raise BrokerError(Reason.SELECTOR_ALREADY_EXISTS, retry="after_observe")
        existing = self._selectors(domain)
        # A damaged key refuses every change of its domain.
        for other in existing:
            self._record(other)
        if len(existing) >= MAX_SELECTORS_PER_DOMAIN:
            raise BrokerError(Reason.DOMAIN_HAS_THE_MAXIMUM_NUMBER_OF_SELECTORS, retry="after_observe")
        if sum(map(self._count, self._domains())) >= MAX_KEYS:
            raise BrokerError(Reason.INSTALLATION_HAS_THE_MAXIMUM_NUMBER_OF_KEYS, retry="after_observe")
        private = _openssl(
            self._config,
            ("genpkey", "-quiet", "-algorithm", "RSA", "-pkeyopt", f"rsa_keygen_bits:{_KEY_BITS}"),
            b"",
            deadline,
        )
        public = _openssl(self._config, ("pkey", "-pubout", "-outform", "DER"), private, deadline)
        record = {
            "public_key": base64.b64encode(public).decode(),
            "request": request,
            "retired_at": None,
            "waited": 0,
        }
        self._store(key, private, record)
        return self._public(key, record)

    def _store(self, key: Path, private: bytes, record: dict[str, Any]) -> None:
        """Publish key and record with one rename, which cannot replace an existing key."""
        domain = key.parent
        if not os.path.lexists(domain):
            self._add_domain(domain)
        # Also for an existing domain: the run that renamed it may have died before this.
        fsync_dir(self._root)
        self._directory(domain)
        temporary = domain / f".tmp-{key.name}"
        if os.path.lexists(temporary):
            shutil.rmtree(temporary)
        try:
            make_dir(temporary, 0o750, self._config.dkim_gid)
            write_new(temporary / _PRIVATE, private, 0o640, self._config.dkim_gid)
            write_new(temporary / _RECORD, json.dumps(record).encode(), 0o600)
            fsync_dir(temporary)
            temporary.rename(key)
        except Exception:
            shutil.rmtree(temporary, ignore_errors=True)
            raise
        fsync_dir(domain)

    def _add_domain(self, domain: Path) -> None:
        """A domain appears under its name only with its final owner and mode."""
        temporary = self._root / f"{_NEW_DOMAIN}{domain.name}"
        if os.path.lexists(temporary):
            temporary.rmdir()
        make_dir(temporary, 0o750, self._config.dkim_gid)
        fsync_dir(temporary)
        temporary.rename(domain)

    def retire(self, params: dict[str, Any]) -> dict[str, Any]:
        self.sweep()
        key = self._root / params["domain"] / params["selector"]
        if key not in self._selectors(key.parent):
            raise BrokerError(Reason.NO_SUCH_KEY, retry="after_observe")
        record = self._record(key)
        if record["retired_at"] is None:
            if (params["domain"], params["selector"]) in self._generations.signing():
                raise BrokerError(Reason.KEY_IS_REFERENCED_BY_THE_ACTIVE_GENERATION, retry="after_observe")
            now = int(_now())
            record.update(retired_at=now, waited=0)
            write_atomic(key / _RECORD, json.dumps(record).encode())
            self._counted[key] = _monotonic()
        return self._retirement(key, record)

    def recover(self, operation: str, uid: int, request_key: str, params: dict[str, Any]) -> dict[str, Any] | None:
        """The result of an interrupted change if the key shows it was completed, else None."""
        key = self._root / params["domain"] / params["selector"]
        if key not in self._selectors(key.parent):
            return None
        record = self._record(key)
        # An earlier fsync may be missing, so the observed state is made durable before it is reported.
        fsync_dir(self._root)
        fsync_dir(key.parent)
        fsync_dir(key)
        if operation == "dkim.retire":
            return None if record["retired_at"] is None else self._retirement(key, record)
        return self._public(key, record) if record["request"] == _request_digest(uid, request_key) else None

    def validate_signing(self, entries: list[dict]) -> None:
        for entry in entries:
            try:
                record = self._record(self._root / entry["domain"] / entry["selector"])
            except (OSError, BrokerError) as error:
                raise BrokerError(Reason.SIGNING_KEY_IS_NOT_AVAILABLE) from error
            if record["retired_at"] is not None:
                raise BrokerError(Reason.SIGNING_KEY_IS_NOT_AVAILABLE)

    def sweep(self) -> None:
        """Remove leftovers and delete keys whose retention has passed; doubt keeps a key."""
        now = int(_now())
        for path in self._root.iterdir():
            if _new_domain(path.name) and stat.S_ISDIR(path.lstat().st_mode):
                with contextlib.suppress(OSError):
                    path.rmdir()
        expired: list[Path] = []
        for domain in self._domains():
            try:
                self._directory(domain)
                for leftover in domain.iterdir():
                    if _leftover(leftover.name):
                        shutil.rmtree(leftover)
                for key in self._selectors(domain):
                    record = self._record(key)
                    if record["retired_at"] is not None and self._expired(key, record, now):
                        expired.append(key)
            except (BrokerError, OSError) as error:
                log.warning("event=dkim_domain_skipped type=%s", type(error).__name__)
        if not expired:
            return
        try:
            referenced = self._generations.signing()
        except BrokerError:
            log.warning("event=dkim_deletion_postponed")
            return
        for key in expired:
            if (key.parent.name, key.name) not in referenced:
                self._delete(key)

    def _expired(self, key: Path, record: dict[str, Any], now: int) -> bool:
        """Retention counts running time only, so neither downtime nor a clock jump shortens it."""
        moment = _monotonic()
        elapsed = int(moment - self._counted.setdefault(key, moment))
        if elapsed >= _MIN_CREDIT_SECONDS:
            record["waited"] += elapsed
            write_atomic(key / _RECORD, json.dumps(record).encode())
            self._counted[key] = moment
        return record["waited"] >= RETENTION_SECONDS and now - record["retired_at"] >= RETENTION_SECONDS

    def _delete(self, key: Path) -> None:
        doomed = key.parent / f".deleted-{key.name}"
        key.rename(doomed)
        fsync_dir(key.parent)
        self._counted.pop(key, None)
        shutil.rmtree(doomed)
        with contextlib.suppress(OSError):  # other keys of the domain keep the directory
            key.parent.rmdir()
            fsync_dir(self._root)
        log.info("event=dkim_key_deleted")

    def _entries(self, domain: Path) -> list[dict[str, Any]]:
        entries = []
        for key in self._selectors(domain):
            # A key deleted while reading is simply gone.
            with contextlib.suppress(FileNotFoundError):
                record = self._record(key)
                retired = record["retired_at"]
                state = {"state": "active", "retired_at": None}
                if retired is not None:
                    state = {"state": "retired", "retired_at": _timestamp(retired)}
                entries.append(self._public(key, record) | state)
        return entries

    def observe(self, after: str | None) -> dict[str, Any]:
        """Keys of whole domains in name order; `next` continues after a domain.

        `unreadable` names damaged domains; each takes a domain's room of the PAGE_KEYS in a reply.
        """
        keys: list[dict[str, Any]] = []
        unreadable: list[str] = []
        last = None
        try:
            domains = self._domains()
        except OSError as exc:
            raise _unsafe() from exc
        for domain in domains:
            if after is not None and domain.name <= after:
                continue
            try:
                entries = self._entries(domain)
                size = len(entries)
            except BrokerError, OSError:
                entries, size = None, MAX_SELECTORS_PER_DOMAIN
            if len(keys) + len(unreadable) * MAX_SELECTORS_PER_DOMAIN + size > PAGE_KEYS:
                return {"keys": keys, "unreadable": unreadable, "next": last}
            if entries is None:
                unreadable.append(domain.name)
            else:
                keys += entries
            last = domain.name
        return {"keys": keys, "unreadable": unreadable, "next": None}
