#!/usr/bin/env python3
#
# app/certificates/store.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""The worker's persistent files, readable by its own user only."""

import hashlib
import json
import logging
import os
import stat
import sys
from pathlib import Path
from typing import Any

ROOT = Path("/var/lib/jfm/cert")
ORDER_RETENTION_SECONDS = 7 * 86400
log = logging.getLogger("jfm_cert")


class DamagedFileError(RuntimeError):
    """A file that orders depend on cannot be read; the message is its name."""


class Store:
    def __init__(self, root: Path = ROOT) -> None:
        self._root = root

    def read(self, name: str) -> bytes | None:
        try:
            return (self._root / name).read_bytes()
        except FileNotFoundError:
            return None

    def write(self, name: str, data: bytes) -> None:
        """Replace atomically and durably."""
        temporary = self._root / f".{name}.tmp"
        temporary.unlink(missing_ok=True)
        try:
            with os.fdopen(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            temporary.replace(self._root / name)
        finally:
            active_error = sys.exception()
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                if active_error is None:
                    raise
                log.warning("event=certificate_temporary_file_not_removed")
        self._sync()

    def load(self, name: str) -> dict[str, Any]:
        data = self.read(name)
        try:
            record = json.loads(data) if data else {}
        except ValueError:
            record = None
        if not isinstance(record, dict):
            # Ordering without the recorded backoff could exhaust the CA's limits.
            raise DamagedFileError(name)
        return record

    def save(self, name: str, record: dict[str, Any]) -> None:
        self.write(name, json.dumps(record).encode())

    def delete(self, name: str) -> None:
        (self._root / name).unlink(missing_ok=True)
        self._sync()

    def expire_orders(self, now: float) -> None:
        """Discard abandoned order keys without following links or touching account keys."""
        with os.scandir(self._root) as entries:
            for entry in entries:
                if not entry.name.startswith("order-") or not entry.name.endswith(".json"):
                    continue
                info = entry.stat(follow_symlinks=False)
                if stat.S_ISREG(info.st_mode) and info.st_mtime < now - ORDER_RETENTION_SECONDS:
                    self.delete(entry.name)

    def _sync(self) -> None:
        descriptor = os.open(self._root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


class AcmeStore:
    """The ACME client's store for one directory, by its setup name."""

    def __init__(self, store: Store, directory: str) -> None:
        self._store = store
        self._account = f"account-{directory}.pem"

    def load_account_key(self, _url: str) -> bytes | None:
        return self._store.read(self._account)

    def save_account_key(self, _url: str, pem: bytes) -> None:
        self._store.write(self._account, pem)

    def load_order(self, url: str, names: tuple[str, ...]) -> bytes | None:
        return self._store.read(self._order(url, names))

    def save_order(self, url: str, names: tuple[str, ...], record: bytes) -> None:
        self._store.write(self._order(url, names), record)

    def delete_order(self, url: str, names: tuple[str, ...]) -> None:
        self._store.delete(self._order(url, names))

    @staticmethod
    def _order(url: str, names: tuple[str, ...]) -> str:
        return f"order-{hashlib.sha256(json.dumps([url, *names]).encode()).hexdigest()[:32]}.json"
