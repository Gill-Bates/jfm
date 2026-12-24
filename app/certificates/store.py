#!/usr/bin/env python3
#
# app/certificates/store.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""The worker's persistent files, readable by its own user only."""

import json
import os
from pathlib import Path
from typing import Any

ROOT = Path("/var/lib/jfm/cert")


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
        with os.fdopen(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(self._root / name)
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

    def _sync(self) -> None:
        descriptor = os.open(self._root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
