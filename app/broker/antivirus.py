#!/usr/bin/env python3
#
# app/broker/antivirus.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""antivirus.configure, antivirus.update and antivirus.observe: typed settings, fixed words back."""

import json
import math
import os
import socket
import time
import xmlrpc.client
from datetime import datetime
from pathlib import Path
from typing import Any

from .config import Config
from .errors import BrokerError, Reason, Status
from .fsutil import UnsafePathError, make_dir, read_descriptor, write_atomic, write_new
from .generations import MAX_STEP
from .protocol import Operation
from .services import Services

UPDATE_SPACING_SECONDS = 900
_DEFAULTS: dict[str, Any] = {"revision": 0, "checks_per_day": 12, "mirror": None, "proxy": None}
_DATABASES = ("main", "daily", "bytecode")
_HEADER_FIELDS = 9
_ERRORS = frozenset(
    ("dns", "unreachable", "mirror_refused", "rate_limited", "not_found", "invalid_database", "disk", "internal")
)
_TIMES = ("last_check_at", "last_success_at", "next_check_at", "cooldown_until")


def render(settings: dict[str, Any]) -> bytes:
    lines = [
        "# Rendered by the broker from the stored settings.",
        "DatabaseDirectory /var/lib/jfm/clamav",
        "Foreground yes",
        "NotifyClamd /etc/jfm/clamav/clamd.conf",
        # Testing loads a second engine beside clamd; the signature check of a download stays.
        "TestDatabases no",
        f"Checks {settings['checks_per_day']}",
        f"PrivateMirror {settings['mirror']}" if settings["mirror"] else "DatabaseMirror database.clamav.net",
    ]
    if proxy := settings["proxy"]:
        lines += [f"HTTPProxyServer {proxy['host']}", f"HTTPProxyPort {proxy['port']}"]
    return ("\n".join(lines) + "\n").encode()


def database_header(data: bytes) -> dict[str, Any] | None:
    """Version and build time from the first 512 bytes of a CVD or CLD file."""
    fields = data.split(b":")
    if len(fields) < _HEADER_FIELDS or fields[0] != b"ClamAV-VDB" or not fields[2].isdigit():
        return None
    try:
        built = datetime.strptime(fields[1].decode("ascii"), "%d %b %Y %H-%M %z")
    except ValueError:
        return None
    return {"version": int(fields[2]), "built_at": int(built.timestamp())}


def usable_memory(meminfo: Path = Path("/proc/meminfo"), limit: Path = Path("/sys/fs/cgroup/memory.max")) -> int:
    """The smaller of the host memory and the container limit, in bytes."""
    total = next(
        int(line.split()[1]) * 1024 for line in meminfo.read_text().splitlines() if line.startswith("MemTotal:")
    )
    try:
        value = limit.read_text().strip()
    except FileNotFoundError:
        return total
    return total if value == "max" else min(total, int(value))


class Antivirus:
    def __init__(self, config: Config, services: Services) -> None:
        self._config = config
        self._services = services
        self._state = config.state_dir / "antivirus.json"

    def _settings(self) -> dict[str, Any]:
        try:
            return _DEFAULTS | json.loads(self._state.read_bytes())
        except FileNotFoundError:
            return dict(_DEFAULTS)

    def _require(self) -> None:
        if self._config.scanner_dir is None:
            raise BrokerError(Reason.SERVICE_IS_NOT_AVAILABLE_IN_THIS_IMAGE)

    def prepare(self) -> None:
        """Render the stored settings before the recorded services start."""
        if self._config.scanner_dir is None:
            return
        make_dir(self._config.scanner_dir, 0o750, self._config.clamav_gid)
        self._write(self._settings())
        # A broker killed between saving and restarting leaves an updater with the old settings.
        self._restart_updater_quietly(restart=True)

    def _write(self, settings: dict[str, Any]) -> None:
        path = self._config.scanner_dir / "freshclam.conf"
        temporary = path.with_name(f".{path.name}.tmp")
        temporary.unlink(missing_ok=True)
        write_new(temporary, render(settings), 0o640, self._config.clamav_gid)
        temporary.replace(path)

    def configure(self, params: dict[str, Any]) -> dict[str, Any]:
        self._require()
        previous = self._settings()
        revision = params["revision"]
        if revision <= previous["revision"]:
            raise BrokerError(Reason.REVISION_IS_NOT_NEWER_THAN_RECORDED, retry="after_observe")
        if revision - previous["revision"] > MAX_STEP:
            raise BrokerError(Reason.NUMBER_IS_TOO_FAR_ABOVE_THE_CURRENT_VALUE)
        settings = previous | {"mirror": None, "proxy": None} | params
        unchanged = render(settings) == render(previous)
        # Stored first: a kill then leaves what the next start renders and runs.
        write_atomic(self._state, json.dumps(settings).encode())
        self._write(settings)
        try:
            if not unchanged:
                self._restart_updater()
        except (OSError, xmlrpc.client.Error) as error:
            write_atomic(self._state, json.dumps(previous).encode())
            self._write(previous)
            self._restart_updater_quietly()
            raise BrokerError(
                Reason.SUPERVISOR_DID_NOT_APPLY_THE_STATE, status=Status.FAILED, retry="after_observe"
            ) from error
        return self._public(settings)

    def _restart_updater(self) -> None:
        if self._services.process_state("freshclam") not in {"RUNNING", "STARTING", "BACKOFF"}:
            return
        self._services.control("stopProcess", "freshclam", True)
        self._services.control("startProcess", "freshclam", True)

    def _restart_updater_quietly(self, *, restart: bool = False) -> None:
        try:
            if restart:
                self._restart_updater()
                return
            self._services.control("startProcess", "freshclam", False)
        except OSError, xmlrpc.client.Error:
            return

    def update(self) -> dict[str, Any]:
        """Ask the running updater for one check; never around its cool-down."""
        self._require()
        if self._services.observe("clamav")["desired"] != "enabled":
            raise BrokerError(Reason.ANTIVIRUS_IS_NOT_ENABLED)
        status, settings, now = self._status(), self._settings(), time.time()
        if status["checking"]:
            raise BrokerError(Reason.AN_UPDATE_IS_ALREADY_RUNNING, retry="after_observe")
        if status["cooldown_until"] and status["cooldown_until"] > now:
            raise BrokerError(Reason.MIRROR_COOL_DOWN_IS_ACTIVE, retry="after_observe")
        if now - settings.get("update_requested_at", 0) < UPDATE_SPACING_SECONDS:
            raise BrokerError(Reason.AN_UPDATE_WAS_REQUESTED_RECENTLY, retry="after_observe")
        try:
            self._services.control("signalProcess", "freshclam", "USR1")
        except (OSError, xmlrpc.client.Error) as error:
            raise BrokerError(
                Reason.SUPERVISOR_DID_NOT_APPLY_THE_STATE, status=Status.FAILED, retry="after_observe"
            ) from error
        write_atomic(self._state, json.dumps(settings | {"update_requested_at": now}).encode())
        return {"requested_at": int(now)}

    def apply(self, operation: Operation, params: dict[str, Any]) -> dict[str, Any]:
        return self.configure(params) if operation == Operation.ANTIVIRUS_CONFIGURE else self.update()

    def observe(self) -> dict[str, Any]:
        self._require()
        return {
            **self._public(self._settings()),
            **self._status(),
            "databases": {name: self._database(name) for name in _DATABASES},
            "loaded_daily": self._loaded(),
            "usable_memory_bytes": usable_memory(),
        }

    @staticmethod
    def _public(settings: dict[str, Any]) -> dict[str, Any]:
        return {name: settings[name] for name in _DEFAULTS}

    def _read(self, name: str, limit: int, *, head: bool = False) -> bytes | None:
        """Read a file the clamav user owns, without following a link it could have placed."""
        try:
            descriptor = os.open(self._config.database_dir / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except OSError:
            return None
        try:
            if head:
                return os.pread(descriptor, limit, 0)
            return read_descriptor(descriptor, self._config.clamav_uid, limit)
        except OSError, UnsafePathError:
            return None
        finally:
            os.close(descriptor)

    def _status(self) -> dict[str, Any]:
        """Only known fields with known types leave the broker."""
        try:
            raw = json.loads(self._read("jfm-status.json", 4096) or b"{}")
        except ValueError:
            raw = {}
        if not isinstance(raw, dict):
            raw = {}
        times = {
            name: int(raw[name]) if type(raw.get(name)) in (int, float) and math.isfinite(raw[name]) else None
            for name in _TIMES
        }
        error = raw.get("error")
        return {
            "checking": raw.get("checking") is True,
            "error": error if isinstance(error, str) and error in _ERRORS else None,
            **times,
        }

    def _database(self, name: str) -> dict[str, Any] | None:
        for suffix in ("cld", "cvd"):
            if (data := self._read(f"{name}.{suffix}", 512, head=True)) and (header := database_header(data)):
                return header
        return None

    def _loaded(self) -> int | None:
        """The daily version clamd answers with, so loading is observed and not assumed."""
        path = self._config.service_readiness_sockets.get("clamav")
        if path is None:
            return None
        try:
            with socket.socket(socket.AF_UNIX) as connection:
                connection.settimeout(1)
                connection.connect(str(path))
                connection.sendall(b"zVERSION\0")
                parts = connection.recv(256).split(b"/")
        except OSError:
            return None
        return int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else None
