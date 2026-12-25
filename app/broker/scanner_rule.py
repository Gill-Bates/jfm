#!/usr/bin/env python3
#
# app/broker/scanner_rule.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""The antivirus rule Rspamd loads: placed, removed and proven by an EICAR probe."""

import json
import socket
import time
from collections.abc import Callable

from .config import Config
from .fsutil import fsync_dir, make_dir, write_new

_PROBE_TIMEOUT = 12.0
_POLL_SECONDS = 0.5
# Old workers of a graceful reload may still answer; one answer proves nothing.
_WITHOUT_RULE_IN_A_ROW = 3
# Split so that no scanner takes this source file for the test virus.
_EICAR = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR" + "-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
_PROBE = (
    "From: probe@localhost\r\nTo: probe@localhost\r\nSubject: scanner probe\r\nMIME-Version: 1.0\r\n"
    f"Content-Type: text/plain\r\n\r\n{_EICAR}\r\n"
).encode()


class ScannerRule:
    def __init__(self, config: Config, reload: Callable[[str], bool]) -> None:
        self._config = config
        self._reload = reload
        self._path = config.rule_dir / "antivirus.conf"
        # False after a start: a kill may have left a file Rspamd has not loaded.
        self._verified = False
        # True while Rspamd may still use a rule that was removed.
        self.stale = False

    @property
    def placed(self) -> bool:
        return self._path.is_file()

    @property
    def active(self) -> bool:
        return self.placed and self._verified

    def prepare(self) -> None:
        make_dir(self._config.rule_dir, 0o750, self._config.rule_gid)

    def place(self) -> None:
        temporary = self._path.with_name(".antivirus.conf.tmp")
        temporary.unlink(missing_ok=True)
        write_new(temporary, self._config.rule_source.read_bytes(), 0o640, self._config.rule_gid)
        temporary.replace(self._path)
        fsync_dir(self._path.parent)
        self.stale = False

    def activate(self, deadline: float) -> bool:
        """Place the rule, reload and wait until Rspamd finds the test virus. The file stays on failure."""
        self.place()
        self._verified = self._reload("rspamd") and self._await(True, deadline)
        return self._verified

    def remove(self) -> None:
        self._verified = False
        self._path.unlink(missing_ok=True)

    def deactivate(self, deadline: float) -> bool:
        """Remove the rule, reload and wait for consecutive probes without CLAM_ symbols."""
        self.remove()
        unloaded = self._reload("rspamd") and self._await(False, deadline)
        self.stale = not unloaded
        return unloaded

    def _await(self, wanted: bool, deadline: float) -> bool:
        seen = 0
        while time.monotonic() < deadline:
            symbols = self._probe()
            if symbols is not None:
                if wanted and {"CLAM_VIRUS", "CLAM_VIRUS_PART"} <= symbols.keys():
                    return True
                seen = 0 if any(name.startswith("CLAM_") for name in symbols) else seen + 1
                if not wanted and seen >= _WITHOUT_RULE_IN_A_ROW:
                    return True
            time.sleep(_POLL_SECONDS)
        return False

    def _probe(self) -> dict[str, object] | None:
        head = f"POST /checkv2 HTTP/1.0\r\nContent-Length: {len(_PROBE)}\r\n\r\n".encode()
        try:
            with socket.socket(socket.AF_UNIX) as connection:
                connection.settimeout(_PROBE_TIMEOUT)
                connection.connect(str(self._config.engine_endpoints["rspamd"]))
                connection.sendall(head + _PROBE)
                reply = bytearray()
                while chunk := connection.recv(65536):
                    reply += chunk
            symbols = json.loads(bytes(reply).partition(b"\r\n\r\n")[2])["symbols"]
        except OSError, ValueError, KeyError, TypeError:
            return None
        return symbols if isinstance(symbols, dict) else None
