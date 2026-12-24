#
# app/broker/freshclam_agent.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Runs `freshclam -d` as user clamav, records what it reports and wakes it for retries and requests."""

import json
import os
import re
import secrets
import selectors
import signal
import subprocess  # fixed argument vector, no shell
import sys
import time
from datetime import datetime
from pathlib import Path

CONFIG = Path("/var/lib/jfm/scanner/freshclam.conf")
STATUS = Path("/var/lib/jfm/clamav/jfm-status.json")
# freshclam installs its wake-up handler after the line that ends a check; earlier the signal kills it.
SETTLE_SECONDS = 2.0
_UNREACHABLE = ("dns", "unreachable")
_ERRORS = (
    ("dns", re.compile(r"resolve host|Could not resolve", re.IGNORECASE)),
    ("unreachable", re.compile(r"connect|timed out|Download failed|SSL", re.IGNORECASE)),
    ("mirror_refused", re.compile(r"error code 403|received 403")),
    ("rate_limited", re.compile(r"error code 429|received 429")),
    ("not_found", re.compile(r"not found|\b404\b")),
    ("invalid_database", re.compile(r"verif|corrupt|broken|not a CVD|invalid CVD", re.IGNORECASE)),
    ("disk", re.compile(r"No space left|Can't write|Permission denied")),
)
_COOL_DOWN = re.compile(r"cool-down until after: (\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)")


class Tracker:
    """The state of the checks, derived from freshclam's lines; no engine text is kept."""

    def __init__(self, interval: float, previous: dict[str, object], jitter=None) -> None:
        self.interval = interval
        self._jitter = jitter or secrets.SystemRandom().uniform
        self.checking = True
        self.idle_since = 0.0
        self.failures = 0
        self.retry_at: float | None = None
        self.next_at: float | None = None
        self.last_check_at = previous.get("last_check_at")
        self.last_success_at = previous.get("last_success_at")
        self.cooldown_until = previous.get("cooldown_until")
        self.error = previous.get("error")
        self._seen: str | None = None
        self._failed = False

    def line(self, text: str, now: float) -> bool:
        """Take one output line; True if the recorded state changed."""
        if "update process started" in text:
            self.checking, self._seen, self._failed = True, None, False
            return True
        if match := _COOL_DOWN.search(text):
            moment = datetime.strptime(match[1], "%Y-%m-%d %H:%M:%S").astimezone()
            self.cooldown_until = moment.timestamp()
            self._seen = self._seen or (str(self.error) if self.error else "rate_limited")
        for word, pattern in _ERRORS:
            if pattern.search(text):
                # The refusal of the mirror outranks what only led up to it.
                if self._seen is None or word in ("mirror_refused", "rate_limited"):
                    self._seen = word
                break
        if "Update failed" in text:
            self._failed = True
        if text.startswith("-----") and self.checking:
            self._finish(now)
            return True
        return False

    def _finish(self, now: float) -> None:
        self.checking, self.idle_since, self.last_check_at = False, now, now
        self.next_at, self.retry_at = now + self.interval, None
        cooling = self.cooling(now)
        if not (self._failed or cooling or self._seen in ("mirror_refused", "rate_limited")):
            self.last_success_at, self.error, self.failures, self.cooldown_until = now, None, 0, None
            return
        self.error = self._seen or "internal"
        self.failures += 1
        if not cooling:
            base = 300 if self.error in _UNREACHABLE else 3600
            delay = base * 2 ** min(self.failures - 1, 10) * self._jitter(0.8, 1.2)
            if delay < self.interval:
                self.retry_at = now + delay

    def cooling(self, now: float) -> bool:
        return isinstance(self.cooldown_until, float | int) and self.cooldown_until > now

    def may_wake(self, now: float) -> bool:
        return not self.checking and now - self.idle_since >= SETTLE_SECONDS and not self.cooling(now)

    def status(self) -> dict[str, object]:
        upcoming = [moment for moment in (self.retry_at, self.next_at) if moment is not None]
        return {
            "checking": self.checking,
            "last_check_at": self.last_check_at,
            "last_success_at": self.last_success_at,
            "next_check_at": min(upcoming) if upcoming else None,
            "cooldown_until": self.cooldown_until,
            "error": self.error,
        }


def write_status(tracker: Tracker, path: Path = STATUS) -> None:
    temporary = path.with_name(f".{path.name}.tmp")
    temporary.write_text(json.dumps(tracker.status()))
    temporary.chmod(0o640)
    temporary.replace(path)


def _previous(path: Path = STATUS) -> dict[str, object]:
    try:
        value = json.loads(path.read_bytes())
    except OSError, ValueError:
        return {}
    return value if isinstance(value, dict) else {}


def _interval() -> float:
    match = re.search(r"^Checks (\d+)$", CONFIG.read_text(), re.MULTILINE)
    return 86400 / (int(match[1]) if match else 12)


class Agent:
    def __init__(self) -> None:
        self.stopping = False
        self.requested = False

    def stop(self, *_: object) -> None:
        self.stopping = True

    def request(self, *_: object) -> None:
        self.requested = True

    def run_once(self, tracker: Tracker) -> None:
        # Line buffering: freshclam's lines are needed when they happen, not when a pipe buffer fills.
        child = subprocess.Popen(
            [
                "/usr/bin/stdbuf",
                "-oL",
                "-eL",
                "/usr/local/bin/freshclam",
                "-d",
                "--foreground",
                "--config-file=/var/lib/jfm/scanner/freshclam.conf",
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        pending = b""
        with selectors.DefaultSelector() as selector:
            selector.register(child.stdout, selectors.EVENT_READ)
            while True:
                if self.stopping:
                    child.terminate()
                if selector.select(timeout=0.5):
                    chunk = os.read(child.stdout.fileno(), 4096)
                    if not chunk:
                        break
                    sys.stdout.buffer.write(chunk)
                    sys.stdout.buffer.flush()
                    *lines, pending = (pending + chunk).split(b"\n")
                    changed = [tracker.line(line.decode(errors="replace"), time.time()) for line in lines]
                    if any(changed):
                        write_status(tracker)
                self._wake(child, tracker)
        child.wait()

    def _wake(self, child: subprocess.Popen[bytes], tracker: Tracker) -> None:
        now = time.time()
        due = tracker.retry_at is not None and now >= tracker.retry_at
        requested, self.requested = self.requested, False
        if (due or requested) and tracker.may_wake(now) and not self.stopping:
            tracker.retry_at, tracker.checking = None, True
            write_status(tracker)
            child.send_signal(signal.SIGUSR1)


def main() -> None:
    agent = Agent()
    signal.signal(signal.SIGTERM, agent.stop)
    signal.signal(signal.SIGINT, agent.stop)
    signal.signal(signal.SIGUSR1, agent.request)
    exits = 0
    while not agent.stopping:
        tracker = Tracker(_interval(), _previous())
        agent.run_once(tracker)
        if agent.stopping:
            return
        tracker.checking = False
        tracker.error = tracker.error or "internal"
        write_status(tracker)
        # A freshclam that ends by itself (403 ends the daemon) must not turn into a restart loop.
        until = time.monotonic() + min(60 * 2**exits, 3600) * secrets.SystemRandom().uniform(0.8, 1.2)
        exits = min(exits + 1, 6)
        while not agent.stopping and time.monotonic() < until:
            time.sleep(0.5)


if __name__ == "__main__":
    main()
