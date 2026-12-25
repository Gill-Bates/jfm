#!/usr/bin/env python3
#
# app/broker/freshclam_agent.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Runs `freshclam -d` as user clamav, records what it reports and wakes it for retries and requests."""

import json
import logging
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
        self.failures = 0
        self.retry_at: float | None = None
        self.next_at: float | None = None
        self.last_check_at = previous.get("last_check_at")
        self.last_success_at = previous.get("last_success_at")
        self.cooldown_until = previous.get("cooldown_until")
        self.error = previous.get("error")
        self._seen: str | None = None
        self._failed = False

    def line(self, text: str) -> bool:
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
                # A missing .cld precedes every .cvd download, so any other cause outranks it.
                if self._seen in (None, "not_found") or word in ("mirror_refused", "rate_limited"):
                    self._seen = word
                break
        if "Update failed" in text:
            self._failed = True
        return False

    def finish(self, now: float, *, interrupted: bool = False) -> None:
        self._failed |= interrupted
        self.checking, self.last_check_at = False, now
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
        return not self.checking and not self.cooling(now)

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


def sleeping(pid: int, proc: Path = Path("/proc")) -> bool:
    """freshclam catches SIGUSR1 only while it waits for the next check; at any other time the signal kills it."""
    try:
        caught = re.search(r"^SigCgt:\s*([0-9a-f]+)$", (proc / str(pid) / "status").read_text(), re.MULTILINE)
    except OSError:
        return False
    return bool(caught and int(caught[1], 16) & 1 << (signal.SIGUSR1 - 1))


def close_child(child: subprocess.Popen[bytes]) -> None:
    """Reap the owned daemon and preserve any active error if cleanup also fails."""
    active_error = sys.exception()
    try:
        try:
            if child.poll() is None:
                child.terminate()
            try:
                child.wait(timeout=10)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=5)
        finally:
            child.stdout.close()
    except OSError, subprocess.SubprocessError:
        if active_error is None:
            raise
        logging.getLogger("jfm-freshclam").warning("event=freshclam_child_cleanup_failed")


class Agent:
    def __init__(self) -> None:
        self.stopping = False
        self.requested = False
        self._write_failures = 0
        self._write_again: float | None = None

    def record(self, tracker: Tracker) -> None:
        """A status that cannot be written is tried again; ending here would contact the mirror on every restart."""
        try:
            write_status(tracker)
        except OSError:
            logging.getLogger("jfm-freshclam").warning("event=freshclam_status_not_written")
            self._write_again = time.monotonic() + min(2**self._write_failures, 60)
            self._write_failures = min(self._write_failures + 1, 6)
        else:
            self._write_again, self._write_failures = None, 0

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
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(child.stdout, selectors.EVENT_READ)
                signalled = 0.0
                while not self.stopping:
                    busy = selector.select(timeout=0.5)
                    if busy:
                        chunk = os.read(child.stdout.fileno(), 4096)
                        if not chunk:
                            if pending:
                                tracker.line(pending.decode(errors="replace"))
                            if tracker.checking:
                                tracker.finish(time.time(), interrupted=True)
                                self.record(tracker)
                            break
                        sys.stdout.buffer.write(chunk)
                        sys.stdout.buffer.flush()
                        *lines, pending = (pending + chunk).split(b"\n")
                        changed = [tracker.line(line.decode(errors="replace")) for line in lines]
                        if any(changed):
                            self.record(tracker)
                    elif tracker.checking and time.monotonic() - signalled > 1 and sleeping(child.pid):
                        # Quiet output and the handler back in place: the check has ended.
                        tracker.finish(time.time())
                        self.record(tracker)
                    if self._write_again is not None and time.monotonic() >= self._write_again:
                        self.record(tracker)
                    if self._wake(child, tracker):
                        signalled = time.monotonic()
        finally:
            close_child(child)

    def _wake(self, child: subprocess.Popen[bytes], tracker: Tracker) -> bool:
        now = time.time()
        due = tracker.retry_at is not None and now >= tracker.retry_at
        if (due or self.requested) and tracker.may_wake(now) and not self.stopping and sleeping(child.pid):
            tracker.retry_at, tracker.checking = None, True
            self.record(tracker)
            child.send_signal(signal.SIGUSR1)
            self.requested = False
            return True
        return False


def main() -> None:
    agent = Agent()
    signal.signal(signal.SIGTERM, agent.stop)
    signal.signal(signal.SIGINT, agent.stop)
    signal.signal(signal.SIGUSR1, agent.request)
    exits = 0
    while not agent.stopping:
        tracker = Tracker(_interval(), _previous())
        succeeded = tracker.last_success_at
        agent.run_once(tracker)
        if tracker.last_success_at != succeeded:
            exits = 0
        if agent.stopping:
            return
        tracker.checking = False
        tracker.error = tracker.error or "internal"
        agent.record(tracker)
        # A freshclam that ends by itself (403 ends the daemon) must not turn into a restart loop.
        until = time.monotonic() + min(60 * 2**exits, 3600) * secrets.SystemRandom().uniform(0.8, 1.2)
        exits = min(exits + 1, 6)
        while not agent.stopping and time.monotonic() < until:
            time.sleep(0.5)


if __name__ == "__main__":
    main()
