#!/usr/bin/env python3
#
# app/auth_bridge/service.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""HTTPS on loopback in front of Dovecot's auth socket, because KumoMTA's Lua has no socket client."""

import base64
import contextlib
import hmac
import ipaddress
import json
import logging
import os
import socket
import ssl
import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from socketserver import TCPServer, ThreadingMixIn

LOG = logging.getLogger("jfm.auth_bridge")

OK, DENIED, UNAVAILABLE = "ok", "denied", "unavailable"
_IPV6 = 6
_MAX_REPLY_BYTES = 65536
_MAX_USER = 320
_MAX_PASSWORD = 1024
_MIN_CREDENTIAL = 32
_FIRST_PRINTABLE, _DELETE = 32, 127


@dataclass(frozen=True)
class Limits:
    """Bounds of the bridge. Waiting is cheap; Dovecot's auth-worker limit bounds the hashing."""

    waiting: int = 64
    waiting_per_source: int = 2
    waiting_per_site: int = 8
    source_failures: int = 10
    source_window: float = 600.0
    source_block: float = 900.0
    account_failures: int = 50
    account_window: float = 3600.0
    account_delay: float = 2.0
    tracked: int = 4096
    # Covers the delay and Dovecot's penalty of up to 15 s; the Lua client waits 22 s.
    deadline: float = 20.0
    connections: int = 128
    io_timeout: float = 5.0
    request_seconds: float = 30.0
    body_bytes: int = 16384


def site_of(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    """Return the IPv6 /48 one holder usually has; an IPv4 address stands alone."""
    if address.version == _IPV6:
        return str(ipaddress.ip_network((address, 48), strict=False))
    return str(address)


def source_of(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    """Return the unit that limits count: an IPv4 address or an IPv6 /64."""
    if address.version == _IPV6:
        return str(ipaddress.ip_network((address, 64), strict=False))
    return str(address)


class Guard:
    """Admission and failure counting with bounded memory; nothing is locked for good."""

    def __init__(self, limits: Limits, clock=time.monotonic) -> None:
        """Start with empty tables; a restart resets all counters."""
        self.limits = limits
        self._clock = clock
        self._lock = threading.Lock()
        self._waiting: dict[str, int] = {}
        self._sites: dict[str, int] = {}
        self._held: dict[str, str] = {}
        self._sources: OrderedDict[str, deque[float]] = OrderedDict()
        self._blocked: OrderedDict[str, float] = OrderedDict()
        self._accounts: OrderedDict[str, deque[float]] = OrderedDict()

    def _trim(self, table: OrderedDict) -> None:
        while len(table) > self.limits.tracked:
            table.popitem(last=False)

    def _record(self, table: OrderedDict, key: str, window: float, keep: int) -> int:
        now = self._clock()
        times = table.setdefault(key, deque(maxlen=keep))
        table.move_to_end(key)
        while times and times[0] <= now - window:
            times.popleft()
        times.append(now)
        self._trim(table)
        return len(times)

    def sizes(self) -> tuple[int, int, int]:
        """Return the number of tracked sources, blocked sources and mailboxes."""
        with self._lock:
            return len(self._sources), len(self._blocked), len(self._accounts)

    def enter(self, source: str, site: str | None = None) -> bool:
        """Take one waiting place, unless the source is blocked or a bound is reached."""
        limits, site = self.limits, site or source
        with self._lock:
            now = self._clock()
            if self._blocked.get(source, 0.0) > now:
                return False
            here, total = self._waiting.get(source, 0), sum(self._waiting.values())
            if total >= limits.waiting or here >= limits.waiting_per_source:
                return False
            if self._sites.get(site, 0) >= limits.waiting_per_site:
                return False
            # The last quarter is for a first check of a source that has not failed lately.
            failed = any(at > now - limits.source_window for at in self._sources.get(source, ()))
            if total >= limits.waiting - limits.waiting // 4 and (failed or here):
                return False
            self._waiting[source], self._held[source] = here + 1, site
            self._sites[site] = self._sites.get(site, 0) + 1
            return True

    def leave(self, source: str) -> None:
        """Give the waiting place back."""
        with self._lock:
            site = self._held[source]
            self._waiting[source] -= 1
            self._sites[site] -= 1
            if not self._waiting[source]:
                del self._waiting[source], self._held[source]
            if not self._sites[site]:
                del self._sites[site]

    def delay(self, account: str) -> float:
        """Return how long a check for this mailbox has to wait."""
        with self._lock:
            times = self._accounts.get(account, ())
            recent = sum(1 for at in times if at > self._clock() - self.limits.account_window)
        return self.limits.account_delay if recent >= self.limits.account_failures else 0.0

    def failed(self, source: str, account: str | None = None) -> None:
        """Count one denied check for its source and, when it names one, its mailbox."""
        limits = self.limits
        with self._lock:
            if (
                self._record(self._sources, source, limits.source_window, limits.source_failures)
                >= limits.source_failures
            ):
                self._blocked[source] = self._clock() + limits.source_block
                self._blocked.move_to_end(source)
                self._sources.pop(source, None)
                self._trim(self._blocked)
                LOG.warning("source %s blocked after repeated failed sign-ins", source)
            if account is None:
                return
            count = self._record(self._accounts, account, limits.account_window, limits.account_failures + 1)
            if count == limits.account_failures:
                LOG.warning("one mailbox reached its failed sign-in limit; further checks are delayed")


def ask_dovecot(path: str, user: str, password: str, address: str, deadline: float) -> str:
    """Check one credential on a new auth connection, so that a reload takes effect at once."""
    end = time.monotonic() + deadline
    response = base64.b64encode(f"\0{user}\0{password}".encode()).decode("ascii")
    with socket.socket(socket.AF_UNIX) as connection:
        buffer = b""

        def line() -> list[str]:
            nonlocal buffer
            while b"\n" not in buffer:
                remaining = end - time.monotonic()
                if remaining <= 0 or len(buffer) > _MAX_REPLY_BYTES:
                    raise TimeoutError
                connection.settimeout(remaining)
                chunk = connection.recv(4096)
                if not chunk:
                    raise ConnectionError
                buffer += chunk
            first, _, buffer = buffer.partition(b"\n")
            return first.decode("utf-8", "replace").split("\t")

        connection.settimeout(deadline)
        connection.connect(path)
        connection.sendall(f"VERSION\t1\t2\nCPID\t{os.getpid()}\n".encode("ascii"))
        while line()[0] != "DONE":
            pass
        request = f"AUTH\t1\tPLAIN\tservice=smtp\trip={address}\tsecured\tresp={response}\n"
        connection.sendall(request.encode("ascii"))
        answer = line()
    if answer[:2] == ["OK", "1"]:
        return OK
    if answer[:2] == ["FAIL", "1"] and not {"temp_fail", "code=temp_fail"} & set(answer[2:]):
        return DENIED
    return UNAVAILABLE


def parse_request(body: bytes):
    """Return (address, user, password, usable); None without a peer address. Unusable ones never reach Dovecot."""
    try:
        data = json.loads(body)
        rip = data["rip"]
        if not isinstance(rip, str) or "%" in rip:
            return None
        address = ipaddress.ip_address(rip)
    except ValueError, KeyError, TypeError, RecursionError:
        return None
    address = getattr(address, "ipv4_mapped", None) or address
    user, password, authz = data.get("user"), data.get("password"), data.get("authz", "")
    if not all(isinstance(value, str) for value in (user, password, authz)):
        return address, "", "", False
    try:
        user.encode()
        password.encode()
    except UnicodeError:
        return address, "", "", False
    usable = (
        0 < len(user) <= _MAX_USER
        and not any(ord(c) < _FIRST_PRINTABLE or ord(c) == _DELETE for c in user)
        and 0 < len(password) <= _MAX_PASSWORD
        and "\0" not in password
        # No identity may act for another one.
        and authz in ("", user)
    )
    return address, user, password, usable


class Checker:
    """Apply the limits, then ask Dovecot."""

    def __init__(self, auth_socket: str, limits: Limits, *, sleep=time.sleep, clock=time.monotonic) -> None:
        """Remember the auth socket path and create the counters."""
        self.auth_socket = auth_socket
        self.limits = limits
        self.guard = Guard(limits, clock)
        self._sleep = sleep

    def check(self, body: bytes) -> str:
        """Answer one request; every unclear outcome is UNAVAILABLE."""
        parsed = parse_request(body)
        if parsed is None:
            return DENIED
        address, user, password, usable = parsed
        source, account = source_of(address), user.lower()
        if not self.guard.enter(source, site_of(address)):
            return UNAVAILABLE
        try:
            if not usable:
                self.guard.failed(source)
                return DENIED
            end = time.monotonic() + self.limits.deadline
            self._sleep(self.guard.delay(account))
            result = ask_dovecot(self.auth_socket, user, password, str(address), max(end - time.monotonic(), 0.001))
            if result == DENIED:
                self.guard.failed(source, account)
        except OSError as error:
            LOG.warning("credential check unavailable: %s", type(error).__name__)
            return UNAVAILABLE
        else:
            return result
        finally:
            self.guard.leave(source)


class Handler(BaseHTTPRequestHandler):
    """One POST /check per connection."""

    def do_POST(self) -> None:
        """Answer only the holder of the credential."""
        server: Server = self.server
        given = self.headers.get("Authorization", "").encode("utf-8", "surrogateescape")
        length = self.headers.get("Content-Length", "")
        size = int(length) if length.isascii() and length.isdigit() else -1
        # Read a bounded body first: closing on unread data resets the connection and loses the answer.
        body = self.rfile.read(size) if 0 <= size <= server.checker.limits.body_bytes else None
        if not hmac.compare_digest(given, b"Bearer " + server.credential):
            self._answer(401, UNAVAILABLE)
        elif size > server.checker.limits.body_bytes:
            self._answer(413, UNAVAILABLE)
        elif self.path != "/check" or body is None:
            self._answer(400, UNAVAILABLE)
        else:
            self._answer(200, server.checker.check(body))

    def _answer(self, status: int, result: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(result)))
        self.end_headers()
        self.wfile.write(result.encode("ascii"))

    def log_message(self, *_args: object) -> None:
        """Keep request lines out of the log."""


class ShortCredentialError(ValueError):
    """The bridge credential file is truncated or empty."""


class Server(ThreadingMixIn, TCPServer):
    """TLS server with a bounded number of connections and a total time per connection."""

    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128

    def __init__(self, address, context: ssl.SSLContext, credential: bytes, checker: Checker) -> None:
        """Bind to the address; TLS starts in the connection's own thread."""
        if len(credential) < _MIN_CREDENTIAL:
            raise ShortCredentialError
        self.context, self.credential, self.checker = context, credential, checker
        self._slots = threading.BoundedSemaphore(checker.limits.connections)
        super().__init__(address, Handler)

    def process_request(self, request, client_address) -> None:
        """Close at once when all connection slots are taken."""
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address) -> None:
        """Run handshake and request under the deadlines, then free the slot."""
        limits = self.checker.limits
        watched = timer = None
        try:
            # shutdown() on a duplicate ends a trickling peer that the per-read timeout would never catch.
            watched = request.dup()
            timer = threading.Timer(limits.request_seconds, _abort, (watched,))
            timer.daemon = True
            timer.start()
            request.settimeout(limits.io_timeout)
            with self.context.wrap_socket(request, server_side=True) as secured:
                self.RequestHandlerClass(secured, client_address, self)
        except (OSError, RuntimeError) as error:
            LOG.debug("connection dropped: %s", type(error).__name__)
        finally:
            if timer:
                timer.cancel()
            if watched:
                watched.close()
            self.shutdown_request(request)
            self._slots.release()


def _abort(connection: socket.socket) -> None:
    with contextlib.suppress(OSError):
        connection.shutdown(socket.SHUT_RDWR)


def main() -> None:
    """Serve until Supervisord stops the process."""
    logging.basicConfig(level=logging.INFO, format="%(name)s %(levelname)s %(message)s")
    run = Path("/run/jfm/auth-bridge")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(run / "cert.pem", run / "key.pem")
    checker = Checker("/run/jfm/auth/client", Limits())
    with Server(("127.0.0.1", 8643), context, (run / "credential").read_bytes().strip(), checker) as server:
        server.serve_forever()
