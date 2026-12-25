#!/usr/bin/env python3
#
# app/broker/services.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""service.observe, service.set_state and engine.observe over the root-only supervisor socket."""

import json
import socket
import ssl
import struct
import time
import xmlrpc.client
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
from pathlib import Path
from typing import Any

from .config import Config
from .errors import BrokerError, Reason, Status
from .fsutil import write_atomic
from .generations import MAX_STEP
from .protocol import CORE_ENGINES
from .scanner_rule import ScannerRule

_TIMEOUT = 10.0
_POLL_SECONDS = 0.2
# The broker lock is held while polling; a longer start stays visible through service.observe.
_MAX_SETTLE_SECONDS = 5.0
# Longer than supervisor's default stopwaitsecs of 10, after which it kills.
_MAX_STOP_SECONDS = 15.0
_MAX_RULE_SECONDS = 20.0
_BAD_STATE_FAULTS = frozenset({60, 70})  # already started, not running
# One budget per engine; the engines are asked in parallel, so it also bounds the whole answer.
_PROBE_SECONDS = 1.0
# A process younger than this that does not answer yet is still starting.
_STARTUP_SECONDS = 30
# Their children answer the probe and keep doing so while the supervised master is suspended.
_FORKING_ENGINES = frozenset({"dovecot", "rspamd"})
_ANSWER_BYTES = 512
_DNS_HEADER_BYTES = 12
# DNS query for "localhost" A, which unbound answers itself.
_DNS_QUERY = struct.pack("!6H", 0x4A46, 0x0100, 1, 0, 0, 0) + b"\x09localhost\0" + struct.pack("!2H", 1, 1)


class _UnixConnection(HTTPConnection):
    def __init__(self, path: Path) -> None:
        super().__init__("localhost", timeout=_TIMEOUT)
        self._path = path

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(_TIMEOUT)
        self.sock.connect(str(self._path))


class _UnixTransport(xmlrpc.client.Transport):
    def __init__(self, path: Path) -> None:
        super().__init__()
        self._path = path

    def make_connection(self, host: object) -> HTTPConnection:
        del host
        return _UnixConnection(self._path)


def _remaining(deadline: float) -> float:
    return max(deadline - time.monotonic(), 0.001)


def _read(connection: socket.socket, deadline: float, request: bytes) -> bytes:
    """Send `request` and return the first line of the answer."""
    if request:
        connection.settimeout(_remaining(deadline))
        connection.sendall(request)
    answer = b""
    while b"\n" not in answer and len(answer) < _ANSWER_BYTES:
        connection.settimeout(_remaining(deadline))
        chunk = connection.recv(_ANSWER_BYTES)
        if not chunk:
            break
        answer += chunk
    return answer.partition(b"\n")[0]


def _connect(endpoint: Path | tuple[str, int], deadline: float) -> socket.socket:
    if isinstance(endpoint, tuple):
        return socket.create_connection(endpoint, timeout=_remaining(deadline))
    connection = socket.socket(socket.AF_UNIX)
    try:
        connection.settimeout(_remaining(deadline))
        connection.connect(str(endpoint))
    except OSError:
        connection.close()
        raise
    return connection


def _ask_kumod(endpoint: tuple[str, int], deadline: float) -> bool:
    # The listener's certificate is self-generated; nothing secret is sent and only the status line is read.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with _connect(endpoint, deadline) as plain:
        # The handshake inherits the socket timeout.
        plain.settimeout(_remaining(deadline))
        connection = context.wrap_socket(plain)
        with connection:
            request = b"GET /api/check-liveness/v1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            status = _read(connection, deadline, request).split()
            return len(status) > 1 and status[0].startswith(b"HTTP/") and status[1] in {b"200", b"401", b"403"}


def _ask_dovecot(endpoint: Path, deadline: float) -> bool:
    with _connect(endpoint, deadline) as connection:
        # The auth server speaks first; reading its handshake authenticates nobody and logs nothing.
        return _read(connection, deadline, b"").startswith(b"VERSION\t")


def _ask_rspamd(endpoint: Path, deadline: float) -> bool:
    with _connect(endpoint, deadline) as connection:
        request = b"GET /ping HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        status = _read(connection, deadline, request).split()
        return len(status) > 1 and status[1] == b"200"


def _ask_valkey(endpoint: Path, deadline: float) -> bool:
    # The default user is off, so refusing the unauthenticated PING is the expected answer.
    with _connect(endpoint, deadline) as connection:
        return _read(connection, deadline, b"PING\r\n").startswith((b"+PONG", b"-NOAUTH"))


def _ask_unbound(endpoint: tuple[str, int], deadline: float) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(_remaining(deadline))
        client.connect(endpoint)
        client.send(_DNS_QUERY)
        reply = client.recv(_ANSWER_BYTES)
    return (
        len(reply) >= _DNS_HEADER_BYTES
        and reply[:2] == _DNS_QUERY[:2]
        and bool(reply[2] & 0x80)
        and not reply[3] & 0x0F
    )


_PROBES: dict[str, Callable[[Any, float], bool]] = {
    "kumod": _ask_kumod,
    "dovecot": _ask_dovecot,
    "rspamd": _ask_rspamd,
    "valkey": _ask_valkey,
    "unbound": _ask_unbound,
}


def _suspended(pid: int) -> bool:
    try:
        stat = Path(f"/proc/{pid}/stat").read_bytes()
    except OSError:
        return False
    return stat.rpartition(b")")[2].split()[0] in {b"T", b"t"}


class Services:
    def __init__(self, config: Config) -> None:
        self._config = config
        self._state = config.state_dir / "services.json"
        self._rule = None if config.rule_dir is None else ScannerRule(config, self.reload)
        self._mail_pending: set[str] = set()
        self._mail_stopping = False

    def reconcile_mail(self, changed: set[str], *, ready: bool = True) -> None:
        """One non-waiting stop/start per Kumo config change; Dovecot reloads its include."""
        if ready:
            for program in ("kumod", "dovecot"):
                try:
                    state = self.process_state(program)
                    if state in {"STOPPED", "EXITED", "FATAL", "BACKOFF"}:
                        self.control("startProcess", program, False)
                        self._mail_pending.discard(program)
                        if program == "kumod":
                            self._mail_stopping = False
                except OSError, xmlrpc.client.Error:
                    continue
        self._mail_pending.update(changed)
        if "dovecot" in self._mail_pending and self.reload("dovecot"):
            self._mail_pending.remove("dovecot")
        if "kumod" not in self._mail_pending:
            return
        try:
            state = self.process_state("kumod")
            if state == "STOPPING":
                self._mail_stopping = True
                return
            if state in {"RUNNING", "STARTING"} and not self._mail_stopping:
                self.control("stopProcess", "kumod", False)
                self._mail_stopping = True
                state = self.process_state("kumod")
            if state in {"STOPPED", "EXITED", "FATAL", "BACKOFF"}:
                self.control("startProcess", "kumod", False)
                self._mail_pending.remove("kumod")
                self._mail_stopping = False
            elif state in {"RUNNING", "STARTING"} and self._mail_stopping:
                self._mail_pending.remove("kumod")
                self._mail_stopping = False
        except OSError, xmlrpc.client.Error:
            return

    def close_mail(self) -> None:
        """Close both public engines without following or repairing damaged runtime files."""
        failure = None
        for name in ("kumod", "dovecot"):
            try:
                self.control("stopProcess", name, False)
            except (OSError, xmlrpc.client.Error) as error:
                failure = error
        if failure is not None:
            raise self._unavailable() from failure

    def prepare(self) -> None:
        if self._rule is None:
            return
        self._rule.prepare()
        intent = self._intents().get("clamav", {})
        # A rule that was active and got lost is back before any engine reads its configuration.
        if intent.get("state") == "enabled" and intent.get("active") and not self._rule.placed:
            self._rule.place()
            # Rspamd does not wait for this start, so it may have read its configuration without the rule.
            self.reload("rspamd")

    def _remember_active(self) -> None:
        intents = self._intents()
        if intents.get("clamav", {}).get("state") == "enabled":
            intents["clamav"]["active"] = True
            write_atomic(self._state, json.dumps(intents).encode())

    def _rule_of(self, service: str) -> ScannerRule | None:
        return self._rule if service == "clamav" else None

    def reconcile(self) -> None:
        """Bring the rule in line with the recorded intent; on doubt towards scanning."""
        rule, intent = self._rule, self._intents().get("clamav")
        if rule is None or intent is None:
            return
        deadline = time.monotonic() + _MAX_RULE_SECONDS
        if intent["state"] == "disabled":
            if rule.placed or rule.stale:
                rule.deactivate(deadline)
        # Failed verification never removes protection while the desired state remains enabled.
        elif not rule.active and self._ready("clamav") and rule.activate(deadline):
            self._remember_active()

    def _intents(self) -> dict[str, dict[str, Any]]:
        try:
            return json.loads(self._state.read_bytes())
        except FileNotFoundError:
            return {}

    def _programs(self, service: str) -> tuple[str, ...]:
        programs = self._config.service_programs.get(service)
        if programs is None:
            raise BrokerError(Reason.SERVICE_IS_NOT_AVAILABLE_IN_THIS_IMAGE)
        return programs

    def _call(self, method: str, *args: object) -> Any:
        proxy = xmlrpc.client.ServerProxy("http://localhost", transport=_UnixTransport(self._config.supervisor_socket))
        try:
            return getattr(proxy.supervisor, method)(*args)
        finally:
            proxy("close")()

    def process_state(self, program: str) -> str:
        return self._call("getProcessInfo", program)["statename"]

    def control(self, method: str, program: str, argument: object) -> None:
        """One supervisor call for a fixed program; a program already in the wanted state is no fault."""
        try:
            self._call(method, program, argument)
        except xmlrpc.client.Fault as exc:
            # A signal that reached nobody has failed.
            if method == "signalProcess" or exc.faultCode not in _BAD_STATE_FAULTS:
                raise

    def reload(self, program: str) -> bool:
        """Make a running engine drop its open projection files; a stopped one opens the new ones at start."""
        try:
            if self._call("getProcessInfo", program)["statename"] in {"RUNNING", "STARTING"}:
                self._call("signalProcess", program, "HUP")
        except OSError, xmlrpc.client.Error:
            return False
        return True

    def observe_engines(self) -> dict[str, str]:
        """One state per core engine: running, starting, failed or unknown; nothing else leaves the broker."""
        try:
            processes = {process["name"]: process for process in self._call("getAllProcessInfo")}
        except OSError, xmlrpc.client.Error:
            return dict.fromkeys(CORE_ENGINES, "unknown")
        with ThreadPoolExecutor(len(CORE_ENGINES)) as pool:
            states = pool.map(lambda engine: self._engine_state(engine, processes.get(engine)), CORE_ENGINES)
            return dict(zip(CORE_ENGINES, states, strict=True))

    def _engine_state(self, engine: str, process: dict[str, Any] | None) -> str:
        if process is None or process["statename"] == "UNKNOWN":
            return "unknown"
        if process["statename"] == "STARTING":
            return "starting"
        if process["statename"] != "RUNNING":
            return "failed"
        if self._answers(engine, process["pid"]):
            return "running"
        return "starting" if process["now"] - process["start"] < _STARTUP_SECONDS else "failed"

    def _answers(self, engine: str, pid: int) -> bool:
        if engine in _FORKING_ENGINES and _suspended(pid):
            return False
        try:
            return _PROBES[engine](self._config.engine_endpoints[engine], time.monotonic() + _PROBE_SECONDS)
        except OSError:
            return False

    def observe(self, service: str) -> dict[str, Any]:
        programs = self._programs(service)
        intent = self._intents().get(service, {"state": "disabled", "revision": None})
        try:
            states = [self._call("getProcessInfo", name)["statename"] for name in programs]
        except OSError, xmlrpc.client.Error:
            state = "unknown"
        else:
            state = self._service_state(intent["state"], states)
            if state == "running" and service in self._config.service_readiness_sockets:
                state = "running" if self._ready(service) else "pending_enable"
        rule = self._rule_of(service)
        if rule is not None and state == "running" and not rule.active:
            state = "pending_enable"
        if rule is not None and state == "disabled" and (rule.placed or rule.stale):
            state = "pending_disable"
        return {"service": service, "state": state, "desired": intent["state"], "revision": intent["revision"]}

    def _ready(self, service: str) -> bool:
        try:
            with socket.socket(socket.AF_UNIX) as connection:
                connection.settimeout(1)
                connection.connect(str(self._config.service_readiness_sockets[service]))
                connection.sendall(b"zPING\0")
                return connection.recv(16).rstrip(b"\0\n") == b"PONG"
        except OSError:
            return False

    @staticmethod
    def _service_state(desired: str, states: list[str]) -> str:
        stopped = [s in {"STOPPED", "EXITED", "FATAL"} for s in states]
        if desired == "disabled":
            return "disabled" if all(stopped) else "pending_disable"
        if all(s == "RUNNING" for s in states):
            return "running"
        return "failed" if any(stopped) else "pending_enable"

    def set_state(self, service: str, state: str, revision: int, deadline: float) -> dict[str, Any]:
        self._programs(service)
        intents = self._intents()
        current = intents[service]["revision"] if service in intents else 0
        if revision <= current:
            raise BrokerError(Reason.REVISION_IS_NOT_NEWER_THAN_RECORDED, retry="after_observe")
        if revision - current > MAX_STEP:
            raise BrokerError(Reason.NUMBER_IS_TOO_FAR_ABOVE_THE_CURRENT_VALUE)
        if state == "enabled":
            self._await_stopped(service, min(deadline, time.monotonic() + _MAX_STOP_SECONDS))
        previous = dict(intents)
        intents[service] = {"state": state, "revision": revision}
        if state == "enabled" and previous.get(service, {}).get("active"):
            intents[service]["active"] = True
        write_atomic(self._state, json.dumps(intents).encode())
        rule = self._rule_of(service)
        # Rspamd stops asking before the scanner stops, so no mail is deferred in between.
        switching_off = rule is not None and state == "disabled" and rule.placed
        if switching_off and not rule.deactivate(time.monotonic() + _MAX_RULE_SECONDS):
            write_atomic(self._state, json.dumps(previous).encode())
            rule.activate(time.monotonic() + _MAX_RULE_SECONDS)
            raise self._unavailable()
        self._apply(service, state)
        rule_deadline = min(deadline, time.monotonic() + _MAX_RULE_SECONDS)
        deadline = min(deadline, time.monotonic() + _MAX_SETTLE_SECONDS)
        while (observed := self.observe(service))["state"] not in {"running", "disabled"}:
            if rule is not None and state == "enabled" and not rule.active and self._ready(service):
                if not rule.activate(rule_deadline):
                    self._undo_enable(service, rule, previous)
                    raise self._unavailable()
                self._remember_active()
                continue
            if observed["state"] in {"failed", "unknown"}:
                raise BrokerError(
                    Reason.DESIRED_STATE_IS_RECORDED_BUT_NOT_OBSERVED,
                    status=Status.UNCERTAIN,
                    retry="after_observe",
                )
            if time.monotonic() >= deadline:
                return observed
            time.sleep(_POLL_SECONDS)
        return observed

    def _undo_enable(self, service: str, rule: ScannerRule, previous: dict[str, Any]) -> None:
        before = previous.get(service, {"state": "disabled"})["state"]
        # The rule is never removed while the intent is, or becomes again, "enabled".
        if before != "enabled":
            rule.deactivate(time.monotonic() + _MAX_RULE_SECONDS)
        write_atomic(self._state, json.dumps(previous).encode())
        self._apply(service, before)

    def _await_stopped(self, service: str, deadline: float) -> None:
        """Supervisor ignores a start while a program is stopping, so wait before recording the intent."""
        programs = self._programs(service)
        try:
            while any(self._call("getProcessInfo", name)["statename"] == "STOPPING" for name in programs):
                if time.monotonic() >= deadline:
                    raise BrokerError(Reason.SERVICE_IS_STILL_STOPPING, retry="after_observe")
                time.sleep(_POLL_SECONDS)
        except OSError, xmlrpc.client.Error:
            return  # an unreachable supervisor is reported by the apply step

    def _apply(self, service: str, state: str) -> None:
        """Ask for every program without waiting; one failure does not skip the others."""
        programs = self._programs(service)
        method, order = ("startProcess", programs) if state == "enabled" else ("stopProcess", programs[::-1])
        failure = None
        for name in order:
            try:
                self._call(method, name, False)
            except xmlrpc.client.Fault as exc:
                if exc.faultCode not in _BAD_STATE_FAULTS:
                    failure = exc
            except (OSError, xmlrpc.client.Error) as exc:
                failure = exc
        if failure is not None:
            raise self._unavailable() from failure

    @staticmethod
    def _unavailable() -> BrokerError:
        return BrokerError(Reason.SUPERVISOR_DID_NOT_APPLY_THE_STATE, status=Status.FAILED, retry="after_observe")

    def restore(self) -> list[str]:
        """Re-apply recorded intents after a restart; returns the services that could not be set."""
        failed = []
        for service, intent in self._intents().items():
            try:
                self._apply(service, intent["state"])
            except BrokerError:
                failed.append(service)
        return failed
