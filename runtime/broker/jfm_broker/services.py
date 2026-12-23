#!/usr/bin/env python3
#
# runtime/broker/jfm_broker/services.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""service.observe and service.set_state over the root-only supervisor socket."""

import json
import socket
import time
import xmlrpc.client
from http.client import HTTPConnection
from pathlib import Path
from typing import Any

from .config import Config
from .errors import BrokerError, Reason, Status
from .fsutil import write_atomic
from .generations import MAX_STEP

_TIMEOUT = 10.0
_POLL_SECONDS = 0.2
# The broker lock is held while polling; a longer start stays visible through service.observe.
_MAX_SETTLE_SECONDS = 5.0
# Longer than supervisor's default stopwaitsecs of 10, after which it kills.
_MAX_STOP_SECONDS = 15.0
_BAD_STATE_FAULTS = frozenset({60, 70})  # already started, not running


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


class Services:
    def __init__(self, config: Config) -> None:
        self._config = config
        self._state = config.state_dir / "services.json"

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
        intents[service] = {"state": state, "revision": revision}
        write_atomic(self._state, json.dumps(intents).encode())
        self._apply(service, state)
        deadline = min(deadline, time.monotonic() + _MAX_SETTLE_SECONDS)
        while (observed := self.observe(service))["state"] not in {"running", "disabled"}:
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
