#!/usr/bin/env python3
#
# runtime/broker/jfm_broker/services.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""service.observe and service.set_state over the root-only supervisor socket."""

import json
import socket
import xmlrpc.client
from http.client import HTTPConnection
from pathlib import Path
from typing import Any

from .config import Config
from .errors import BrokerError, Reason, Status
from .fsutil import write_atomic

_TIMEOUT = 10.0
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
        return "failed" if any(stopped) or "BACKOFF" in states else "pending_enable"

    def set_state(self, service: str, state: str, revision: int) -> dict[str, Any]:
        self._programs(service)
        intents = self._intents()
        recorded = intents.get(service)
        if recorded is not None and revision <= recorded["revision"]:
            raise BrokerError(Reason.REVISION_IS_NOT_NEWER_THAN_RECORDED, retry="after_observe")
        intents[service] = {"state": state, "revision": revision}
        write_atomic(self._state, json.dumps(intents).encode())
        self._apply(service, state)
        observed = self.observe(service)
        if observed["state"] not in {"running", "disabled"}:
            raise BrokerError(
                Reason.DESIRED_STATE_IS_RECORDED_BUT_NOT_OBSERVED,
                status=Status.UNCERTAIN,
                retry="after_observe",
            )
        return observed

    def _apply(self, service: str, state: str) -> None:
        programs = self._programs(service)
        method, order = ("startProcess", programs) if state == "enabled" else ("stopProcess", programs[::-1])
        for name in order:
            try:
                self._call(method, name)
            except xmlrpc.client.Fault as exc:
                if exc.faultCode not in _BAD_STATE_FAULTS:
                    raise self._unavailable() from exc
            except (OSError, xmlrpc.client.Error) as exc:
                raise self._unavailable() from exc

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
