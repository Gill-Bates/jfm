#!/usr/bin/env python3
#
# tests/broker/test_services.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""service.observe and service.set_state against the supervisor XML-RPC protocol."""

import os
import signal
import socket
import ssl
import subprocess
import threading
import time
from dataclasses import replace

import pytest
from conftest import check

from app.broker.services import Services


def set_state(broker, state, revision, service="clamav"):
    return broker.call("service.set_state", {"service": service, "state": state, "revision": revision})


def observe(broker):
    return broker.call("service.observe", {"service": "clamav"})["result"]


def test_enable_disable_with_read_back(broker, supervisor):
    check.assertEqual(observe(broker)["state"], "disabled")
    check.assertEqual(set_state(broker, "enabled", 1)["result"]["state"], "running")
    check.assertEqual(supervisor.states, {"clamd": "RUNNING", "freshclam": "RUNNING"})
    check.assertEqual(set_state(broker, "disabled", 2)["result"]["state"], "disabled")
    check.assertEqual(set(supervisor.states.values()), {"STOPPED"})


def test_repeated_desired_state_tolerates_already_started_and_not_running(broker, supervisor):
    for revision, state in enumerate(("enabled", "enabled", "disabled", "disabled"), 1):
        reply = set_state(broker, state, revision)
        check.assertEqual(reply["status"], "succeeded", reply)
        expected = "RUNNING" if state == "enabled" else "STOPPED"
        check.assertEqual(set(supervisor.states.values()), {expected})


def test_outdated_revision_conflicts(broker, supervisor):
    set_state(broker, "enabled", 5)
    check.assertEqual(set_state(broker, "disabled", 5)["error"]["code"], "generation_conflict")
    check.assertEqual(supervisor.states["clamd"], "RUNNING")


def test_crashed_service_is_failed_not_disabled(broker, supervisor):
    supervisor.broken.add("clamd")
    reply = set_state(broker, "enabled", 1)
    check.assertEqual((reply["status"], reply["error"]["code"]), ("uncertain", "outcome_unknown"))
    check.assertEqual(observe(broker)["state"], "failed")


def test_intent_is_reapplied_after_restart(broker, supervisor):
    set_state(broker, "enabled", 1)
    supervisor.states.update(clamd="STOPPED", freshclam="STOPPED")
    broker.restart()
    check.assertEqual(observe(broker), {"service": "clamav", "state": "running", "desired": "enabled", "revision": 1})


def test_unreachable_supervisor_is_unknown_and_never_success(broker, tmp_path):
    broker.restart(supervisor_socket=tmp_path / "absent.sock")
    check.assertEqual(observe(broker)["state"], "unknown")
    reply = set_state(broker, "enabled", 1)
    check.assertEqual((reply["status"], reply["error"]["code"]), ("failed", "engine_unavailable"))


def test_services_without_an_image_mechanism_are_refused(broker):
    for service in ("pop3", "managesieve"):
        check.assertEqual(set_state(broker, "enabled", 1, service)["error"]["code"], "operation_unavailable")


def test_waiting_scanner_is_not_reported_as_ready(broker, tmp_path):
    broker.restart(service_readiness_sockets={"clamav": tmp_path / "absent-scanner.sock"})
    reply = set_state(broker, "enabled", 1)
    check.assertEqual(reply["status"], "accepted")
    check.assertEqual(observe(broker)["state"], "pending_enable")
    check.assertEqual(set_state(broker, "disabled", 2)["result"]["state"], "disabled")


def test_slow_stop_asks_every_program_and_is_bounded_by_the_request(broker, supervisor):
    set_state(broker, "enabled", 1)
    supervisor.hanging.add("clamd")
    started = time.monotonic()
    params = {"service": "clamav", "state": "disabled", "revision": 2}
    reply = broker.call("service.set_state", params, deadline_ms=600)
    check.assertEqual(reply["status"], "accepted")
    check.assertEqual(supervisor.states["freshclam"], "STOPPED")
    check.assertLess(time.monotonic() - started, 5)
    check.assertFalse(supervisor.waited)


def test_revision_step_is_bounded(broker):
    check.assertEqual(set_state(broker, "enabled", 2**53 - 1)["error"]["code"], "validation_failed")
    check.assertEqual(set_state(broker, "enabled", 1000)["status"], "succeeded")
    check.assertEqual(set_state(broker, "disabled", 2001)["error"]["code"], "validation_failed")
    check.assertEqual(set_state(broker, "disabled", 2000)["status"], "succeeded")


def test_enable_while_stopping_records_nothing(broker, supervisor):
    set_state(broker, "enabled", 1)
    supervisor.hanging.add("clamd")
    broker.call("service.set_state", {"service": "clamav", "state": "disabled", "revision": 2}, deadline_ms=300)
    params = {"service": "clamav", "state": "enabled", "revision": 3}
    reply = broker.call("service.set_state", params, deadline_ms=600)
    check.assertEqual((reply["status"], reply["error"]["code"]), ("rejected", "busy"))
    check.assertEqual(observe(broker)["desired"], "disabled")


def test_pending_start_releases_the_broker_quickly(broker, supervisor, monkeypatch):
    monkeypatch.setattr("app.broker.services._MAX_SETTLE_SECONDS", 0.3)
    supervisor.starting.add("clamd")
    started = time.monotonic()
    reply = set_state(broker, "enabled", 1)
    check.assertEqual(reply["status"], "accepted")
    check.assertLess(time.monotonic() - started, 5)
    check.assertEqual(observe(broker)["state"], "pending_enable")
    supervisor.states["clamd"] = "RUNNING"
    check.assertEqual(broker.call("operation.get", {"operation_id": reply["operation_id"]})["status"], "succeeded")


def test_revision_zero_is_refused(broker):
    check.assertEqual(set_state(broker, "enabled", 0)["error"]["code"], "invalid_request")


def test_backoff_is_pending_until_supervisor_recovers(broker, supervisor, monkeypatch):
    monkeypatch.setattr("app.broker.services._MAX_SETTLE_SECONDS", 0.01)
    original = supervisor.start_process

    def backoff(name, wait=True):
        original(name, wait)
        if name == "clamd":
            supervisor.states[name] = "BACKOFF"
        return True

    supervisor.server.register_function(backoff, "supervisor.startProcess")
    reply = set_state(broker, "enabled", 1)
    check.assertEqual(reply["status"], "accepted")
    check.assertEqual(observe(broker)["state"], "pending_enable")
    supervisor.states["clamd"] = "RUNNING"
    check.assertEqual(broker.call("operation.get", {"operation_id": reply["operation_id"]})["status"], "succeeded")


def test_pending_service_intent_reconciles_after_broker_restart(broker, supervisor, monkeypatch):
    monkeypatch.setattr("app.broker.services._MAX_SETTLE_SECONDS", 0.01)
    supervisor.starting.add("clamd")
    reply = set_state(broker, "enabled", 1)
    check.assertEqual(reply["status"], "accepted")
    supervisor.starting.clear()
    supervisor.states.update(clamd="STOPPED", freshclam="STOPPED")
    broker.restart()
    check.assertEqual(observe(broker)["state"], "running")
    check.assertEqual(broker.call("operation.get", {"operation_id": reply["operation_id"]})["status"], "succeeded")


def test_superseded_pending_operation_is_not_reported_as_current_success(broker, supervisor, monkeypatch):
    monkeypatch.setattr("app.broker.services._MAX_SETTLE_SECONDS", 0.01)
    supervisor.starting.add("clamd")
    first = set_state(broker, "enabled", 1)
    check.assertEqual(first["status"], "accepted")
    supervisor.starting.clear()
    supervisor.states.update(clamd="RUNNING", freshclam="RUNNING")
    check.assertEqual(set_state(broker, "disabled", 2)["status"], "succeeded")
    observed = broker.call("operation.get", {"operation_id": first["operation_id"]})
    check.assertEqual(observed["status"], "uncertain")
    check.assertNotIn("result", observed)


class Engine:
    """A core engine stand-in that reads once and sends its answer; `None` keeps it silent."""

    def __init__(self, address, answer, greeting=b""):
        kind = socket.SOCK_DGRAM if isinstance(address, tuple) and answer is _DNS else socket.SOCK_STREAM
        family = socket.AF_INET if isinstance(address, tuple) else socket.AF_UNIX
        self.socket = socket.socket(family, kind)
        self.socket.bind(address if isinstance(address, tuple) else str(address))
        self.socket.settimeout(0.02)
        self.address = self.socket.getsockname() if isinstance(address, tuple) else address
        self.answer, self.greeting, self.kind = answer, greeting, kind
        self.done = threading.Event()
        if kind == socket.SOCK_STREAM:
            self.socket.listen()
        self.thread = threading.Thread(target=self.serve)
        self.thread.start()

    def serve(self):
        held = []
        while not self.done.is_set():
            try:
                if self.kind == socket.SOCK_DGRAM:
                    query, peer = self.socket.recvfrom(512)
                    self.socket.sendto(query[:2] + b"\x81\x80" + query[4:], peer)
                    continue
                connection = self.socket.accept()[0]
            except TimeoutError:
                continue
            held.append(connection)
            connection.settimeout(1)
            if self.greeting:
                connection.sendall(self.greeting)
            elif self.answer is not None:
                connection.recv(512)
                connection.sendall(self.answer)
        for connection in held:
            connection.close()

    def close(self):
        self.done.set()
        self.thread.join()
        self.socket.close()


_DNS = object()
CORE = ("kumod", "dovecot", "rspamd", "valkey", "unbound")


@pytest.fixture
def engines(broker, supervisor, tmp_path, monkeypatch):
    """All five core engines up and answering; kumod's TLS is replaced by plain TCP."""
    monkeypatch.setattr(ssl.SSLContext, "wrap_socket", lambda _self, plain: plain)
    fakes = {
        "kumod": Engine(("127.0.0.1", 0), b"HTTP/1.1 200 OK\r\n"),
        "dovecot": Engine(tmp_path / "auth.sock", None, greeting=b"VERSION\t1\t4\n"),
        "rspamd": Engine(tmp_path / "scan.sock", b"HTTP/1.1 200 OK\r\n\r\npong\r\n"),
        "valkey": Engine(tmp_path / "valkey.sock", b"-NOAUTH Authentication required.\r\n"),
        "unbound": Engine(("127.0.0.1", 0), _DNS),
    }
    supervisor.states.update(dict.fromkeys(CORE, "RUNNING"))
    broker.restart(engine_endpoints={name: fake.address for name, fake in fakes.items()})
    yield fakes
    for fake in fakes.values():
        fake.close()


def observe_engines(broker):
    return broker.call("engine.observe", {})["result"]


@pytest.mark.usefixtures("engines")
def test_answering_engines_are_running_and_nothing_else_is_disclosed(broker):
    check.assertEqual(observe_engines(broker), dict.fromkeys(CORE, "running"))


@pytest.mark.parametrize(
    ("statename", "state"),
    [
        ("STARTING", "starting"),
        ("BACKOFF", "failed"),
        ("FATAL", "failed"),
        ("EXITED", "failed"),
        ("STOPPED", "failed"),
        ("STOPPING", "failed"),
        ("UNKNOWN", "unknown"),
    ],
)
@pytest.mark.usefixtures("engines")
def test_supervisor_state_of_a_core_engine(broker, supervisor, statename, state):
    supervisor.states["rspamd"] = statename
    check.assertEqual(observe_engines(broker)["rspamd"], state)


@pytest.mark.parametrize("engine", CORE)
def test_process_up_but_engine_silent_is_not_running(broker, supervisor, engines, engine):
    address = engines[engine].address
    engines[engine].close()
    kind = socket.SOCK_DGRAM if engine == "unbound" else socket.SOCK_STREAM
    family = socket.AF_INET if isinstance(address, tuple) else socket.AF_UNIX
    if family == socket.AF_UNIX:
        address.unlink()
        address = str(address)
    with socket.socket(family, kind) as silent:
        silent.bind(address)
        if kind == socket.SOCK_STREAM:
            silent.listen()
        started = time.monotonic()
        observed = observe_engines(broker)
        check.assertLess(time.monotonic() - started, 2.5)
        check.assertEqual(observed, dict.fromkeys(CORE, "running") | {engine: "failed"})
        supervisor.uptime = 5
        check.assertEqual(observe_engines(broker)[engine], "starting")


def test_silent_tls_listener_is_bounded(broker, supervisor):
    supervisor.states.update(dict.fromkeys(CORE, "RUNNING"))
    with socket.socket() as silent:
        silent.bind(("127.0.0.1", 0))
        silent.listen()
        broker.restart(engine_endpoints=broker.config.engine_endpoints | {"kumod": silent.getsockname()})
        started = time.monotonic()
        check.assertEqual(observe_engines(broker)["kumod"], "failed")
        check.assertLess(time.monotonic() - started, 2)


def test_engine_observation_is_not_journalled(broker):
    before = sorted(broker.config.state_dir.rglob("*"))
    broker.call("engine.observe", {}, key="observation")
    check.assertEqual(sorted(broker.config.state_dir.rglob("*")), before)


def test_hanging_engine_does_not_delay_other_requests(broker, engines):
    engines["valkey"].answer = None
    replies = []
    waiting = threading.Thread(target=lambda: replies.append(observe_engines(broker)))
    started = time.monotonic()
    waiting.start()
    check.assertEqual(observe(broker)["state"], "disabled")
    check.assertLess(time.monotonic() - started, 0.8)
    waiting.join()
    check.assertEqual(replies[0]["valkey"], "failed")


@pytest.mark.usefixtures("engines")
@pytest.mark.parametrize("engine", ["dovecot", "rspamd"])
def test_suspended_master_of_a_forking_engine_is_not_running(broker, supervisor, engine):
    child = subprocess.Popen(["/bin/sleep", "30"])
    try:
        supervisor.pids[engine] = child.pid
        check.assertEqual(observe_engines(broker)[engine], "running")
        child.send_signal(signal.SIGSTOP)
        os.waitpid(child.pid, os.WUNTRACED)
        check.assertEqual(observe_engines(broker)[engine], "failed")
    finally:
        child.kill()
        child.wait()


def test_core_engines_without_a_supervisor_are_unknown(broker, tmp_path):
    broker.restart(supervisor_socket=tmp_path / "absent.sock")
    check.assertEqual(observe_engines(broker), dict.fromkeys(CORE, "unknown"))


@pytest.mark.parametrize("engine", CORE)
def test_core_engines_cannot_be_switched(broker, supervisor, engine):
    supervisor.states[engine] = "RUNNING"
    for state in ("disabled", "enabled"):
        check.assertEqual(set_state(broker, state, 1, engine)["error"]["code"], "invalid_request")
    check.assertEqual(broker.call("service.observe", {"service": engine})["error"]["code"], "invalid_request")
    check.assertEqual(supervisor.states[engine], "RUNNING")


@pytest.mark.parametrize("params", [{"engine": "kumod"}, {"path": "/etc/passwd"}])
def test_engine_observation_takes_no_parameters(broker, params):
    check.assertEqual(broker.call("engine.observe", params)["error"]["code"], "invalid_request")


def test_engine_observation_is_refused_for_a_foreign_peer(broker):
    broker.restart(manager_uid=os.getuid() + 3)
    reply = broker.call("engine.observe", {})
    check.assertEqual((reply["status"], reply["error"]["code"]), ("rejected", "forbidden_caller"))
    check.assertNotIn("result", reply)


def test_mail_runtime_reconcile_restarts_kumo_not_hup_and_reloads_dovecot(broker, supervisor):
    services = Services(replace(broker.config, reload_programs={"dovecot": "dovecot"}))
    supervisor.states.update(kumod="RUNNING", dovecot="RUNNING")
    calls = []
    supervisor.server.register_function(lambda name, sig: calls.append((name, sig)) or True, "supervisor.signalProcess")
    services.reconcile_mail({"kumod", "dovecot"})
    check.assertEqual(supervisor.states["kumod"], "RUNNING")
    check.assertEqual(calls, [("dovecot", "HUP")])
    services.reconcile_mail(set())
    check.assertEqual(calls, [("dovecot", "HUP")])


def test_mail_restart_waits_for_supervisor_stop_without_blocking(broker, supervisor):
    services = Services(broker.config)
    supervisor.states["kumod"] = "RUNNING"
    supervisor.hanging.add("kumod")
    services.reconcile_mail({"kumod"})
    check.assertEqual(supervisor.states["kumod"], "STOPPING")
    check.assertFalse(supervisor.waited)
    supervisor.states["kumod"] = "STOPPED"
    services.reconcile_mail(set())
    check.assertEqual(supervisor.states["kumod"], "RUNNING")


@pytest.mark.parametrize("restart", [False, True])
def test_mail_stopped_for_unsafe_inputs_recovers_only_after_validation(broker, supervisor, restart):
    services = Services(broker.config)
    supervisor.states.update(kumod="RUNNING", dovecot="RUNNING")
    services.close_mail()
    check.assertEqual((supervisor.states["kumod"], supervisor.states["dovecot"]), ("STOPPED", "STOPPED"))
    if restart:
        services = Services(broker.config)
    services.reconcile_mail(set(), ready=False)
    check.assertEqual((supervisor.states["kumod"], supervisor.states["dovecot"]), ("STOPPED", "STOPPED"))
    services.reconcile_mail(set())
    check.assertEqual((supervisor.states["kumod"], supervisor.states["dovecot"]), ("RUNNING", "RUNNING"))
