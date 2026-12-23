#!/usr/bin/env python3
#
# tests/broker/test_services.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""service.observe and service.set_state against the supervisor XML-RPC protocol."""

import time

from conftest import check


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
