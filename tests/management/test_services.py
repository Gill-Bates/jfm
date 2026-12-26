#!/usr/bin/env python3
#
# tests/management/test_services.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Service application authorization, confirmation, observation and broker replay contracts."""

import sqlite3
from dataclasses import replace
from unittest import mock

import pytest

from app.broker.errors import Code, Status
from app.broker.fields import MAX_INT
from app.broker.protocol import Operation
from app.manager import services
from app.manager.access import Actor, RefusalError
from app.manager.broker import BrokerClient, BrokerReply, BrokerUnavailableError
from tests.management.test_auth import Client, FakeBroker, check, rows, running, scenario


async def signed_in(app):
    app.state.worker.stop()
    app.state.dns_monitor.stop()
    client = Client(app)
    await client.claim()
    check.assertEqual((await client.login())[0], 200)
    return client


class ServiceBroker(FakeBroker):
    def __init__(self):
        super().__init__()
        self.service_revision = 0
        self.desired = "disabled"
        self.actual = "disabled"
        self.calls = []
        self.changes = {}
        self.results = {}
        self.lose_service_reply = False
        self.service_down = False

    def observe_service(self, service):
        if self.service_down:
            raise BrokerUnavailableError
        value = {
            "service": service,
            "state": self.actual,
            "desired": self.desired,
            "revision": self.service_revision or None,
        }
        return BrokerReply(Status.SUCCEEDED, None, value, None)

    def set_service_state(self, service, state, revision, request_key):
        params = service, state, revision
        self.calls.append((params, request_key))
        if request_key in self.changes:
            if self.changes[request_key] != params:
                return BrokerReply(Status.REJECTED, None, None, Code.IDEMPOTENCY_CONFLICT)
        elif revision <= self.service_revision:
            return BrokerReply(Status.REJECTED, None, None, Code.GENERATION_CONFLICT)
        else:
            self.changes[request_key] = params
            self.service_revision, self.desired = revision, state
            self.actual = "running" if state == "enabled" else "disabled"
            self.results[request_key] = {
                "service": service,
                "state": self.actual,
                "desired": state,
                "revision": revision,
            }
        if self.lose_service_reply:
            self.lose_service_reply = False
            raise BrokerUnavailableError
        return BrokerReply(Status.SUCCEEDED, request_key, self.results[request_key], None)


def acting(app):
    store = app.state.store
    with store.transaction() as connection:
        session = connection.execute("SELECT id, admin_id FROM sessions WHERE revoked_at IS NULL").fetchone()
    actor = Actor("admin", user_id=session[1], session_id=session[0], clock=app.state.clock)
    return app.state.management.acting(actor, all_tenants=True)


def test_typed_client_uses_fixed_operation_and_preserves_the_request_key():
    with mock.patch.object(BrokerClient, "exchange", autospec=True) as exchange:
        client = BrokerClient()
        client.set_service_state("clamav", "enabled", 1, "stable")
        client.set_service_state("clamav", "enabled", 1, "stable")
        check.assertEqual(
            exchange.call_args_list,
            [
                mock.call(
                    client,
                    Operation.SERVICE_SET_STATE,
                    {"service": "clamav", "state": "enabled", "revision": 1},
                    "stable",
                )
            ]
            * 2,
        )


@scenario
async def test_application_rechecks_live_installation_authority_before_any_broker_call(path):
    broker = ServiceBroker()
    async with running(path, broker) as app:
        await signed_in(app)
        management = acting(app)
        for values in (("reader", 1, 1), ("operator", 1, 1), ("administrator", 0, 1), ("administrator", 1, 0)):
            with app.state.store.transaction() as connection:
                connection.execute("UPDATE admins SET role = ?, all_tenants = ?, enabled = ?", values)
            with pytest.raises(RefusalError), mock.patch.object(broker, "observe_service") as observed:
                services.catalog(management, broker)
            observed.assert_not_called()
            with pytest.raises(RefusalError):
                services.set_state(management, broker, "clamav", services.ServiceChange("enabled", 0, "request"))
        check.assertEqual(broker.calls, [])
        check.assertEqual(rows(path, "SELECT count(*) FROM audit WHERE kind = 'service.set_state'"), [(0,)])


@scenario
async def test_confirmation_is_bound_to_service_disabled_state_and_revision(path):
    broker = ServiceBroker()
    async with running(path, broker) as app:
        await signed_in(app)
        management = acting(app)
        for confirmation in (
            None,
            services.DisableConfirmation("pop3", "disabled", 0),
            services.DisableConfirmation("clamav", "enabled", 0),
            services.DisableConfirmation("clamav", "disabled", 1),
            services.DisableConfirmation("clamav", "disabled", False),
        ):
            with pytest.raises(services.ServiceError, match="Confirm disabling"):
                command = services.ServiceChange("disabled", 0, "off", confirmation)
                services.set_state(management, broker, "clamav", command)
        check.assertEqual(broker.calls, [])


@scenario
async def test_lost_response_replays_same_revision_and_key_before_current_revision_rejection(path):
    broker = ServiceBroker()
    async with running(path, broker) as app:
        await signed_in(app)
        management = acting(app)
        command = services.ServiceChange("enabled", 0, "enable")
        broker.lose_service_reply = True
        with pytest.raises(services.ServiceError) as error:
            services.set_state(management, broker, "clamav", command)
        check.assertEqual(error.value.code, "service_uncertain")
        check.assertEqual(rows(path, "SELECT result FROM audit WHERE kind = 'service.set_state'"), [("started",)])
        answer = services.set_state(management, broker, "clamav", command)
        check.assertEqual(answer["service"]["state"], "running")
        check.assertEqual(broker.calls[0], broker.calls[1])
        check.assertEqual((broker.service_revision, len(broker.changes)), (1, 1))
        with pytest.raises(services.ServiceError) as error:
            services.set_state(management, broker, "clamav", services.ServiceChange("enabled", 0, "stale"))
        check.assertEqual(error.value.code, "service_stale_revision")
        off = services.ServiceChange("disabled", 1, "off", services.DisableConfirmation("clamav", "disabled", 1))
        services.set_state(management, broker, "clamav", off)
        replay = services.set_state(management, broker, "clamav", command)
        check.assertEqual((replay["operation"]["state"], replay["service"]["desired"]), ("superseded", "disabled"))
        check.assertEqual(broker.service_revision, 2)


@scenario
async def test_service_change_cannot_run_without_the_started_audit_entry(path):
    broker = ServiceBroker()
    async with running(path, broker) as app:
        await signed_in(app)
        management = acting(app)
        with app.state.store.transaction() as connection:
            connection.execute("CREATE TEMP TRIGGER full BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT, 'full'); END")
        with pytest.raises(sqlite3.IntegrityError):
            services.set_state(management, broker, "clamav", services.ServiceChange("enabled", 0, "request"))
        check.assertEqual(broker.calls, [])


@scenario
async def test_catalog_keeps_desired_and_actual_separate_and_never_fabricates_off(path):
    broker = ServiceBroker()
    async with running(path, broker) as app:
        await signed_in(app)
        management = acting(app)
        for state in ("running", "disabled", "pending_enable", "pending_disable", "failed", "unknown"):
            value = {"service": "clamav", "state": state, "desired": "enabled", "revision": 3, "private": "not-public"}
            reply = BrokerReply(Status.SUCCEEDED, None, value, None)
            with mock.patch.object(broker, "observe_service", return_value=reply):
                item = services.catalog(management, broker)["items"][0]
            check.assertEqual((item["desired"], item["state"], item["revision"]), ("enabled", state, 3))
            check.assertNotIn("private", item)
        for extra in ({"state": []}, {"desired": {}}, {"revision": True}, {"revision": -1}, {"service": "pop3"}):
            with mock.patch.object(
                broker, "observe_service", return_value=BrokerReply(Status.SUCCEEDED, None, value | extra, None)
            ):
                item = services.catalog(management, broker)["items"][0]
            check.assertEqual((item["state"], item["desired"], item["revision"]), ("unknown", None, None))
        broker.service_down = True
        item = services.catalog(management, broker)["items"][0]
        check.assertEqual((item["state"], item["desired"]), ("unknown", None))


@scenario
async def test_reused_key_and_competing_revision_cannot_overwrite_a_service_change(path):
    broker = ServiceBroker()
    async with running(path, broker) as app:
        await signed_in(app)
        management = acting(app)
        services.set_state(management, broker, "clamav", services.ServiceChange("enabled", 0, "request"))
        confirmation = services.DisableConfirmation("clamav", "disabled", 0)
        changed = services.ServiceChange("disabled", 0, "request", confirmation)
        with pytest.raises(services.ServiceError) as error:
            services.set_state(management, broker, "clamav", changed)
        check.assertEqual(error.value.code, "idempotency_conflict")
        before = len(broker.calls)
        with pytest.raises(services.ServiceError) as error:
            services.set_state(management, broker, "clamav", services.ServiceChange("enabled", 2, "future"))
        check.assertEqual(error.value.code, "service_stale_revision")
        check.assertEqual(len(broker.calls), before)
        original = broker.set_service_state

        def competing(service, state, revision, request_key):
            broker.service_revision = revision
            return original(service, state, revision, request_key)

        with (
            mock.patch.object(broker, "set_service_state", side_effect=competing),
            pytest.raises(services.ServiceError),
        ):
            services.set_state(management, broker, "clamav", services.ServiceChange("enabled", 1, "competing"))
        check.assertEqual((len(broker.changes), broker.desired), (1, "enabled"))


@scenario
async def test_pending_and_failed_broker_answers_remain_truthful_and_safe(path):
    broker = ServiceBroker()
    async with running(path, broker) as app:
        await signed_in(app)
        management = acting(app)
        command = services.ServiceChange("enabled", 0, "request")
        original = broker.set_service_state

        def pending(service, state, revision, request_key):
            result = original(service, state, revision, request_key)
            broker.actual = "pending_enable"
            return BrokerReply(Status.ACCEPTED, result.operation_id, result.result | {"state": "pending_enable"}, None)

        with mock.patch.object(broker, "set_service_state", side_effect=pending):
            answer = services.set_state(management, broker, "clamav", command)
        check.assertEqual((answer["service"]["state"], answer["operation"]["state"]), ("pending_enable", "accepted"))
        for status in (Status.FAILED, Status.UNCERTAIN, Status.REJECTED):
            reply = BrokerReply(status, "operation", None, Code.INTERNAL_ERROR, "after_observe", "private diagnostic")
            with (
                mock.patch.object(broker, "set_service_state", return_value=reply),
                pytest.raises(services.ServiceError) as error,
            ):
                services.set_state(management, broker, "clamav", services.ServiceChange("enabled", 1, "failed"))
            check.assertEqual(error.value.status, 409 if status == Status.REJECTED else 503)
            check.assertNotIn("private diagnostic", error.value.detail)
        check.assertEqual(
            rows(path, "SELECT result FROM audit WHERE kind = 'service.set_state' ORDER BY seq"),
            [("accepted",), ("started",), ("started",), ("refused",)],
        )


@scenario
async def test_grant_loss_during_dispatch_or_observation_withholds_api_result_and_leaves_audit_open(path):
    broker = ServiceBroker()
    async with running(path, broker) as app:
        client = await signed_in(app)
        mutations = (
            "UPDATE sessions SET revoked_at = 1",
            "UPDATE admins SET enabled = 0",
            "UPDATE admins SET role = 'reader'",
            "UPDATE admins SET all_tenants = 0",
        )
        for stage in ("dispatch", "observation"):
            for index, sql in enumerate(mutations):
                original_set, original_observe = broker.set_service_state, broker.observe_service
                observations = []

                def lose_grant(sql=sql):
                    with app.state.store.transaction() as connection:
                        connection.execute(sql)

                def change(service, state, revision, request_key, context=(original_set, stage)):
                    original_set, stage = context
                    result = original_set(service, state, revision, request_key)
                    if stage == "dispatch":
                        lose_grant()
                    return result

                def observe(service, original_observe=original_observe, stage=stage, observations=observations):
                    follow_up = bool(observations)
                    observations.append(service)
                    result = original_observe(service)
                    if stage == "observation" and follow_up:
                        lose_grant()
                    return result

                body = {
                    "state": "enabled",
                    "expected_revision": broker.service_revision,
                    "idempotency_key": f"{stage}-{index}",
                }
                with (
                    mock.patch.object(broker, "set_service_state", side_effect=change),
                    mock.patch.object(broker, "observe_service", side_effect=observe),
                ):
                    status, result, _ = await client.call("POST", "/api/v1/services/clamav/state", body)
                check.assertEqual((status, result["code"]), (503, "service_uncertain"))
                check.assertNotIn("service", result)
                check.assertNotIn("operation", result)
                check.assertEqual(len(observations), 1 if stage == "dispatch" else 2)
                check.assertEqual(broker.service_revision, body["expected_revision"] + 1)
                check.assertEqual(
                    rows(path, "SELECT DISTINCT result FROM audit WHERE kind = 'service.set_state'"), [("started",)]
                )
                with app.state.store.transaction() as connection:
                    connection.execute("UPDATE sessions SET revoked_at = NULL")
                    connection.execute("UPDATE admins SET enabled = 1, role = 'administrator', all_tenants = 1")


@scenario
async def test_invalid_recorded_mutation_cannot_be_validated_by_a_matching_current_observation(path):
    broker = ServiceBroker()
    async with running(path, broker) as app:
        await signed_in(app)
        management = acting(app)
        defects = (
            {"result": None},
            {"result": {}},
            {"result": []},
            {"operation_id": None},
            {"operation_id": ""},
            {"error_code": Code.INTERNAL_ERROR},
            {"error_message": "private diagnostic"},
            {"retry": "after_observe"},
            {"status": Status.ACCEPTED},
        )
        bad_values = (
            {"service": "pop3"},
            {"desired": "disabled"},
            {"state": "disabled"},
            {"state": []},
            {"desired": {}},
            {"revision": None},
            {"revision": True},
            {"revision": -1},
            {"revision": 0},
            {"revision": MAX_INT},
        )
        for index, defect in enumerate((*defects, *({"result_fields": value} for value in bad_values))):
            original = broker.set_service_state

            def invalid(service, state, revision, request_key, context=(original, defect)):
                original, defect = context
                reply = original(service, state, revision, request_key)
                if "result_fields" in defect:
                    return replace(reply, result=reply.result | defect["result_fields"])
                return replace(reply, **defect)

            command = services.ServiceChange("enabled", broker.service_revision, f"invalid-{index}")
            with (
                mock.patch.object(broker, "set_service_state", side_effect=invalid),
                mock.patch.object(broker, "observe_service", wraps=broker.observe_service) as observed,
                pytest.raises(services.ServiceError) as error,
            ):
                services.set_state(management, broker, "clamav", command)
            check.assertEqual((error.value.status, error.value.code), (503, "service_uncertain"))
            check.assertNotIn("private diagnostic", error.value.detail)
            observed.assert_called_once_with("clamav")
        check.assertEqual(
            rows(path, "SELECT DISTINCT result FROM audit WHERE kind = 'service.set_state'"), [("started",)]
        )
