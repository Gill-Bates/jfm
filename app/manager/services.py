#!/usr/bin/env python3
#
# app/manager/services.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Installation-wide service controls through the typed privileged broker."""

from dataclasses import dataclass

from app.broker.errors import Code, Status
from app.broker.fields import MAX_INT, is_id

from .access import Need, RefusalError, authorize
from .broker import BrokerClient, BrokerReply, BrokerRequestError, BrokerUnavailableError
from .management import Management, ManagementError

_STATES = frozenset({"running", "disabled", "pending_enable", "pending_disable", "failed", "unknown"})
_ERRORS = {
    "service_invalid": (422, "Invalid service change."),
    "service_unsupported": (404, "This service has no supported switch."),
    "service_confirmation_required": (409, "Confirm disabling this service at the requested revision."),
    "service_stale_revision": (409, "The service was changed in the meantime. Reload and try again."),
    "service_refused": (409, "The privileged service refused the change."),
    "service_uncertain": (503, "The outcome is unknown. Retry the same change with the same request key."),
    "service_unavailable": (503, "The service state is unavailable."),
    "idempotency_conflict": (409, "This request key belongs to a different change."),
}


class ServiceError(ManagementError):
    def __init__(self, code: str):
        self.status, self.detail = _ERRORS[code]
        self.code, self.field = code, None
        Exception.__init__(self, self.detail)


@dataclass(frozen=True)
class DisableConfirmation:
    service: str
    state: str
    expected_revision: int


@dataclass(frozen=True)
class ServiceChange:
    state: str
    expected_revision: int
    idempotency_key: str
    confirmation: DisableConfirmation | None = None

    def validate(self, service: str) -> None:
        if service != "clamav":
            raise ServiceError("service_unsupported")
        if (
            type(self.state) is not str
            or self.state not in {"enabled", "disabled"}
            or type(self.expected_revision) is not int
            or not 0 <= self.expected_revision < MAX_INT
            or not is_id(self.idempotency_key)
        ):
            raise ServiceError("service_invalid")
        confirmation = self.confirmation
        if self.state == "disabled" and (
            not isinstance(confirmation, DisableConfirmation)
            or confirmation.service != service
            or confirmation.state != self.state
            or type(confirmation.expected_revision) is not int
            or confirmation.expected_revision != self.expected_revision
        ):
            raise ServiceError("service_confirmation_required")


def _authorize(management: Management) -> None:
    with management.store.transaction() as connection:
        authorize(connection, management.store.actor, Need.INSTALL)


def _authorize_result(management: Management) -> None:
    try:
        _authorize(management)
    except RefusalError:
        # Dispatch may already have changed the service; withholding its result is not a refusal to apply.
        raise BrokerUnavailableError from None


def _observe(broker: BrokerClient) -> dict:
    reply = broker.observe_service("clamav")
    value = reply.result
    if (
        reply.status != Status.SUCCEEDED
        or not isinstance(value, dict)
        or value.get("service") != "clamav"
        or type(value.get("state")) is not str
        or value.get("state") not in _STATES
        or type(value.get("desired")) is not str
        or value.get("desired") not in {"enabled", "disabled"}
        or (
            value.get("revision") is not None
            and (type(value["revision"]) is not int or not 0 <= value["revision"] <= MAX_INT)
        )
        or "revision" not in value
    ):
        raise BrokerUnavailableError
    return {name: value[name] for name in ("service", "state", "desired", "revision")}


def _metadata(observed: dict) -> dict:
    return observed | {
        "name": "Virus scanner",
        "purpose": "ClamAV scanning and definition updates",
        "switchable": True,
        "default": "disabled",
        "recommended_memory_gb": 8,
        "memory_advice": "Enabling below 8 GB RAM is not recommended, but is allowed.",
        "allowed_actions": ["Set state"],
        "last_change": None,
        "error": "service_unavailable"
        if observed["state"] == "unknown"
        else "service_failed"
        if observed["state"] == "failed"
        else None,
    }


def catalog(management: Management, broker: BrokerClient) -> dict:
    _authorize(management)
    try:
        observed = _observe(broker)
    except BrokerUnavailableError:
        observed = {"service": "clamav", "state": "unknown", "desired": None, "revision": None}
    _authorize(management)
    return {"items": [_metadata(observed)]}


def _result(management: Management, broker: BrokerClient, reply: BrokerReply, change: ServiceChange) -> dict:
    revision = change.expected_revision + 1
    recorded = reply.result
    wanted = "running" if change.state == "enabled" else "disabled"
    pending = "pending_enable" if change.state == "enabled" else "pending_disable"
    if (
        reply.status not in {Status.SUCCEEDED, Status.ACCEPTED}
        or not is_id(reply.operation_id)
        or reply.error_code is not None
        or reply.error_message is not None
        or reply.retry is not None
        or not isinstance(recorded, dict)
        or recorded.get("service") != "clamav"
        or type(recorded.get("revision")) is not int
        or recorded["revision"] != revision
        or recorded.get("desired") != change.state
        or recorded.get("state") != (wanted if reply.status == Status.SUCCEEDED else pending)
    ):
        raise BrokerUnavailableError
    _authorize_result(management)
    observed = _observe(broker)
    _authorize_result(management)
    if (observed["revision"] or 0) < revision:
        raise BrokerUnavailableError
    if observed["revision"] == revision and observed["desired"] != change.state:
        raise BrokerUnavailableError
    state = "superseded" if observed["revision"] > revision else reply.status
    return {"service": _metadata(observed), "operation": {"operation_id": reply.operation_id, "state": state}}


def set_state(management: Management, broker: BrokerClient, service: str, change: ServiceChange) -> dict:
    _authorize(management)
    change.validate(service)
    key = management.derived_id("service-state", change.idempotency_key)
    try:
        with management.broker_change(Need.INSTALL, "service.set_state", service):
            current = _observe(broker)
            # Older revisions still reach the broker's journal lookup, including a lost-response replay.
            if change.expected_revision > (current["revision"] or 0):
                raise ServiceError("service_stale_revision")
            _authorize(management)
            reply = broker.set_service_state(service, change.state, change.expected_revision + 1, key)
            _authorize_result(management)
            if reply.status == Status.REJECTED:
                code = {
                    Code.GENERATION_CONFLICT: "service_stale_revision",
                    Code.IDEMPOTENCY_CONFLICT: "idempotency_conflict",
                }.get(reply.error_code, "service_refused")
                raise ServiceError(code)
            return _result(management, broker, reply, change)
    except BrokerRequestError:
        raise ServiceError("service_invalid") from None
    except BrokerUnavailableError:
        # Leave the existing audit entry open: absence of an answer does not prove rejection.
        raise ServiceError("service_uncertain") from None
