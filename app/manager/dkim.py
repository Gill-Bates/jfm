#!/usr/bin/env python3
#
# app/manager/dkim.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""DKIM keys of one domain of one tenant; the broker is the only record of them."""

import hashlib
import string
from collections.abc import Callable

from app.broker.errors import Code, Reason, Status
from app.broker.fields import SELECTOR, is_domain, is_id

from .access import Need, RefusalError
from .broker import BrokerClient, BrokerReply, BrokerRequestError, BrokerUnavailableError
from .management import Management, ManagementError

# (selector, idempotency key) of one attempt
Attempt = tuple[str, str]
_STRING_LIMIT = 255
_LABEL_LIMIT = 63
_NAME_LIMIT = 253
# Every character of a domain name, in sorting order.
_CHARACTERS = "-." + string.digits + string.ascii_lowercase
_REFUSALS = {
    Reason.SELECTOR_ALREADY_EXISTS: "dkim_selector_exists",
    Reason.DOMAIN_HAS_THE_MAXIMUM_NUMBER_OF_SELECTORS: "dkim_domain_full",
    Reason.INSTALLATION_HAS_THE_MAXIMUM_NUMBER_OF_KEYS: "dkim_installation_full",
    Reason.KEY_IS_REFERENCED_BY_THE_ACTIVE_GENERATION: "dkim_key_referenced",
    Reason.ACTIVE_GENERATION_CANNOT_BE_VERIFIED: "dkim_unverifiable",
    Reason.ANOTHER_CHANGE_IS_RUNNING: "dkim_busy",
    Reason.DKIM_KEY_GENERATION_FAILED: "dkim_generation_failed",
}
# A failed status with one of these says that nothing was changed; any other failure leaves that open.
_UNCHANGED_FAILURES = (Reason.KEY_DIRECTORY_IS_UNSAFE, Reason.DKIM_KEY_GENERATION_FAILED)


def dkim_record(domain: str, selector: str, public_key: str) -> dict:
    """The TXT record to publish; `quoted` is the same value in strings of at most 255 characters."""
    value = f"v=DKIM1; k=rsa; p={public_key}"
    parts = (value[start : start + _STRING_LIMIT] for start in range(0, len(value), _STRING_LIMIT))
    return {
        "name": f"{selector}._domainkey.{domain}",
        "value": value,
        "quoted": " ".join(f'"{part}"' for part in parts),
    }


def proposed_selector(idempotency_key: str) -> str:
    """Derived from the request key alone, so that a repeated request names the same key."""
    return f"jfm-{hashlib.sha256(idempotency_key.encode()).hexdigest()[:8]}"


def _completed(prefix: str) -> str | None:
    """The greatest domain name starting with `prefix`, if there is one."""
    name = prefix
    while True:
        label = len(name) - name.rfind(".") - 1
        longer = name + ("z" if label < _LABEL_LIMIT else ".z")
        if len(longer) > _NAME_LIMIT:
            return name if is_domain(name) else None
        name = longer


def before(domain: str) -> str | None:
    """The greatest domain name sorting before `domain`, so that one observation starts exactly at it."""
    for end in range(len(domain) - 1, -1, -1):
        for character in reversed(_CHARACTERS[: _CHARACTERS.index(domain[end])]):
            found = _completed(domain[:end] + character)
            if found:
                return found
        if is_domain(domain[:end]):
            return domain[:end]
    return None


def domain_name(management: Management, tenant_id: str, domain_id: str) -> str:
    management.tenant(tenant_id)
    found = management.store.domain_page(tenant_id, limit=1, domain_id=domain_id) if is_id(domain_id) else []
    if not found:
        raise ManagementError("not_found")
    return found[0]["name"]


def _entry(domain: str, selector: str, public_key: str, retired_at: str | None) -> dict:
    return {
        "selector": selector,
        "state": "active" if retired_at is None else "retired",
        "retired_at": retired_at,
        "record": dkim_record(domain, selector, public_key),
    }


def _observed(broker: BrokerClient, name: str, check: Callable[[], None] | None = None) -> dict[str, dict]:
    """The keys of one domain by selector, as the broker holds them now."""
    if check is not None:
        check()
    try:
        reply = broker.observe_dkim(before(name))
    except BrokerRequestError, BrokerUnavailableError:
        raise ManagementError("dkim_unavailable") from None
    if check is not None:
        check()
    if reply.status != Status.SUCCEEDED or reply.result is None:
        damaged = reply.error_message == Reason.KEY_DIRECTORY_IS_UNSAFE.message
        raise ManagementError("dkim_store_damaged" if damaged else "dkim_unavailable")
    if name in reply.result["unreadable"]:
        raise ManagementError("dkim_damaged")
    # The reply also holds other domains, whose keys may belong to other tenants.
    return {key["selector"]: key for key in reply.result["keys"] if key["domain"] == name}


def list_keys(management: Management, broker: BrokerClient, tenant_id: str, domain_id: str) -> dict:
    name = domain_name(management, tenant_id, domain_id)
    keys = [
        _entry(name, key["selector"], key["public_key"], key["retired_at"]) for key in _observed(broker, name).values()
    ]
    selector, revision = management.store.domain_signing(domain_id)
    return {
        "domain": name,
        "signing": "pending" if selector else "not_active",
        "active_selector": selector,
        "revision": revision,
        "keys": keys,
    }


def list_domain_keys(management: Management, broker: BrokerClient, domain_id: str) -> dict:
    owner, name, _ = management.dkim_source(domain_id, Need.READ)
    identity = owner, name

    def checked() -> None:
        management.dkim_source(domain_id, Need.READ, identity)

    found = _observed(broker, name, checked)
    _, _, writable = management.dkim_source(domain_id, Need.READ, identity)
    selector, revision = management.store.domain_signing(domain_id)
    keys = [
        _entry(name, key["selector"], key["public_key"], key["retired_at"])
        | {"allowed_actions": ["Retire key"] if writable and key["retired_at"] is None else []}
        for key in found.values()
    ]
    return {
        "domain": name,
        "signing": "pending" if selector else "not_active",
        "active_selector": selector,
        "revision": revision,
        "keys": keys,
        "allowed_actions": ["Create key"] if writable else [],
    }


def activate_domain_key(
    management: Management, broker: BrokerClient, domain_id: str, selector: str | None, change: tuple[int, str]
) -> dict:
    owner, name, _ = management.dkim_source(domain_id, Need.WRITE)

    def check_new():
        if selector is not None:
            found = _observed(broker, name).get(selector)
            if found is None or found["retired_at"] is not None:
                raise ManagementError("dkim_refused", "Select an existing, unretired key of this domain.")
        management.dkim_source(domain_id, Need.WRITE, (owner, name))

    return management.set_domain_signing(domain_id, selector, change, check_new)


def change_domain_key(
    management: Management, broker: BrokerClient, domain_id: str, attempt: Attempt, kind: str
) -> dict:
    selector, key = attempt
    if kind not in ("dkim.create", "dkim.retire"):
        raise ManagementError("invalid", "Unsupported DKIM change")
    owner, name, _ = management.dkim_source(domain_id, Need.WRITE)
    identity = owner, name
    if kind == "dkim.create":
        selector = selector.strip().lower() or proposed_selector(key)
    _checked_request(selector, key)
    broker_key = management.derived_id("dkim-domain", domain_id, key)
    uncertain = False

    def checked() -> None:
        # After dispatch a lost grant or source cannot prove that nothing was changed.
        nonlocal uncertain
        if uncertain:
            raise ManagementError("dkim_uncertain")
        try:
            management.dkim_source(domain_id, Need.WRITE, identity)
        except ManagementError, RefusalError:
            uncertain = True
            raise ManagementError("dkim_uncertain") from None

    with management.broker_change(Need.WRITE, kind, f"{selector}._domainkey.{name}", owner, domain=(domain_id, name)):
        management.dkim_source(domain_id, Need.WRITE, identity)
        try:
            change = _create if kind == "dkim.create" else _retire
            result = change(broker, name, selector, broker_key, checked)
        except ManagementError, RefusalError:
            checked()
            raise
        checked()
        management.store.request_dns_check(domain_id, invalidate=True)
        return result


def _damage(broker: BrokerClient, name: str, check: Callable[[], None] | None = None) -> ManagementError:
    """Why a change met a damaged key directory: this domain's, or elsewhere in the store."""
    try:
        _observed(broker, name, check)
    except ManagementError as error:
        if error.code == "dkim_damaged":
            return ManagementError("dkim_damaged", f"{error.detail} Nothing was changed.")
    return ManagementError("dkim_store_damaged", f"{ManagementError('dkim_store_damaged').detail} Nothing was changed.")


def _succeeded(
    broker: BrokerClient, name: str, reply: BrokerReply, check: Callable[[], None] | None = None
) -> dict | None:
    """The result of a change, or None when the answer leaves its outcome open."""
    if reply.status == Status.SUCCEEDED and reply.result is not None:
        return reply.result
    reason = next((reason for reason in Reason if reason.message == reply.error_message), None)
    if reply.status == Status.REJECTED or (reply.status == Status.FAILED and reason in _UNCHANGED_FAILURES):
        if reason == Reason.NO_SUCH_KEY:
            raise ManagementError("not_found")
        if reason == Reason.KEY_DIRECTORY_IS_UNSAFE:
            raise _damage(broker, name, check)
        if reply.error_code == Code.IDEMPOTENCY_CONFLICT:
            raise ManagementError("idempotency_conflict")
        raise ManagementError(_REFUSALS.get(reason, "dkim_refused"))
    # Still running: only the same request can tell what became of it.
    if reply.status == Status.ACCEPTED:
        raise ManagementError("dkim_uncertain")
    return None


def _resolved(broker: BrokerClient, name: str, selector: str, check: Callable[[], None] | None = None) -> dict | None:
    """The key after a recorded failed or uncertain answer, which the broker repeats for this request key."""
    try:
        return _observed(broker, name, check).get(selector)
    except ManagementError:
        raise ManagementError("dkim_unresolved") from None


def _checked_request(selector: str, idempotency_key: str) -> None:
    if not is_id(idempotency_key):
        raise ManagementError("invalid", "Invalid request key", "idempotency_key")
    if not SELECTOR.fullmatch(selector):
        raise ManagementError(
            "invalid", "Use up to 63 of a-z, 0-9 and '-', starting and ending with a letter or digit.", "selector"
        )


def create_key(management: Management, broker: BrokerClient, tenant_id: str, domain_id: str, attempt: Attempt) -> dict:
    selector, key = attempt
    name = domain_name(management, tenant_id, domain_id)
    selector = selector.strip().lower() or proposed_selector(key)
    _checked_request(selector, key)
    with management.broker_change(Need.WRITE, "dkim.create", f"{selector}._domainkey.{name}", tenant_id):
        result = _create(broker, name, selector, key)
        management.store.request_dns_check(domain_id, invalidate=True)
        return result


def _create(broker: BrokerClient, name: str, selector: str, key: str, check: Callable[[], None] | None = None) -> dict:
    try:
        reply = broker.generate_dkim(name, selector, key)
    except BrokerUnavailableError:
        raise ManagementError("dkim_uncertain") from None
    if check is not None:
        check()
    made = _succeeded(broker, name, reply, check)
    if made is not None and (made.get("domain") != name or made.get("selector") != selector):
        raise ManagementError("dkim_uncertain")
    if made is None:
        found = _resolved(broker, name, selector, check)
        if found is None:
            raise ManagementError("dkim_not_made")
        return _entry(name, selector, found["public_key"], found["retired_at"])
    # A replayed success may describe a key that was retired or deleted since.
    try:
        found = _observed(broker, name, check).get(selector)
    except ManagementError:
        return _entry(name, selector, made["public_key"], None) | {"state": "unknown"}
    if found is None:
        return _entry(name, selector, made["public_key"], None) | {"state": "deleted"}
    return _entry(name, selector, found["public_key"], found["retired_at"])


def retire_key(management: Management, broker: BrokerClient, tenant_id: str, domain_id: str, attempt: Attempt) -> dict:
    selector, key = attempt
    name = domain_name(management, tenant_id, domain_id)
    _checked_request(selector, key)
    with management.broker_change(Need.WRITE, "dkim.retire", f"{selector}._domainkey.{name}", tenant_id):
        result = _retire(broker, name, selector, key)
        management.store.request_dns_check(domain_id, invalidate=True)
        return result


def _retire(broker: BrokerClient, name: str, selector: str, key: str, check: Callable[[], None] | None = None) -> dict:
    try:
        reply = broker.retire_dkim(name, selector, key)
    except BrokerUnavailableError:
        raise ManagementError("dkim_uncertain") from None
    if check is not None:
        check()
    done = _succeeded(broker, name, reply, check)
    if done is not None and (done.get("domain") != name or done.get("selector") != selector):
        raise ManagementError("dkim_uncertain")
    if done is None:
        done = _resolved(broker, name, selector, check)
        if done is None or done["retired_at"] is None:
            raise ManagementError("dkim_not_made")
    return {"selector": selector, "state": "retired", "retired_at": done["retired_at"]}
