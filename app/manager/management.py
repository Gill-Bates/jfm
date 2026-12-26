#!/usr/bin/env python3
#
# app/manager/management.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Application functions for tenants, domains, mailboxes and aliases, shared by the REST and GUI adapters."""

import asyncio
import copy
import hashlib
import json
import re
import sqlite3
import unicodedata
from contextlib import contextmanager
from dataclasses import replace
from http import HTTPStatus

from app.broker import projections
from app.broker.fields import DOMAIN, MAX_INT, SELECTOR, is_id

from . import audit, mailsize
from .access import (
    ABSOLUTE_SECONDS,
    IDLE_SECONDS,
    SESSION_DAYS,
    Actor,
    Need,
    RefusalError,
    allows,
    authorize,
    session_grant,
)
from .passwords import MAX_PASSWORD, MIN_PASSWORD, Passwords, acceptable_password
from .render import MAX_ALIAS_TARGETS, ROLE_ADDRESSES, LimitError, State, deliveries
from .settings import URL_RULE, Settings
from .store import (
    MAX_ADDRESS,
    MAX_DOMAIN_NAME,
    MAX_TENANT_NAME,
    UNSETTLED,
    AliasCommand,
    AliasError,
    AliasTargetsCommand,
    ChangeResult,
    DeleteCommand,
    DomainCatchallCommand,
    DomainCommand,
    DomainSigningCommand,
    DuplicateNameError,
    EnabledCommand,
    IdempotencyConflictError,
    MailboxCommand,
    MailboxReceptionCommand,
    MailboxSendLimitsCommand,
    MailSizeCommand,
    ManagementStore,
    NotFoundError,
    PasswordCommand,
    ReceptionError,
    RevisionConflictError,
    RoleAddressError,
    SettingsChange,
    check_local_part,
    smtp_addresses,
)

PAGE_LIMIT = 50
# (expected tenant revision, idempotency key)
Change = tuple[int, str]
MAX_PAGE_LIMIT = 100
MAX_PAGE_CURSOR = 320
SCHEME = "{ARGON2ID}"
# After these the broker may or may not have made the change.
_OUTCOME_OPEN = frozenset({"dkim_uncertain", "dkim_unresolved", "dkim_unavailable", "setup_uncertain"})
_REASON = re.compile(r"[a-z_]{1,64}")
_ERRORS = {
    "not_found": (404, "Not found"),
    "last_administrator": (409, "The last administrator of the installation cannot be changed this way."),
    "no_pending_address": (409, "No change waits for confirmation at this address. It may have expired."),
    "invalid": (422, "Invalid value"),
    "stale_revision": (409, "The tenant was changed in the meantime. Reload and try again."),
    "idempotency_conflict": (409, "This request key belongs to a different change."),
    "password_replaced": (409, "This password change was recorded, and the password was changed again since."),
    "duplicate_name": (409, "This name is already in use."),
    "capacity_limit": (409, "The installation would not fit the mail engines with this change."),
    "mandatory_address_dependency": (409, "A mandatory role address would not be delivered."),
    "alias_in_use": (409, "Other aliases still use this address."),
    "alias_receive_blocked": (409, "An alias and a send-only mailbox cannot be combined. Nothing was changed."),
    "catchall_in_use": (409, "Clear or replace the domain catch-all before changing its mailbox."),
    "catchall_target_unavailable": (409, "Select an enabled mailbox with a password that can receive mail."),
    "dkim_selector_exists": (409, "A key with this selector already exists. Choose another selector."),
    "dkim_domain_full": (409, "This domain has the maximum of 4 keys, retired keys included."),
    "dkim_installation_full": (409, "The installation has the maximum number of DKIM keys."),
    "dkim_key_referenced": (409, "The mail filter still uses this key, so it cannot be retired."),
    "dkim_unverifiable": (409, "Whether the mail filter uses this key cannot be verified. Nothing was changed."),
    "dkim_busy": (409, "Another change is running. Nothing was changed; try again."),
    "dkim_damaged": (409, "The key directory of this domain is damaged. The operator has to resolve this."),
    "dkim_store_damaged": (409, "The DKIM key store is damaged. The operator has to resolve this."),
    "dkim_not_made": (409, "The change was not made. You can try again."),
    "dkim_unresolved": (503, "The outcome is unknown and the keys are not observable. Reload the page to check."),
    "dkim_generation_failed": (409, "The key could not be generated. Nothing was changed."),
    "dkim_refused": (409, "The privileged service refused the change. Nothing was changed."),
    "dkim_unavailable": (503, "The privileged service gave no usable answer."),
    "dkim_uncertain": (503, "The outcome is unknown: the change may or may not have been made."),
    "setup_capacity": (
        409,
        (
            "The values are installed, but the mail engines have no room for the first mail objects. Delete unused "
            "mailboxes or aliases, then complete the setup."
        ),
    ),
    "setup_sealed": (409, "The setup is finished. These values can no longer be changed here."),
    "setup_refused": (409, "The privileged service refused the values. Nothing was installed."),
    "setup_unavailable": (503, "The privileged service gave no usable answer. Try again shortly."),
    "setup_uncertain": (503, "The outcome is unknown. Repeating is safe: nothing is installed or created twice."),
}
NAMED_ADDRESSES = 3
_UNKNOWN_TARGET = (
    "No mailbox or alias {} in this tenant. External addresses, forwarding, catch-all and plus addressing "
    "are not supported."
)
_ALIAS_RULES = {
    "unknown_target": _UNKNOWN_TARGET,
    "cycle": "These targets lead back to {}.",
    "too_deep": "With these targets the alias chain from {} has more than 8 levels.",
    "too_many_mailboxes": f"With these targets {{}} would deliver to more than {MAX_ALIAS_TARGETS} mailboxes.",
    "too_many_targets": "The installation holds too many alias targets.",
}


class ManagementError(Exception):
    """A refusal with a stable code; `field` names the input it belongs to."""

    def __init__(self, code: str, detail: str | None = None, field: str | None = None):
        self.status, default = _ERRORS[code]
        self.code = code
        self.detail = detail or default
        self.field = field
        super().__init__(self.detail)


def _invalid(field: str, detail: str) -> ManagementError:
    return ManagementError("invalid", detail, field)


def canonical_domain(value: str) -> str:
    """Lowercase ASCII; an internationalised name becomes its A-labels, without changing its spelling."""
    name = unicodedata.normalize("NFC", value.strip()).lower().removesuffix(".")
    if not name.isascii():
        try:
            encoded = name.encode("idna")
            # The stdlib codec implements IDNA 2003, which rewrites some letters (for example sharp s).
            same = encoded.decode("idna") == name
        except UnicodeError:
            same = False
        if not same:
            raise _invalid("name", "Enter this internationalised domain in its xn-- form.")
        name = encoded.decode("ascii")
    top = name.rpartition(".")[2]
    if len(name) > MAX_DOMAIN_NAME or not DOMAIN.fullmatch(name) or top.isdigit():
        raise _invalid("name", "Enter a domain such as mail.example: letters, digits, hyphens and at least one dot.")
    return name


def canonical_local_part(value: str) -> str:
    local_part = value.strip().lower()
    try:
        check_local_part(local_part)
    except ValueError:
        raise _invalid(
            "local_part",
            "Use up to 64 of a-z, 0-9 and . _ + -, starting with a letter or digit, without '..' or a final dot.",
        ) from None
    return local_part


def _named(addresses: tuple[str, ...]) -> str:
    more = len(addresses) - NAMED_ADDRESSES
    return ", ".join(addresses[:NAMED_ADDRESSES]) + (f" and {more} more" if more > 0 else "")


def _alias_refusal(error: AliasError) -> ManagementError:
    if error.reason == "alias_in_use":
        detail = f"Nothing was changed. Remove this address from the targets of {_named(error.addresses)} first."
        return ManagementError("alias_in_use", detail)
    return _invalid("targets", _ALIAS_RULES[error.reason].format(_named(error.addresses)))


def _role_refusal(command, addresses: tuple[str, ...]) -> ManagementError:
    if isinstance(command, EnabledCommand) and command.enabled:
        step = "Create a mailbox with a password and point these role addresses to it, then enable the domain."
    else:
        step = "First give these addresses another target that can receive mail."
    detail = f"Nothing was changed: {_named(addresses)} would not be delivered. {step}"
    return ManagementError("mandatory_address_dependency", detail)


def canonical_targets(values: list[str]) -> tuple[str, ...]:
    """Sorted and without repetitions, so that the same list replays."""
    targets = set()
    for value in filter(None, (value.strip() for value in values)):
        local_part, at, domain = value.rpartition("@")
        try:
            address = f"{canonical_local_part(local_part)}@{canonical_domain(domain)}" if at else ""
        except ManagementError:
            address = ""
        if not address:
            raise _invalid("targets", _UNKNOWN_TARGET.format(value[:MAX_ADDRESS]))
        targets.add(address)
    if not 1 <= len(targets) <= MAX_ALIAS_TARGETS:
        raise _invalid("targets", f"Enter 1 to {MAX_ALIAS_TARGETS} target addresses.")
    return tuple(sorted(targets))


def _derived_id(*parts: str) -> str:
    """The same request creates the same identifier, so a replay compares equal."""
    return hashlib.sha256("\x00".join(parts).encode()).hexdigest()[:32]


def _check_change(expected_revision: int, idempotency_key: str) -> None:
    if not is_id(idempotency_key):
        raise _invalid("idempotency_key", "Invalid request key")
    if type(expected_revision) is not int or not 0 <= expected_revision <= MAX_INT:
        raise _invalid("expected_revision", "Invalid revision")


def _reason(value: str | None) -> str | None:
    """A stable code only: the engine prefix and any free text stay inside."""
    if value is None:
        return None
    code = value.rpartition(":")[2]
    return code if _REASON.fullmatch(code) else "refused"


def _job_state(job: dict) -> tuple[str, str | None] | None:
    """None once transferred."""
    if job["status"] == "completed":
        return None
    error = job["last_error"]
    if error is None:
        return "pending", None
    reason = _reason(error)
    return ("unconfirmed" if reason in UNSETTLED else "failed"), reason


def _effect(own: dict | None, parent: dict | None, blockers: list[str]) -> dict:
    jobs = [job for job in (own, parent) if job]
    open_states = [state for job in jobs if (state := _job_state(job))]
    for wanted in ("failed", "unconfirmed", "pending"):
        for state, reason in open_states:
            if state == wanted:
                return {"state": state, "reason": reason}
    # A newer change of the domain makes the outcome recorded for the mailbox outdated.
    current = own and (parent is None or own["revision"] >= parent["revision"])
    reason = blockers[0] if blockers else _reason(own["outcome"]) if current else None
    return {"state": "not_effective" if reason else "effective", "reason": reason}


CONFIRM_SECONDS = 300
_STALE_SETTINGS = "The settings were changed in the meantime. Check them and try again."


def _public_url(value: str) -> str:
    try:
        origin = Settings.parse(value).public_origin
    except ValueError as error:
        raise _invalid("public_url", str(error)) from None
    if origin is None:
        raise _invalid("public_url", URL_RULE)
    return origin


def proxy_settings(proxies: list[str]) -> Settings:
    try:
        return Settings.parse(None, proxies)
    except ValueError as error:
        raise _invalid("trusted_proxies", str(error)) from None


def _proxies(proxies: list[str]) -> list[str]:
    return sorted(map(str, proxy_settings(proxies).trusted_proxies))


class Management:
    """The guard checks the role; `acting` binds the caller, whose scope is checked here and in the store."""

    def __init__(self, store: ManagementStore, passwords: Passwords):
        self.store = store
        self.passwords = passwords
        # None sees every tenant.
        self.limited_to: str | None = None
        # Whether the audit entry of this request's broker change exists.
        self.recorded = False
        # A replay running beside its first creation must find it, not collide with it.
        self._tenant_creation = asyncio.Lock()

    @staticmethod
    def derived_id(*parts: str) -> str:
        """The identifier a create request with these parts gets, known before it is made."""
        return _derived_id(*parts)

    def acting(self, actor: Actor, *, all_tenants: bool) -> Management:
        bound = copy.copy(self)
        bound.store = self.store.acting(actor)
        bound.limited_to = None if all_tenants else actor.user_id
        return bound

    def _bound(self) -> None:
        """A route that forgot `acting` reads no tenant and changes nothing."""
        if self.store.actor is None:
            raise RefusalError(403, "Not permitted")

    def _checked(self, tenant_id: str, *others: str) -> None:
        """A tenant outside the scope answers like an unknown one."""
        if not all(is_id(value) for value in (tenant_id, *others)):
            raise ManagementError("not_found")
        self._bound()
        if self.limited_to is None:
            return
        with self.store.transaction() as connection:
            visible = authorize(connection, self.store.actor, Need.READ, tenant_id)
        if not visible:
            raise ManagementError("not_found")

    @contextmanager
    def broker_change(
        self,
        need: Need,
        kind: str,
        target: str,
        tenant_id: str | None = None,
        *,
        domain: tuple[str, str] | None = None,
    ):
        """Authorise and record a change as started; without that entry the broker is not called."""
        with self.store.transaction() as connection:
            if not authorize(connection, self.store.actor, need, tenant_id):
                raise ManagementError("not_found")
            if domain is not None:
                source = connection.execute("SELECT tenant_id, name FROM domains WHERE id = ?", (domain[0],)).fetchone()
                if source is None or tuple(source) != (tenant_id, domain[1]):
                    raise ManagementError("not_found")
            seq = audit.record(connection, self.store.actor, audit.Entry(kind, target, tenant_id, result="started"))
        self.recorded = True
        try:
            yield
        except RefusalError:
            # The permission was lost before anything was sent.
            self._complete(seq, "refused")
            raise
        except ManagementError as error:
            if error.code not in _OUTCOME_OPEN:
                self._complete(seq, "failed" if error.status >= HTTPStatus.INTERNAL_SERVER_ERROR else "refused")
            raise
        self._complete(seq, "accepted")

    def _complete(self, seq: int, result: str) -> None:
        with self.store.transaction() as connection:
            audit.complete(connection, seq, result, int(self.store.actor.clock()))

    def record(self, kind: str, target: str = "", tenant_id: str | None = None) -> None:
        """An accepted change that has no transaction of its own."""
        self._bound()
        with self.store.transaction() as connection:
            audit.record(connection, self.store.actor, audit.Entry(kind, target, tenant_id))

    def record_refusal(self, kind: str, status: int, target: str, tenant_id: str | None, domain_id: str | None) -> None:
        """Label only a currently authorized request scope, with canonical resources bound to the source domain."""
        with self.store.transaction() as connection:
            named = tenant_id is not None or domain_id is not None
            if domain_id is not None:
                source = (
                    connection.execute("SELECT tenant_id FROM domains WHERE id = ?", (domain_id,)).fetchone()
                    if is_id(domain_id)
                    else None
                )
                tenant_id = source[0] if source else None
            tenant_id = self._visible(connection, tenant_id)
            target = audit.label(connection, target, tenant_id, domain_id) if not named or tenant_id else ""
            result = "failed" if status >= HTTPStatus.INTERNAL_SERVER_ERROR else "refused"
            entry = audit.Entry(kind, target, tenant_id, result=result, pool="refused")
            audit.record(connection, self.store.actor, entry)

    def _visible(self, connection, tenant_id: str | None) -> str | None:
        """A tenant outside the caller's scope is not named to that tenant's administrators."""
        if not tenant_id:
            return None
        try:
            visible = authorize(connection, self.store.actor, Need.ACCOUNT, tenant_id)
        except RefusalError:
            return None
        found = connection.execute("SELECT 1 FROM tenants WHERE id = ?", (tenant_id,)).fetchone()
        return tenant_id if visible and found else None

    def audit_entries(self, filters: dict, limit: int = audit.PAGE) -> list[dict]:
        with self.store.transaction() as connection:
            authorize(connection, self.store.actor, Need.AUDIT)
            return audit.entries(connection, self.limited_to, filters, limit)

    def tenant(self, tenant_id: str) -> dict:
        self._checked(tenant_id)
        found = self.store.tenant(tenant_id)
        if found is None:
            raise ManagementError("not_found")
        return found

    def list_tenants(self, after: str = "", limit: int = PAGE_LIMIT) -> dict:
        self._bound()
        return _page(self.store.tenants(after=after, limit=limit + 1, user_id=self.limited_to), limit, "name")

    def tenant_choices(self) -> list[dict]:
        """All tenants in scope, for a picker that must hold the shown one."""
        self._bound()
        return self.store.tenants(limit=-1, user_id=self.limited_to)

    def domain_choices(self, tenant_id: str) -> list[dict]:
        self.tenant(tenant_id)
        return self.store.domains(tenant_id)

    def mailbox_choices(self, tenant_id: str) -> list[str]:
        """The mailboxes that can receive mail once their domain is enabled."""
        self.tenant(tenant_id)
        return sorted(row[2] for row in self.store.tenant_state(tenant_id)[0].mailboxes)

    def _role_delivery(self, state: State, enabled: set[str], names: list[str]) -> dict[str, list[str]] | None:
        """The mailboxes behind each deliverable role address of `names`; None when that cannot be told."""
        found = deliveries(state, enabled, {f"{role}@{name}" for name in names for role in ROLE_ADDRESSES})
        return None if sum(map(len, found.values())) > projections.MAX_TOTAL_TARGETS else found

    def _missing_roles(self, state: State, enabled: set[str], name: str) -> list[str] | None:
        """Role addresses of `name` that are not delivered, or for a disabled domain would not be once enabled."""
        found = self._role_delivery(state, enabled | {name}, [name])
        return None if found is None else [role for role in ROLE_ADDRESSES if f"{role}@{name}" not in found]

    async def create_tenant(self, name: str, idempotency_key: str) -> dict:
        _check_change(0, idempotency_key)
        name = unicodedata.normalize("NFC", name).strip()
        if not name or len(name) > MAX_TENANT_NAME or not name.isprintable():
            raise _invalid("name", f"Enter a name of 1 to {MAX_TENANT_NAME} characters.")
        tenant_id = _derived_id("tenant", idempotency_key)
        # A replay returns the tenant without reaching the store's own check.
        await asyncio.to_thread(self._authorize_install)
        async with self._tenant_creation:
            found = await asyncio.to_thread(self.store.tenant, tenant_id)
            if found:
                if found["name"] != name:
                    raise ManagementError("idempotency_conflict")
                return found
            try:
                await asyncio.to_thread(self.store.create_tenant, tenant_id, name)
            except DuplicateNameError:
                raise ManagementError("duplicate_name", field="name") from None
            return await asyncio.to_thread(self.store.tenant, tenant_id)

    def _authorize_install(self) -> None:
        with self.store.transaction() as connection:
            authorize(connection, self.store.actor, Need.INSTALL)

    def list_domains(self, tenant_id: str, after: str = "", limit: int = PAGE_LIMIT) -> dict:
        tenant = self.tenant(tenant_id)
        rows = self.store.domain_page(tenant_id, after=after, limit=limit + 1)
        page = _page(rows, limit, "name")
        jobs = self.store.latest_operations(tenant_id, [row["id"] for row in page["items"]])
        state, enabled = self.store.tenant_state(tenant_id)
        aliases = self.store.role_aliases(tenant_id)
        mailboxes = self.store.role_mailboxes(tenant_id)
        with self.store.transaction() as connection:
            writable = self.store.actor.system or allows(*session_grant(connection, self.store.actor)[:2], Need.WRITE)
        page["items"] = [
            {
                "id": row["id"],
                "name": row["name"],
                "enabled": bool(row["enabled"]),
                "catchall_mailbox_id": row["catchall_mailbox_id"],
                "catchall_available": bool(row["enabled"] and row["catchall_mailbox_id"]),
                "allowed_actions": ["Select catch-all"] if writable else [],
                "missing_role_addresses": self._missing_roles(state, enabled, row["name"]),
                "role_mailboxes": [role for role in ROLE_ADDRESSES if f"{role}@{row['name']}" in mailboxes],
                "role_aliases": {
                    role: aliases[f"{role}@{row['name']}"]
                    for role in ROLE_ADDRESSES
                    if f"{role}@{row['name']}" in aliases
                },
                "effect": _effect(jobs.get(row["id"]), None, [] if row["enabled"] else ["domain_disabled"]),
            }
            for row in page["items"]
        ]
        return {**page, "revision": tenant["revision"]}

    def _check_domain_read(self, after: str, limit: int, domain_id: str | None = None) -> None:
        self._bound()
        if domain_id is not None and not is_id(domain_id):
            raise ManagementError("not_found")
        if type(limit) is not int or not 1 <= limit <= MAX_PAGE_LIMIT:
            raise _invalid("limit", "Invalid page size")
        if not isinstance(after, str) or len(after) > MAX_PAGE_CURSOR:
            raise _invalid("after", "Invalid page cursor")

    def _domain_metadata(self, row: dict, context: dict) -> dict:
        row = row.copy()
        own = context[row.pop("tenant_id")]
        roles = {role["address"]: role for role in own["roles"]}
        row["enabled"] = bool(row["enabled"])
        return row | {
            "allowed_actions": ["Set enabled", "Select catch-all", "Create mailbox", "Create alias"]
            if own["writable"]
            else [],
            "catchall_available": bool(row["enabled"] and row["catchall_mailbox_id"]),
            "missing_role_addresses": self._missing_roles(own["state"], own["enabled"], row["name"]),
            "role_mailboxes": [
                role for role in ROLE_ADDRESSES if roles.get(f"{role}@{row['name']}", {}).get("kind") == "mailbox"
            ],
            "role_aliases": {
                role: roles[f"{role}@{row['name']}"]["id"]
                for role in ROLE_ADDRESSES
                if roles.get(f"{role}@{row['name']}", {}).get("kind") == "alias"
            },
            "effect": _effect(own["jobs"].get(row["id"]), None, [] if row["enabled"] else ["domain_disabled"]),
        }

    def list_domain_catalog(self, query: str = "", after: str = "", limit: int = PAGE_LIMIT) -> dict:
        self._check_domain_read(after, limit)
        if not isinstance(query, str) or len(query) > MAX_DOMAIN_NAME:
            raise _invalid("q", "Search must have at most 253 characters")
        query = unicodedata.normalize("NFC", query.strip()).lower()
        if not query.isascii():
            query = canonical_domain(query)
        page = self.store.list_domain_catalog(query, after, limit)
        context = page.pop("context")
        page["items"] = [self._domain_metadata(row, context) for row in page["items"]]
        return page

    def domain_view(self, domain_id: str) -> dict:
        self._check_domain_read("", PAGE_LIMIT, domain_id)
        try:
            page = self.store.domain_view(domain_id)
        except NotFoundError:
            raise ManagementError("not_found") from None
        return self._domain_metadata(page["items"][0], page["context"])

    def dns_monitor_view(self, domain_id: str) -> dict:
        self._check_domain_read("", PAGE_LIMIT, domain_id)
        try:
            return self.store.dns_monitor_view(domain_id)
        except NotFoundError:
            raise ManagementError("not_found") from None

    def request_dns_check(self, domain_id: str) -> dict:
        self._check_domain_read("", PAGE_LIMIT, domain_id)
        try:
            return self.store.request_dns_check(domain_id)
        except NotFoundError:
            raise ManagementError("not_found") from None

    def dkim_source(self, domain_id: str, need: Need, expected: tuple[str, str] | None = None) -> tuple[str, str, bool]:
        """Resolve only the stored source, with current authority and an optional immutable identity."""
        self._check_domain_read("", PAGE_LIMIT, domain_id)
        with self.store.transaction() as connection:
            source = connection.execute("SELECT tenant_id, name FROM domains WHERE id = ?", (domain_id,)).fetchone()
            if source is None or not authorize(connection, self.store.actor, need, source[0]):
                raise ManagementError("not_found")
            identity = tuple(source)
            if expected is not None and identity != expected:
                raise ManagementError("not_found")
            writable = self.store.actor.system or allows(*session_grant(connection, self.store.actor)[:2], Need.WRITE)
            return *identity, writable

    def set_domain_signing(self, domain_id: str, selector: str | None, change: Change, check_new=None) -> dict:
        _check_change(*change)
        if selector is not None and (not isinstance(selector, str) or not SELECTOR.fullmatch(selector)):
            raise _invalid("selector", "Select an existing key selector.")
        owner, _, _ = self.dkim_source(domain_id, Need.WRITE)
        store = copy.copy(self.store)
        store.command_domain = domain_id
        key = _derived_id("domain-operation", domain_id, change[1])
        command = DomainSigningCommand(owner, domain_id, selector, change[0], key)
        try:
            prior = store.replay_domain_signing(command)
        except IdempotencyConflictError:
            raise ManagementError("idempotency_conflict") from None
        except NotFoundError:
            raise ManagementError("not_found") from None
        if prior is not None:
            return self._answer(owner, prior, domain_id=domain_id)
        if check_new is not None:
            check_new()
        return self._commit(command, store.set_domain_signing, domain_id=domain_id)

    def domain_mailboxes(self, domain_id: str, after: str = "", limit: int = PAGE_LIMIT) -> dict:
        return self._domain_resources(domain_id, "mailboxes", after, limit)

    def domain_aliases(self, domain_id: str, after: str = "", limit: int = PAGE_LIMIT) -> dict:
        return self._domain_resources(domain_id, "aliases", after, limit)

    def _domain_resources(self, domain_id: str, kind: str, after: str, limit: int) -> dict:
        self._check_domain_read(after, limit, domain_id)
        read = self.store.domain_mailboxes if kind == "mailboxes" else self.store.domain_aliases
        try:
            page = read(domain_id, after, limit)
        except NotFoundError:
            raise ManagementError("not_found") from None
        context, domain = page.pop("context"), page.pop("domain")
        own = context[domain["tenant_id"]]
        required = {f"{role}@{domain['name']}" for role in ROLE_ADDRESSES}
        delivered = self._role_delivery(own["state"], own["enabled"], [domain["name"]])
        found = deliveries(own["state"], own["enabled"], {row["address"] for row in page["items"]})
        for row in page["items"]:
            row.pop("tenant_id")
            row["revision"] = domain["revision"]
            row["allowed_actions"] = []
            blockers = [] if domain["enabled"] else ["domain_disabled"]
            if kind == "mailboxes":
                row["allowed_actions"] = (
                    ["Set enabled", "Set reception", "Set send limits", "Set password"] if own["writable"] else []
                )
                blockers += [
                    reason
                    for reason, blocked in (
                        ("mailbox_disabled", not row["enabled"]),
                        ("no_password", not row["has_password"]),
                    )
                    if blocked
                ]
                for field in ("enabled", "has_password", "receive_no_mail", "catch_all"):
                    row[field] = bool(row[field])
                row["send_limits"] = {"per_hour": row.pop("send_per_hour"), "per_day": row.pop("send_per_day")}
                row["role_addresses"] = (
                    None
                    if delivered is None
                    else sorted(role for role in required if row["address"] in delivered.get(role, ()))
                )
                row["reception"] = {
                    "state": "unavailable" if blockers or row["receive_no_mail"] else "ready",
                    "reason": blockers[0] if blockers else "receive_blocked" if row["receive_no_mail"] else None,
                }
            else:
                row["allowed_actions"] = ["Set targets", "Delete"] if own["writable"] else []
                blockers += [] if row["address"] in found else ["no_live_target"]
                local = row["address"].partition("@")[0]
                row["role_address"] = local if local in ROLE_ADDRESSES else None
            row["effect"] = _effect(own["jobs"].get(row["id"]), own["jobs"].get(domain_id), blockers)
        return page | {"revision": domain["revision"]}

    def domain_change(self, domain_id: str, kind: str, resource_id: str, values: dict) -> dict:
        """Canonical path determines the source domain; bodies contain only the action's values."""
        self._check_domain_read("", PAGE_LIMIT, domain_id)
        self._check_domain_read("", PAGE_LIMIT, resource_id or domain_id)
        expected_revision, public_key = values["expected_revision"], values["idempotency_key"]
        _check_change(expected_revision, public_key)
        try:
            source = self.store.domain_view(domain_id)["items"][0]
        except NotFoundError:
            raise ManagementError("not_found") from None
        tenant_id = source["tenant_id"]
        key = _derived_id("domain-operation", domain_id, public_key)
        if kind in ("domain.set_enabled", "mailbox.set_enabled"):
            resource_id = domain_id if kind.startswith("domain.") else resource_id
            command = EnabledCommand(tenant_id, resource_id, values["enabled"], expected_revision, key)
        elif kind == "domain.set_catchall":
            if values["mailbox_id"] is not None and not is_id(values["mailbox_id"]):
                raise ManagementError("not_found")
            command = DomainCatchallCommand(tenant_id, domain_id, values["mailbox_id"], expected_revision, key)
        elif kind == "mailbox.set_reception":
            command = MailboxReceptionCommand(tenant_id, resource_id, values["receive_no_mail"], expected_revision, key)
        elif kind == "mailbox.set_send_limits":
            limits = values["per_hour"], values["per_day"]
            _check_send_limits(*limits)
            command = MailboxSendLimitsCommand(tenant_id, resource_id, *limits, expected_revision, key)
        elif kind in ("alias.create", "mailbox.create"):
            local = canonical_local_part(values["local_part"])
            if len(local) + 1 + len(source["name"]) > MAX_ADDRESS:
                raise _invalid("local_part", f"The address must have at most {MAX_ADDRESS} characters.")
            if kind == "alias.create":
                command = AliasCommand(
                    tenant_id,
                    _derived_id("alias", domain_id, public_key),
                    domain_id,
                    local,
                    canonical_targets(values["targets"]),
                    expected_revision,
                    key,
                )
            else:
                command = self._domain_mailbox_command(source, local, values)
        elif kind in ("alias.set_targets", "alias.delete"):
            command = (
                DeleteCommand(tenant_id, resource_id, expected_revision, key)
                if kind == "alias.delete"
                else AliasTargetsCommand(
                    tenant_id, resource_id, canonical_targets(values["targets"]), expected_revision, key
                )
            )
        else:
            raise _invalid("action", "Unsupported domain change")
        return self._commit(
            command,
            lambda command: self.store.apply_in_domain(domain_id, command, kind),
            domain_name=source["name"],
            domain_id=domain_id,
        )

    @staticmethod
    def _domain_mailbox_command(source: dict, local: str, values: dict) -> MailboxCommand:
        quota = values["quota_bytes"]
        if type(quota) is not int or not 0 <= quota <= MAX_INT:
            raise _invalid("quota_bytes", "Invalid quota")
        limits = (values.get("per_hour"), values.get("per_day"))
        _check_send_limits(*limits)
        return MailboxCommand(
            source["tenant_id"],
            _derived_id("mailbox", source["id"], values["idempotency_key"]),
            source["id"],
            local,
            quota,
            True,
            values["expected_revision"],
            _derived_id("domain-operation", source["id"], values["idempotency_key"]),
            *limits,
        )

    def list_mailboxes(self, tenant_id: str, after: str = "", limit: int = PAGE_LIMIT) -> dict:
        tenant = self.tenant(tenant_id)
        rows = self.store.mailbox_page(tenant_id, after=after, limit=limit + 1)
        page = _page(rows, limit, "address")
        ids = [value for row in page["items"] for value in (row["id"], row["domain_id"])]
        jobs = self.store.latest_operations(tenant_id, ids)
        state, enabled = self.store.tenant_state(tenant_id)
        delivery = self._role_delivery(state, enabled, [domain["name"] for domain in self.store.domains(tenant_id)])
        with self.store.transaction() as connection:
            writable = self.store.actor.system or allows(*session_grant(connection, self.store.actor)[:2], Need.WRITE)
        items = []
        for row in page["items"]:
            blockers = [
                reason
                for reason, blocked in (
                    ("domain_disabled", not row["domain_enabled"]),
                    ("mailbox_disabled", not row["enabled"]),
                    ("no_password", not row["has_password"]),
                )
                if blocked
            ]
            items.append(
                {
                    "id": row["id"],
                    "domain_id": row["domain_id"],
                    "address": row["address"],
                    "quota_bytes": row["quota_bytes"],
                    "send_limits": {"per_hour": row["send_per_hour"], "per_day": row["send_per_day"]},
                    "enabled": bool(row["enabled"]),
                    "has_password": bool(row["has_password"]),
                    "receive_no_mail": bool(row["receive_no_mail"]),
                    "catch_all": bool(row["catch_all"]),
                    "reception": {
                        "state": "unavailable" if blockers or row["receive_no_mail"] else "ready",
                        "reason": blockers[0] if blockers else "receive_blocked" if row["receive_no_mail"] else None,
                    },
                    "allowed_actions": ["Set reception"] if writable else [],
                    "role_addresses": None
                    if delivery is None
                    else sorted(role for role, found in delivery.items() if row["address"] in found),
                    "effect": _effect(jobs.get(row["id"]), jobs.get(row["domain_id"]), blockers),
                }
            )
        return {**page, "items": items, "revision": tenant["revision"]}

    def list_aliases(self, tenant_id: str, after: str = "", limit: int = PAGE_LIMIT) -> dict:
        tenant = self.tenant(tenant_id)
        page = _page(self.store.alias_page(tenant_id, after=after, limit=limit + 1), limit, "address")
        ids = [value for row in page["items"] for value in (row["id"], row["domain_id"])]
        jobs = self.store.latest_operations(tenant_id, ids)
        state, enabled = self.store.tenant_state(tenant_id)
        found = deliveries(state, enabled, {row["address"] for row in page["items"]})
        items = []
        for row in page["items"]:
            blockers = [] if row["address"] in found else ["no_live_target"]
            if not row["domain_enabled"]:
                blockers = ["domain_disabled"]
            local_part = row["address"].partition("@")[0]
            items.append(
                {
                    "id": row["id"],
                    "domain_id": row["domain_id"],
                    "address": row["address"],
                    "targets": row["targets"],
                    "used_by": row["used_by"],
                    "role_address": local_part if local_part in ROLE_ADDRESSES else None,
                    "effect": _effect(jobs.get(row["id"]), jobs.get(row["domain_id"]), blockers),
                }
            )
        return {**page, "items": items, "revision": tenant["revision"]}

    def create_alias(self, tenant_id: str, domain_id: str, local_part: str, targets: list[str], change: Change) -> dict:
        expected_revision, idempotency_key = change
        _check_change(expected_revision, idempotency_key)
        self.tenant(tenant_id)
        domain, local_part = self._new_address(tenant_id, domain_id, local_part)
        command = AliasCommand(
            tenant_id,
            _derived_id("alias", tenant_id, idempotency_key),
            domain,
            local_part,
            canonical_targets(targets),
            expected_revision,
            idempotency_key,
        )
        return self._commit(command, self.store.add_alias)

    def set_alias_targets(self, tenant_id: str, alias_id: str, targets: list[str], change: Change) -> dict:
        expected_revision, idempotency_key = change
        _check_change(expected_revision, idempotency_key)
        self._checked(tenant_id, alias_id)
        command = AliasTargetsCommand(
            tenant_id, alias_id, canonical_targets(targets), expected_revision, idempotency_key
        )
        return self._commit(command, self.store.set_alias_targets)

    def delete_alias(self, tenant_id: str, alias_id: str, expected_revision: int, idempotency_key: str) -> dict:
        _check_change(expected_revision, idempotency_key)
        self._checked(tenant_id, alias_id)
        command = DeleteCommand(tenant_id, alias_id, expected_revision, idempotency_key)
        return self._commit(command, self.store.delete_alias)

    def _new_address(self, tenant_id: str, domain_id: str, local_part: str) -> tuple[str, str]:
        """The checked domain and local part of a mailbox or alias to create."""
        self._checked(tenant_id, domain_id)
        domain = self.store.domain_page(tenant_id, limit=1, domain_id=domain_id)
        if not domain:
            raise ManagementError("not_found", field="domain_id")
        local_part = canonical_local_part(local_part)
        if len(local_part) + 1 + len(domain[0]["name"]) > MAX_ADDRESS:
            raise _invalid("local_part", f"The address must have at most {MAX_ADDRESS} characters.")
        return domain_id, local_part

    def settings(self) -> dict:
        found = self.store.mail_settings()
        limit = mailsize.ceiling()
        stored = found["max_message_bytes"]
        size = mailsize.DEFAULT_MESSAGE_BYTES if stored is None else stored
        addresses = json.loads(found["smtp_sending_addresses"])
        return {
            "revision": found["revision"],
            "smtp_sending_addresses": {
                "addresses": addresses,
                "source": "operator_declared",
                "state": "configured" if addresses else "unknown",
            },
            "session": {
                "days": found["session_days"],
                "choices": list(SESSION_DAYS),
                "default_hours": ABSOLUTE_SECONDS // 3600,
                "idle_minutes": IDLE_SECONDS // 60,
            },
            "mail_size": {
                "attachment_mb": mailsize.attachment_mb(size),
                "message_bytes": size,
                "default": stored is None,
                "min_mb": mailsize.MIN_ATTACHMENT_MB,
                "max_mb": mailsize.attachment_mb(limit),
                "ceiling_bytes": limit,
                "applied_bytes": min(size, limit),
                "applied_attachment_mb": mailsize.attachment_mb(min(size, limit)),
                "effect": _effect(found["job"], None, []) if found["job"] else None,
            },
        }

    def set_mail_size(self, attachment_mb: int, expected_revision: int, idempotency_key: str) -> dict:
        _check_change(expected_revision, idempotency_key)
        highest = mailsize.attachment_mb(mailsize.ceiling())
        if not mailsize.MIN_ATTACHMENT_MB <= attachment_mb <= highest:
            detail = f"Enter a whole number from {mailsize.MIN_ATTACHMENT_MB} to {highest} MB."
            raise _invalid("attachment_mb", detail)
        command = MailSizeCommand(mailsize.message_bytes(attachment_mb), expected_revision, idempotency_key)
        try:
            self.store.set_mail_size(command)
        except RevisionConflictError:
            raise ManagementError("stale_revision", _STALE_SETTINGS) from None
        except IdempotencyConflictError:
            raise ManagementError("idempotency_conflict") from None
        return self.settings()

    def set_session_lifetime(self, days: int | None, expected_revision: int, idempotency_key: str) -> dict:
        """None restores the default; open sessions are cut to the new lifetime, never extended."""
        _check_change(expected_revision, idempotency_key)
        if days is not None and days not in SESSION_DAYS:
            detail = f"Choose {SESSION_DAYS[0]} to {SESSION_DAYS[-1]} days or the default."
            raise _invalid("session_days", detail)
        values = {"session_days": days}
        self._settings_change(SettingsChange("settings.session_lifetime", values, expected_revision, idempotency_key))
        return self.settings()

    def set_smtp_sending_addresses(self, addresses: list[str], expected_revision: int, idempotency_key: str) -> dict:
        _check_change(expected_revision, idempotency_key)
        try:
            canonical = smtp_addresses(addresses)
        except ValueError:
            raise _invalid(
                "smtp_sending_addresses", "Enter at most eight distinct global IPv4 or IPv6 addresses."
            ) from None
        self._settings_change(
            SettingsChange(
                "settings.smtp_sending_addresses",
                {"smtp_sending_addresses": json.dumps(canonical)},
                expected_revision,
                idempotency_key,
            )
        )
        return self.settings()

    def access(self, now: int) -> dict:
        row = self.store.access()
        pending = None
        if row["pending_url"] and now < row["pending_until"]:
            pending = {"url": row["pending_url"], "until": row["pending_until"]}
        proxies = json.loads(row["trusted_proxies"] or "[]")
        return {"public_url": row["public_url"], "pending": pending, "trusted_proxies": proxies}

    def request_public_url(self, value: str, now: int, expected_revision: int, idempotency_key: str) -> None:
        _check_change(expected_revision, idempotency_key)
        address = _public_url(value)
        if address == self.store.access()["public_url"]:
            raise _invalid("public_url", "This is already the address.")
        values = {"pending_url": address, "pending_until": now + CONFIRM_SECONDS}
        change = SettingsChange("settings.public_url_request", values, expected_revision, idempotency_key)
        self._settings_change(replace(change, recorded=("pending_url",)))

    def confirm_public_url(self, address: str, now: int) -> None:
        """`address` is the Origin the confirmation came from."""

        def require(row: dict) -> None:
            if row.get("pending_url") != address or now >= row["pending_until"]:
                raise ManagementError("no_pending_address")

        values = {"public_url": address, "pending_url": None, "pending_until": None}
        self._settings_change(SettingsChange("settings.public_url_confirm", values, require=require))

    def cancel_public_url(self) -> None:
        values = {"pending_url": None, "pending_until": None}
        self._settings_change(SettingsChange("settings.public_url_cancel", values))

    def set_trusted_proxies(self, proxies: list[str], expected_revision: int, idempotency_key: str) -> None:
        _check_change(expected_revision, idempotency_key)
        values = {"trusted_proxies": json.dumps(_proxies(proxies))}
        self._settings_change(SettingsChange("settings.trusted_proxies", values, expected_revision, idempotency_key))

    def operator_change(self, *, public_url: str | None = None, proxies: list[str] | None = None) -> None:
        """A change from the container's command line; it ends any change that waits for confirmation."""
        values: dict = {"pending_url": None, "pending_until": None}
        if public_url is not None:
            values["public_url"] = _public_url(public_url)
        if proxies is not None:
            values["trusted_proxies"] = json.dumps(_proxies(proxies))
        kind = "settings.public_url" if public_url is not None else "settings.trusted_proxies"
        self._settings_change(SettingsChange(kind, values))

    def _settings_change(self, change: SettingsChange) -> None:
        try:
            self.store.change_settings(change)
        except RevisionConflictError:
            raise ManagementError("stale_revision", _STALE_SETTINGS) from None
        except IdempotencyConflictError:
            raise ManagementError("idempotency_conflict") from None

    def operation(self, tenant_id: str, operation_id: str) -> dict:
        self._checked(tenant_id, operation_id)
        try:
            found = self.store.operation_state(tenant_id, operation_id)
        except NotFoundError:
            raise ManagementError("not_found") from None
        return {"operation_id": operation_id, "state": found["state"], "reason": _reason(found["reason"])}

    def domain_operation(self, domain_id: str, operation_id: str) -> dict:
        self._check_domain_read("", PAGE_LIMIT, domain_id)
        if not is_id(operation_id):
            raise ManagementError("not_found")
        try:
            found = self.store.domain_operation(domain_id, operation_id)
        except NotFoundError:
            raise ManagementError("not_found") from None
        return {"operation_id": operation_id, "state": found["state"], "reason": _reason(found["reason"])}

    def _commit(self, command, apply, *, domain_name: str | None = None, domain_id: str | None = None) -> dict:
        try:
            result = apply(command)
        except RevisionConflictError:
            raise ManagementError("stale_revision") from None
        except IdempotencyConflictError:
            raise ManagementError("idempotency_conflict") from None
        except NotFoundError:
            raise ManagementError("not_found") from None
        except DuplicateNameError:
            raise ManagementError("duplicate_name", field="local_part") from None
        except LimitError:
            raise ManagementError("capacity_limit") from None
        except AliasError as error:
            raise self._domain_alias_refusal(error, domain_name) from None
        except RoleAddressError as error:
            if domain_name is not None and any(
                address.rpartition("@")[2] != domain_name for address in error.addresses
            ):
                raise ManagementError("mandatory_address_dependency") from None
            raise _role_refusal(command, error.addresses) from None
        except ReceptionError as error:
            raise ManagementError(error.reason) from None
        except sqlite3.IntegrityError as error:
            if error.sqlite_errorname != "SQLITE_CONSTRAINT_UNIQUE":
                raise
            raise self._name_taken(command) from None
        return self._answer(command.tenant_id, result, domain_id=domain_id)

    @staticmethod
    def _domain_alias_refusal(error: AliasError, domain_name: str | None) -> ManagementError:
        if domain_name is not None and any(address.rpartition("@")[2] != domain_name for address in error.addresses):
            if error.reason == "alias_in_use":
                return ManagementError("alias_in_use")
            return _invalid("targets", "These targets cannot be used. Nothing was changed.")
        return _alias_refusal(error)

    def _name_taken(self, command) -> ManagementError:
        owner = self.store.domain_owner(command.name) if isinstance(command, DomainCommand) else None
        # Nothing about another tenant is told.
        foreign = owner and owner["tenant_id"] != command.tenant_id
        return ManagementError("duplicate_name", "This domain cannot be added here." if foreign else None, "name")

    def _answer(self, tenant_id: str, result: ChangeResult, *, domain_id: str | None = None) -> dict:
        return {
            "resource_id": result.resource_id,
            "revision": result.revision,
            "operation": self.domain_operation(domain_id, result.operation_id)
            if domain_id is not None
            else self.operation(tenant_id, result.operation_id),
        }

    def create_domain(self, tenant_id: str, name: str, expected_revision: int, idempotency_key: str) -> dict:
        _check_change(expected_revision, idempotency_key)
        self.tenant(tenant_id)
        domain_id = _derived_id("domain", tenant_id, idempotency_key)
        command = DomainCommand(tenant_id, domain_id, canonical_domain(name), expected_revision, idempotency_key)
        return self._commit(command, self.store.add_domain)

    def create_domain_direct(self, name: str, idempotency_key: str) -> dict:
        _check_change(0, idempotency_key)
        domain_id = _derived_id("domain", idempotency_key)
        owner_id = _derived_id("domain-owner", idempotency_key)
        command = DomainCommand(owner_id, domain_id, canonical_domain(name), 0, idempotency_key)
        try:
            result = self.store.create_domain_bound(command)
        except IdempotencyConflictError:
            raise ManagementError("idempotency_conflict") from None
        except DuplicateNameError:
            raise ManagementError("duplicate_name", field="name") from None
        except sqlite3.IntegrityError as error:
            if error.sqlite_errorname != "SQLITE_CONSTRAINT_UNIQUE":
                raise
            raise ManagementError("duplicate_name", field="name") from None
        except LimitError:
            raise ManagementError("capacity_limit") from None
        return self._answer(owner_id, result, domain_id=domain_id)

    def create_mailbox(
        self,
        tenant_id: str,
        domain_id: str,
        local_part: str,
        quota_bytes: int,
        change: Change,
        *send_limits: int | None,
    ) -> dict:
        """`send_limits` is per hour and per day; without them the mailbox follows the defaults."""
        per_hour, per_day = send_limits or (None, None)
        _check_send_limits(per_hour, per_day)
        expected_revision, idempotency_key = change
        _check_change(expected_revision, idempotency_key)
        self.tenant(tenant_id)
        domain_id, local_part = self._new_address(tenant_id, domain_id, local_part)
        if not 0 <= quota_bytes <= MAX_INT:
            raise _invalid("quota_bytes", "Enter a quota of 0 (unlimited) or more, within the supported range.")
        command = MailboxCommand(
            tenant_id,
            _derived_id("mailbox", tenant_id, idempotency_key),
            domain_id,
            local_part,
            quota_bytes,
            True,
            expected_revision,
            idempotency_key,
            per_hour,
            per_day,
        )
        return self._commit(command, self.store.add_mailbox)

    def set_domain_enabled(
        self, tenant_id: str, domain_id: str, enabled: bool, expected_revision: int, idempotency_key: str
    ) -> dict:
        _check_change(expected_revision, idempotency_key)
        self._checked(tenant_id, domain_id)
        command = EnabledCommand(tenant_id, domain_id, enabled, expected_revision, idempotency_key)
        return self._commit(command, self.store.set_domain_enabled)

    def set_mailbox_enabled(
        self, tenant_id: str, mailbox_id: str, enabled: bool, expected_revision: int, idempotency_key: str
    ) -> dict:
        _check_change(expected_revision, idempotency_key)
        self._checked(tenant_id, mailbox_id)
        command = EnabledCommand(tenant_id, mailbox_id, enabled, expected_revision, idempotency_key)
        return self._commit(command, self.store.set_mailbox_enabled)

    def set_mailbox_send_limits(
        self, tenant_id: str, mailbox_id: str, limits: tuple[int | None, int | None], change: Change
    ) -> dict:
        expected_revision, idempotency_key = change
        _check_change(expected_revision, idempotency_key)
        self._checked(tenant_id, mailbox_id)
        _check_send_limits(*limits)
        command = MailboxSendLimitsCommand(tenant_id, mailbox_id, *limits, expected_revision, idempotency_key)
        return self._commit(command, self.store.set_mailbox_send_limits)

    def set_mailbox_reception(
        self, tenant_id: str, mailbox_id: str, receive_no_mail: bool, expected_revision: int, idempotency_key: str
    ) -> dict:
        _check_change(expected_revision, idempotency_key)
        self._checked(tenant_id, mailbox_id)
        if type(receive_no_mail) is not bool:
            raise _invalid("receive_no_mail", "Reception state must be boolean.")
        command = MailboxReceptionCommand(tenant_id, mailbox_id, receive_no_mail, expected_revision, idempotency_key)
        return self._commit(command, self.store.set_mailbox_reception)

    def set_domain_catchall(
        self, tenant_id: str, domain_id: str, mailbox_id: str | None, expected_revision: int, idempotency_key: str
    ) -> dict:
        _check_change(expected_revision, idempotency_key)
        self._checked(tenant_id, domain_id)
        if mailbox_id is not None and not is_id(mailbox_id):
            raise ManagementError("not_found")
        command = DomainCatchallCommand(tenant_id, domain_id, mailbox_id, expected_revision, idempotency_key)
        return self._commit(command, self.store.set_domain_catchall)

    async def set_mailbox_password(
        self, tenant_id: str, mailbox_id: str, password: str, expected_revision: int, idempotency_key: str
    ) -> dict:
        _check_change(expected_revision, idempotency_key)
        self._checked(tenant_id, mailbox_id)
        found = await asyncio.to_thread(self.store.mailbox_page, tenant_id, limit=1, mailbox_id=mailbox_id)
        if not found:
            raise ManagementError("not_found")
        address = found[0]["address"]
        if (
            "\0" in password
            or password.casefold() == address.partition("@")[0]
            or not acceptable_password(password, address)
        ):
            raise _invalid(
                "password",
                f"The password must have {MIN_PASSWORD} to {MAX_PASSWORD} characters and differ from the address.",
            )
        replay = (tenant_id, mailbox_id, password, expected_revision, idempotency_key)
        if answered := await self._replayed(*replay):
            return answered
        verifier = SCHEME + await self.passwords.hash(password)
        command = PasswordCommand(tenant_id, mailbox_id, verifier, expected_revision, idempotency_key)
        try:
            return await asyncio.to_thread(self._commit, command, self.store.set_mailbox_password)
        except ManagementError as error:
            # An identical request may have committed while this one was hashing.
            if error.code == "idempotency_conflict" and (answered := await self._replayed(*replay)):
                return answered
            raise

    async def set_domain_mailbox_password(self, domain_id: str, mailbox_id: str, values: dict) -> dict:
        """Canonical password changes retain exact source identity across expensive password work."""
        self._check_domain_read("", PAGE_LIMIT, domain_id)
        self._check_domain_read("", PAGE_LIMIT, mailbox_id)
        expected_revision, public_key = values["expected_revision"], values["idempotency_key"]
        password = values["password"]
        _check_change(expected_revision, public_key)
        key = _derived_id("domain-operation", domain_id, public_key)
        binding = domain_id, mailbox_id, expected_revision

        async def checked() -> dict:
            try:
                return await asyncio.to_thread(self.store.password_change, "", key, domain=binding)
            except NotFoundError:
                raise ManagementError("not_found") from None
            except IdempotencyConflictError:
                raise ManagementError("idempotency_conflict") from None

        async def replay(prior: dict) -> dict | None:
            if prior["request"] is None:
                return None
            verifier = prior["password_hash"]
            if (
                verifier is None
                or hashlib.sha256(verifier.encode()).hexdigest() != prior["request"]["password_fingerprint"]
            ):
                raise ManagementError("password_replaced")
            matched = await self.passwords.verify(verifier.removeprefix(SCHEME), password)
            current = await checked()
            if current["password_hash"] != verifier:
                raise ManagementError("password_replaced")
            if not matched:
                raise ManagementError("idempotency_conflict")
            result, operation = current["result"], current["operation"]
            return {
                "resource_id": result.resource_id,
                "revision": result.revision,
                "operation": {
                    "operation_id": result.operation_id,
                    "state": operation["state"],
                    "reason": _reason(operation["reason"]),
                },
            }

        prior = await checked()
        if answered := await replay(prior):
            return answered
        address = prior["address"]
        if (
            "\0" in password
            or password.casefold() == address.partition("@")[0]
            or not acceptable_password(password, address)
        ):
            raise _invalid(
                "password",
                f"The password must have {MIN_PASSWORD} to {MAX_PASSWORD} characters and differ from the address.",
            )
        verifier = SCHEME + await self.passwords.hash(password)
        current = await checked()
        if answered := await replay(current):
            return answered
        if current["tenant_id"] != prior["tenant_id"] or current["address"] != address:
            raise ManagementError("not_found")
        command = PasswordCommand(prior["tenant_id"], mailbox_id, verifier, expected_revision, key)
        try:
            return await asyncio.to_thread(
                self._commit,
                command,
                lambda command: self.store.apply_in_domain(domain_id, command, "mailbox.set_password"),
                domain_id=domain_id,
            )
        except ManagementError as error:
            if error.code == "idempotency_conflict" and (answered := await replay(await checked())):
                return answered
            raise

    def set_mailbox_verifier(self, tenant_id: str, mailbox_id: str, verifier: str, change: Change) -> dict:
        """An Argon2id verifier made earlier by this manager, for a password that is no longer known."""
        expected_revision, idempotency_key = change
        _check_change(expected_revision, idempotency_key)
        self._checked(tenant_id, mailbox_id)
        command = PasswordCommand(tenant_id, mailbox_id, SCHEME + verifier, expected_revision, idempotency_key)
        return self._commit(command, self.store.set_mailbox_password)

    async def _replayed(
        self, tenant_id: str, mailbox_id: str, password: str, expected_revision: int, idempotency_key: str
    ) -> dict | None:
        """A new salt changes the verifier, so a replay is proven against the stored one, not compared."""
        prior = await asyncio.to_thread(self.store.password_change, tenant_id, idempotency_key)
        if prior is None:
            return None
        request = prior["request"]
        wanted = ("mailbox.set_password", mailbox_id, expected_revision)
        if (request["kind"], request.get("mailbox_id"), request["expected_revision"]) != wanted:
            raise ManagementError("idempotency_conflict")
        verifier = prior["password_hash"]
        if verifier is None or hashlib.sha256(verifier.encode()).hexdigest() != request["password_fingerprint"]:
            raise ManagementError("password_replaced")
        if not await self.passwords.verify(verifier.removeprefix(SCHEME), password):
            raise ManagementError("idempotency_conflict")
        return await asyncio.to_thread(self._answer, tenant_id, prior["result"])


def _check_send_limits(per_hour: int | None, per_day: int | None) -> None:
    for field, value in (("per_hour", per_hour), ("per_day", per_day)):
        if value is not None and (type(value) is not int or not 1 <= value <= projections.MAX_SEND_LIMIT):
            detail = f"Enter a whole number from 1 to {projections.MAX_SEND_LIMIT}, or leave it empty for the default."
            raise _invalid(field, detail)


def _page(rows: list[dict], limit: int, cursor: str) -> dict:
    """`rows` holds one more than `limit` when another page follows."""
    return {"items": rows[:limit], "next": rows[limit - 1][cursor] if len(rows) > limit else None}
