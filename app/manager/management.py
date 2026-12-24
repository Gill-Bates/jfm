#
# app/manager/management.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Application functions for tenants, domains, mailboxes and aliases, shared by the REST and GUI adapters."""

import asyncio
import hashlib
import re
import sqlite3
import unicodedata

from app.broker import projections
from app.broker.fields import DOMAIN, MAX_INT, is_id

from . import mailsize
from .passwords import MAX_PASSWORD, MIN_PASSWORD, Passwords, acceptable_password
from .render import MAX_ALIAS_TARGETS, ROLE_ADDRESSES, LimitError, State, deliveries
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
    DomainCommand,
    DuplicateNameError,
    EnabledCommand,
    IdempotencyConflictError,
    MailboxCommand,
    MailSizeCommand,
    ManagementStore,
    NotFoundError,
    PasswordCommand,
    RevisionConflictError,
    RoleAddressError,
    check_local_part,
)

PAGE_LIMIT = 50
# (expected tenant revision, idempotency key)
Change = tuple[int, str]
MAX_PAGE_LIMIT = 100
SCHEME = "{ARGON2ID}"
_REASON = re.compile(r"[a-z_]{1,64}")
_ERRORS = {
    "not_found": (404, "Not found"),
    "invalid": (422, "Invalid value"),
    "stale_revision": (409, "The tenant was changed in the meantime. Reload and try again."),
    "idempotency_conflict": (409, "This request key belongs to a different change."),
    "password_replaced": (409, "This password change was recorded, and the password was changed again since."),
    "duplicate_name": (409, "This name is already in use."),
    "capacity_limit": (409, "The installation would not fit the mail engines with this change."),
    "mandatory_address_dependency": (409, "A mandatory role address would not be delivered."),
    "alias_in_use": (409, "Other aliases still use this address."),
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


def _checked(tenant_id: str, *others: str) -> None:
    if not all(is_id(value) for value in (tenant_id, *others)):
        raise ManagementError("not_found")


def _check_change(expected_revision: int, idempotency_key: str) -> None:
    if not is_id(idempotency_key):
        raise _invalid("idempotency_key", "Invalid request key")
    if not 0 <= expected_revision <= MAX_INT:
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


_STALE_SETTINGS = "The settings were changed in the meantime. Check them and try again."


class Management:
    """Callers are authorised installation administrators; the tenant always comes from the path."""

    def __init__(self, store: ManagementStore, passwords: Passwords):
        self.store = store
        self.passwords = passwords
        # A replay running beside its first creation must find it, not collide with it.
        self._tenant_creation = asyncio.Lock()

    def tenant(self, tenant_id: str) -> dict:
        _checked(tenant_id)
        found = self.store.tenant(tenant_id)
        if found is None:
            raise ManagementError("not_found")
        return found

    def list_tenants(self, after: str = "", limit: int = PAGE_LIMIT) -> dict:
        return _page(self.store.tenants(after=after, limit=limit + 1), limit, "name")

    def tenant_choices(self) -> list[dict]:
        """All tenants, for a picker that must hold the shown one."""
        return self.store.tenants(limit=-1)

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

    def list_domains(self, tenant_id: str, after: str = "", limit: int = PAGE_LIMIT) -> dict:
        tenant = self.tenant(tenant_id)
        rows = self.store.domain_page(tenant_id, after=after, limit=limit + 1)
        page = _page(rows, limit, "name")
        jobs = self.store.latest_operations(tenant_id, [row["id"] for row in page["items"]])
        state, enabled = self.store.tenant_state(tenant_id)
        aliases = self.store.role_aliases(tenant_id)
        mailboxes = self.store.role_mailboxes(tenant_id)
        page["items"] = [
            {
                "id": row["id"],
                "name": row["name"],
                "enabled": bool(row["enabled"]),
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

    def list_mailboxes(self, tenant_id: str, after: str = "", limit: int = PAGE_LIMIT) -> dict:
        tenant = self.tenant(tenant_id)
        rows = self.store.mailbox_page(tenant_id, after=after, limit=limit + 1)
        page = _page(rows, limit, "address")
        ids = [value for row in page["items"] for value in (row["id"], row["domain_id"])]
        jobs = self.store.latest_operations(tenant_id, ids)
        state, enabled = self.store.tenant_state(tenant_id)
        delivery = self._role_delivery(state, enabled, [domain["name"] for domain in self.store.domains(tenant_id)])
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
                    "enabled": bool(row["enabled"]),
                    "has_password": bool(row["has_password"]),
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
        _checked(tenant_id, alias_id)
        command = AliasTargetsCommand(
            tenant_id, alias_id, canonical_targets(targets), expected_revision, idempotency_key
        )
        return self._commit(command, self.store.set_alias_targets)

    def delete_alias(self, tenant_id: str, alias_id: str, expected_revision: int, idempotency_key: str) -> dict:
        _check_change(expected_revision, idempotency_key)
        _checked(tenant_id, alias_id)
        command = DeleteCommand(tenant_id, alias_id, expected_revision, idempotency_key)
        return self._commit(command, self.store.delete_alias)

    def _new_address(self, tenant_id: str, domain_id: str, local_part: str) -> tuple[str, str]:
        """The checked domain and local part of a mailbox or alias to create."""
        _checked(tenant_id, domain_id)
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
        return {
            "revision": found["revision"],
            "mail_size": {
                "attachment_mb": mailsize.attachment_mb(size),
                "message_bytes": size,
                "default": stored is None,
                "min_mb": mailsize.MIN_ATTACHMENT_MB,
                "max_mb": mailsize.attachment_mb(limit),
                "ceiling_bytes": limit,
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

    def operation(self, tenant_id: str, operation_id: str) -> dict:
        _checked(tenant_id, operation_id)
        try:
            found = self.store.operation_state(tenant_id, operation_id)
        except NotFoundError:
            raise ManagementError("not_found") from None
        return {"operation_id": operation_id, "state": found["state"], "reason": _reason(found["reason"])}

    def _commit(self, command, apply) -> dict:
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
            raise _alias_refusal(error) from None
        except RoleAddressError as error:
            raise _role_refusal(command, error.addresses) from None
        except sqlite3.IntegrityError as error:
            if error.sqlite_errorname != "SQLITE_CONSTRAINT_UNIQUE":
                raise
            raise ManagementError("duplicate_name", field="name") from None
        return self._answer(command.tenant_id, result)

    def _answer(self, tenant_id: str, result: ChangeResult) -> dict:
        return {
            "resource_id": result.resource_id,
            "revision": result.revision,
            "operation": self.operation(tenant_id, result.operation_id),
        }

    def create_domain(self, tenant_id: str, name: str, expected_revision: int, idempotency_key: str) -> dict:
        _check_change(expected_revision, idempotency_key)
        self.tenant(tenant_id)
        domain_id = _derived_id("domain", tenant_id, idempotency_key)
        command = DomainCommand(tenant_id, domain_id, canonical_domain(name), expected_revision, idempotency_key)
        return self._commit(command, self.store.add_domain)

    def create_mailbox(self, tenant_id: str, domain_id: str, local_part: str, quota_bytes: int, change: Change) -> dict:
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
        )
        return self._commit(command, self.store.add_mailbox)

    def set_domain_enabled(
        self, tenant_id: str, domain_id: str, enabled: bool, expected_revision: int, idempotency_key: str
    ) -> dict:
        _check_change(expected_revision, idempotency_key)
        _checked(tenant_id, domain_id)
        command = EnabledCommand(tenant_id, domain_id, enabled, expected_revision, idempotency_key)
        return self._commit(command, self.store.set_domain_enabled)

    def set_mailbox_enabled(
        self, tenant_id: str, mailbox_id: str, enabled: bool, expected_revision: int, idempotency_key: str
    ) -> dict:
        _check_change(expected_revision, idempotency_key)
        _checked(tenant_id, mailbox_id)
        command = EnabledCommand(tenant_id, mailbox_id, enabled, expected_revision, idempotency_key)
        return self._commit(command, self.store.set_mailbox_enabled)

    async def set_mailbox_password(
        self, tenant_id: str, mailbox_id: str, password: str, expected_revision: int, idempotency_key: str
    ) -> dict:
        _check_change(expected_revision, idempotency_key)
        _checked(tenant_id, mailbox_id)
        found = await asyncio.to_thread(self.store.mailbox_page, tenant_id, limit=1, mailbox_id=mailbox_id)
        if not found:
            raise ManagementError("not_found")
        address = found[0]["address"]
        if password.casefold() == address.partition("@")[0] or not acceptable_password(password, address):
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


def _page(rows: list[dict], limit: int, cursor: str) -> dict:
    """`rows` holds one more than `limit` when another page follows."""
    return {"items": rows[:limit], "next": rows[limit - 1][cursor] if len(rows) > limit else None}
