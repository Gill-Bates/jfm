#!/usr/bin/env python3
#
# app/manager/store.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Serialized tenant-scoped commands and durable apply intents, independent of engine I/O."""

import copy
import hashlib
import ipaddress
import json
import re
import sqlite3
import threading
import uuid
from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import asdict, dataclass, replace

from app.broker.fields import MAX_INT, is_id
from app.broker.projections import (
    DEFAULT_SEND_PER_DAY,
    DEFAULT_SEND_PER_HOUR,
    MAX_SEND_LIMIT,
    MAX_TOTAL_TARGETS,
    SCHEMAS,
)

from . import audit
from .access import Actor, Need, RefusalError, allows, authorize, session_grant, session_seconds
from .mailsize import DEFAULT_MESSAGE_BYTES
from .render import (
    MAX_ALIAS_DEPTH,
    MAX_ALIAS_TARGETS,
    ROLE_ADDRESSES,
    State,
    deliveries,
    require_capacity,
    resolve_alias,
)
from .schema import initialize

MAX_LEASE_SECONDS = 300
MAX_SMTP_ADDRESSES = 8
MAX_DNS_CHECKS = 24
MAX_DNS_RESULT_BYTES = 512 * 1024
MAX_TENANT_NAME = 200
MAX_DOMAIN_NAME = 253
MIN_DOMAIN_LABELS = 2
FULL_SYNCHRONOUS = 2
MAX_LOCAL_PART = 64
MAX_ADDRESS = 254
MAX_RETRY_SECONDS = 3600
RETRY_SECONDS = 30
UNSETTLED = frozenset({"unconfirmed", "broker_unavailable"})
_PRUNE_APPLIED = """DELETE FROM generation_attempts AS o WHERE o.state <> 'sending' AND EXISTS (
    SELECT 1 FROM generation_attempts a WHERE a.request_key = ? AND a.engine = o.engine
    AND a.request_key <> o.request_key)"""
# An unconfirmed row survives its retries: that generation may still turn out to be the active one.
_PRUNE_FAILED = """DELETE FROM generation_attempts AS o WHERE o.state = 'not_applied'
    AND o.reason IS NOT 'unconfirmed' AND EXISTS (
    SELECT 1 FROM generation_attempts a WHERE a.request_key = ? AND a.engine = o.engine
    AND a.generation = o.generation AND a.request_key <> o.request_key)"""
_ADDRESS_OWNERS = (
    (
        "mailbox",
        """SELECT r.id FROM mailboxes r JOIN domains d ON d.id = r.domain_id
           WHERE r.tenant_id = ? AND r.local_part = ? AND d.name = ?""",
    ),
    (
        "alias",
        """SELECT r.id FROM aliases r JOIN domains d ON d.id = r.domain_id
           WHERE r.tenant_id = ? AND r.local_part = ? AND d.name = ?""",
    ),
)
_WRITE_SETTINGS = """UPDATE settings SET revision = :revision, max_message_bytes = :max_message_bytes,
    public_url = :public_url, trusted_proxies = :trusted_proxies, pending_url = :pending_url,
    pending_until = :pending_until, session_days = :session_days,
    smtp_sending_addresses = :smtp_sending_addresses"""
_DRAFT_COLUMNS = (
    "id", "version", "host_name", "mail_domain", "responsible", "abuse_target", "password_hash", "tenant_id",
    "created", "retired", "base_revision", "completed_revision", "tls_mode", "acme_directory", "acme_contact",
    "terms_accepted", "install_key", "install_expected", "installed_revision",
)  # fmt: skip
_WRITE_DRAFT = """INSERT OR REPLACE INTO setup_draft(id, version, host_name, mail_domain, responsible, abuse_target,
    password_hash, tenant_id, created, retired, base_revision, completed_revision, tls_mode,
    acme_directory, acme_contact, terms_accepted, install_key, install_expected, installed_revision)
    VALUES (:id, :version, :host_name,
    :mail_domain, :responsible, :abuse_target, :password_hash, :tenant_id, :created, :retired, :base_revision,
    :completed_revision, :tls_mode, :acme_directory, :acme_contact, :terms_accepted, :install_key,
    :install_expected, :installed_revision)"""
_ATTEMPTS = """SELECT request_key, engine, generation, expected_generation, manifest_digest, sequence, state, absent
    FROM generation_attempts"""


def smtp_addresses(values: list[str]) -> list[str]:
    """Canonical operator-declared public egress identities, never network configuration."""
    if not isinstance(values, list) or len(values) > MAX_SMTP_ADDRESSES:
        message = "Enter at most eight distinct public SMTP IP addresses."
        raise ValueError(message)
    addresses = []
    for value in values:
        if not isinstance(value, str) or "%" in value:
            message = "Enter single public IPv4 or IPv6 addresses without a zone."
            raise ValueError(message)
        address = ipaddress.ip_address(value)
        if (
            not address.is_global
            or address.is_multicast
            or address.is_unspecified
            or address.is_loopback
            or address.is_private
            or address.is_reserved
            or address.is_link_local
        ):
            message = "Each SMTP sending address must be a global unicast IP address."
            raise ValueError(message)
        addresses.append(address)
    if len(set(addresses)) != len(addresses):
        message = "SMTP sending addresses must be distinct."
        raise ValueError(message)
    return [str(address) for address in sorted(addresses, key=lambda address: (address.version, int(address)))]


class RevisionConflictError(ValueError):
    """The command is based on a stale tenant revision."""


class IdempotencyConflictError(ValueError):
    """An idempotency key was reused for a different command."""


class NotFoundError(ValueError):
    """The tenant or resource does not exist in this scope."""


class DuplicateNameError(ValueError):
    """The address is taken in the shared mailbox and alias namespace."""


class AliasError(ValueError):
    """An alias command the target rules refuse; `addresses` are the ones the reason is about."""

    def __init__(self, reason: str, message: str, addresses: tuple[str, ...] = ()):
        super().__init__(message)
        self.reason = reason
        self.addresses = addresses


class RoleAddressError(ValueError):
    """The command would enable a domain without, or take from one, a mandatory role address."""

    def __init__(self, addresses: tuple[str, ...]):
        super().__init__("A mandatory role address would not be delivered")
        self.addresses = addresses


class ReceptionError(ValueError):
    """A reception change would invalidate a selection or a stored alias path."""

    def __init__(self, reason: str):
        self.reason = reason
        super().__init__(reason)


class LeaseConflictError(ValueError):
    """A worker no longer owns a live job lease."""


# The one definition of a change that only shrinks what is delivered; a view of this connection only.
_EFFECTS = """CREATE TEMP VIEW IF NOT EXISTS operation_effects AS
   SELECT id, tenant_id, revision, request_json, sequence,
        CASE WHEN json_extract(request_json, '$._delivery_shrinks') IS NOT NULL
        THEN json_extract(request_json, '$._delivery_shrinks') = 1
        ELSE json_extract(request_json, '$.kind') LIKE '%.delete'
        OR (json_extract(request_json, '$.kind') LIKE '%.set_enabled'
            AND json_extract(request_json, '$.enabled') = 0) END AS shrinks
   FROM operations"""
# The one definition of what may be transferred now; both parameters are the current time.
_LEASABLE = """SELECT j.id, j.tenant_id, j.operation_id, o.revision, o.request_json, j.attempts, o.sequence,
   o.shrinks
   FROM outbox_jobs j JOIN operation_effects o ON o.id = j.operation_id AND o.tenant_id IS j.tenant_id
   WHERE (j.status = 'pending' OR (j.status = 'leased' AND j.lease_until <= ?))
   AND j.retry_at <= ?
   AND (o.shrinks OR NOT EXISTS (
       SELECT 1 FROM outbox_jobs earlier JOIN operations prior ON prior.id = earlier.operation_id
       WHERE earlier.tenant_id IS j.tenant_id AND earlier.status <> 'completed'
       AND prior.revision < o.revision
   ))
   ORDER BY j.rowid LIMIT 1"""


def _check_send_limits(*values: int | None) -> None:
    if any(value is not None and (type(value) is not int or not 1 <= value <= MAX_SEND_LIMIT) for value in values):
        message = "Sending limit out of range"
        raise ValueError(message)


def _send_change(old: tuple, new: tuple) -> str:
    def shown(value: int | None) -> str:
        return "default" if value is None else str(value)

    return ", ".join(
        f"per {window} {shown(before)} -> {shown(after)}"
        for window, before, after in zip(("hour", "day"), old, new, strict=True)
    )


@dataclass(frozen=True)
class DomainCommand:
    tenant_id: str
    domain_id: str
    name: str
    expected_revision: int
    idempotency_key: str


class _DomainCreation(DomainCommand):
    """Internal installation-authorized creation, never constructed from a request body."""


@dataclass(frozen=True)
class MailboxCommand:
    tenant_id: str
    mailbox_id: str
    domain_id: str
    local_part: str
    quota_bytes: int
    enabled: bool
    expected_revision: int
    idempotency_key: str
    send_per_hour: int | None = None
    send_per_day: int | None = None


@dataclass(frozen=True)
class MailboxSendLimitsCommand:
    tenant_id: str
    mailbox_id: str
    send_per_hour: int | None
    send_per_day: int | None
    expected_revision: int
    idempotency_key: str


@dataclass(frozen=True)
class MailboxReceptionCommand:
    tenant_id: str
    mailbox_id: str
    receive_no_mail: bool
    expected_revision: int
    idempotency_key: str


@dataclass(frozen=True)
class DomainCatchallCommand:
    tenant_id: str
    domain_id: str
    mailbox_id: str | None
    expected_revision: int
    idempotency_key: str


@dataclass(frozen=True)
class DomainSigningCommand:
    tenant_id: str
    domain_id: str
    selector: str | None
    expected_revision: int
    idempotency_key: str


@dataclass(frozen=True)
class AliasCommand:
    tenant_id: str
    alias_id: str
    domain_id: str
    local_part: str
    targets: tuple[str, ...]
    expected_revision: int
    idempotency_key: str


@dataclass(frozen=True)
class AliasTargetsCommand:
    tenant_id: str
    alias_id: str
    targets: tuple[str, ...]
    expected_revision: int
    idempotency_key: str


@dataclass(frozen=True)
class DeleteCommand:
    tenant_id: str
    resource_id: str
    expected_revision: int
    idempotency_key: str


@dataclass(frozen=True)
class SettingsChange:
    """`values` maps columns of `settings` that the code names; `recorded` limits which of them identify a replay.

    Without a revision the change applies to the present one; `require` may refuse it inside the transaction.
    """

    kind: str
    values: dict
    expected_revision: int | None = None
    idempotency_key: str | None = None
    recorded: tuple[str, ...] | None = None
    require: Callable[[dict], None] | None = None
    # Only a change the mail engines see needs a transfer.
    transfer: bool = False


@dataclass(frozen=True)
class MailSizeCommand:
    max_message_bytes: int
    expected_revision: int
    idempotency_key: str


@dataclass(frozen=True)
class PasswordCommand:
    """`password_hash` is a scheme-prefixed verifier such as `{ARGON2ID}$argon2id$...`, never a password."""

    tenant_id: str
    mailbox_id: str
    password_hash: str
    expected_revision: int
    idempotency_key: str


@dataclass(frozen=True)
class EnabledCommand:
    tenant_id: str
    resource_id: str
    enabled: bool
    expected_revision: int
    idempotency_key: str


@dataclass(frozen=True)
class Attempt:
    """One generation install, recorded before it is sent; `request_key` also names its staged artifact."""

    request_key: str
    engine: str
    generation: int
    expected_generation: int
    manifest_digest: str
    sequence: int
    state: str = "sending"
    # JSON object of `Rendered.absent`, from the snapshot this generation was rendered from.
    absent: str = "{}"


@dataclass(frozen=True)
class ChangeResult:
    """Committed desired state and pending apply intent, not observed engine effectiveness."""

    operation_id: str
    resource_id: str
    revision: int


@dataclass(frozen=True)
class OutboxJob:
    job_id: str
    tenant_id: str
    operation_id: str
    revision: int
    request: dict
    lease_token: str
    lease_until: int
    attempts: int
    sequence: int
    shrinks: bool


def identifier(value: str) -> None:
    if not isinstance(value, str) or not re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", value):
        message = "Invalid management identifier"
        raise ValueError(message)


def check_local_part(value: str) -> None:
    if (
        not isinstance(value, str)
        or len(value) > MAX_LOCAL_PART
        or not re.fullmatch(r"[a-z0-9](?:[a-z0-9_+-]|\.(?=[a-z0-9_+-]))*", value)
    ):
        message = "Unsupported canonical mailbox local part"
        raise ValueError(message)


def check_projected_id(value: str) -> None:
    """Identifiers that reach an engine generation must fit the broker's narrower form."""
    if not is_id(value):
        message = "Invalid management identifier"
        raise ValueError(message)


def check_bool(value: bool) -> None:
    if type(value) is not bool:
        message = "Enabled state must be boolean"
        raise ValueError(message)


def _claim_address(connection, tenant_id: str, domain_id: str, local_part: str) -> str:
    """Return the new address; mailboxes and aliases share one namespace."""
    domain = connection.execute(
        "SELECT name FROM domains WHERE tenant_id = ? AND id = ?", (tenant_id, domain_id)
    ).fetchone()
    if not domain:
        return ""  # the composite foreign key rejects the insert
    address = f"{local_part}@{domain[0]}"
    if len(address) > MAX_ADDRESS or _local_target(connection, tenant_id, address) is not None:
        message = "Address is too long or already in use"
        raise DuplicateNameError(message)
    return address


def _local_target(connection, tenant_id: str, address: str) -> tuple[str, str] | None:
    local_part, _, domain = address.partition("@")
    for kind, statement in _ADDRESS_OWNERS:
        row = connection.execute(statement, (tenant_id, local_part, domain)).fetchone()
        if row:
            return kind, row[0]
    return None


def _alias_targets(connection, tenant_id: str, address: str) -> list[str] | None:
    found = _local_target(connection, tenant_id, address)
    if found is None:
        message = "Alias targets must be existing mailboxes or aliases of the same tenant"
        raise AliasError("unknown_target", message, (address,))
    if found[0] == "mailbox":
        return None
    rows = connection.execute("SELECT target FROM alias_targets WHERE alias_id = ?", (found[1],)).fetchall()
    return [row[0] for row in rows]


def _check_targets(targets: tuple[str, ...]) -> None:
    if (
        not isinstance(targets, tuple)
        or not all(isinstance(target, str) for target in targets)
        or not 1 <= len(targets) <= MAX_ALIAS_TARGETS
        or len(set(targets)) != len(targets)
    ):
        message = "Alias needs distinct targets within the limit"
        raise ValueError(message)


def _referrers(connection, tenant_id: str, address: str) -> list[str]:
    """The aliases that name `address` as a target."""
    rows = connection.execute(
        """SELECT a.local_part || '@' || d.name FROM alias_targets t
           JOIN aliases a ON a.id = t.alias_id JOIN domains d ON d.id = a.domain_id
           WHERE a.tenant_id = ? AND t.target = ? ORDER BY 1""",
        (tenant_id, address),
    ).fetchall()
    return [row[0] for row in rows]


def _check_chain(connection, tenant_id: str, address: str, targets: tuple[str, ...]) -> None:
    """Apply the alias rules to `address` and every alias above it, as if it had `targets`."""

    def targets_of(found: str):
        if found == address:
            return targets
        result = _alias_targets(connection, tenant_id, found)
        if result is None:
            local_part, _, domain = found.partition("@")
            blocked = connection.execute(
                """SELECT 1 FROM mailboxes m JOIN domains d ON d.id = m.domain_id
                   WHERE m.tenant_id = ? AND m.local_part = ? AND d.name = ? AND m.receive_no_mail = 1""",
                (tenant_id, local_part, domain),
            ).fetchone()
            if blocked:
                raise ReceptionError("alias_receive_blocked")
        return result

    seen: set[str] = set()
    waiting = list(targets)
    while waiting:
        found = waiting.pop()
        if found == address:
            message = "Alias must not lead back to itself"
            raise AliasError("cycle", message, (address,))
        if found not in seen:
            seen.add(found)
            waiting.extend(targets_of(found) or ())
    above = {address}
    waiting = [address]
    while waiting:
        for referrer in _referrers(connection, tenant_id, waiting.pop()):
            if referrer not in above:
                above.add(referrer)
                waiting.append(referrer)
    memo: dict = {}
    for name in sorted(above):
        depth, leafs = resolve_alias(name, targets_of, memo)
        if depth > MAX_ALIAS_DEPTH:
            message = "Alias chain is too deep"
            raise AliasError("too_deep", message, (name,))
        if len(leafs) > MAX_ALIAS_TARGETS:
            message = "Alias delivers to too many mailboxes"
            raise AliasError("too_many_mailboxes", message, (name,))


def _check_edge_total(connection, added: int) -> None:
    # Every render walks each stored edge; reusing the broker total as their bound is provisional, not contract.
    if connection.execute("SELECT count(*) FROM alias_targets").fetchone()[0] + added > MAX_TOTAL_TARGETS:
        message = "The installation holds too many alias targets"
        raise AliasError("too_many_targets", message)


def nonnegative(value: int) -> None:
    if type(value) is not int or not 0 <= value <= 2**63 - 1:
        message = "Expected a nonnegative SQLite integer"
        raise ValueError(message)


class ManagementStore:
    """Serialize application commands; the caller configures and closes its toolkit connection.

    Tenant IDs come from the authenticated application context, not a client-supplied scope.
    This data layer is not a replacement for the inbound adapters' authorization.
    """

    def __init__(self, connection: sqlite3.Connection):
        if connection.in_transaction or connection.execute("PRAGMA foreign_keys").fetchone()[0] != 1:
            message = "Management connection must be idle with foreign keys enabled"
            raise ValueError(message)
        if connection.execute("PRAGMA busy_timeout").fetchone()[0] <= 0:
            message = "Management connection requires bounded busy handling"
            raise ValueError(message)
        if connection.execute("PRAGMA synchronous").fetchone()[0] < FULL_SYNCHRONOUS:
            message = "Management connection requires FULL or stronger durability"
            raise ValueError(message)
        self.connection = connection
        self.lock = threading.Lock()
        # Called after a command committed; must not block or raise.
        self.on_commit: Callable[[], None] = lambda: None
        initialize(connection)
        connection.execute(_EFFECTS)
        # Unbound: every change that needs a permission is refused until `acting` names who makes it.
        self.actor: Actor | None = None
        self.command_domain: str | None = None

    def acting(self, actor: Actor) -> ManagementStore:
        """The same store whose changes are authorised for and recorded as `actor`."""
        bound = copy.copy(self)
        bound.actor = actor
        return bound

    def _require_actor(self) -> None:
        """Tenant data is read only for a named actor; who may see which tenant is the caller's check."""
        if self.actor is None:
            raise RefusalError(403, "Not permitted")

    def _require_system(self) -> None:
        """For what spans all tenants: the worker's and the planner's reads and bookkeeping."""
        if self.actor is None or not self.actor.system:
            raise RefusalError(403, "Not permitted")

    @contextmanager
    def transaction(self):
        with self.lock:
            if self.connection.in_transaction:
                message = "Management command requires an idle connection"
                raise ValueError(message)
            self.connection.execute("BEGIN IMMEDIATE")
            try:
                yield self.connection
                self.connection.execute("COMMIT")
            except BaseException:
                if self.connection.in_transaction:
                    self.connection.execute("ROLLBACK")
                raise

    def create_tenant(self, tenant_id: str, name: str) -> None:
        check_projected_id(tenant_id)
        if not isinstance(name, str) or not name.strip() or len(name) > MAX_TENANT_NAME:
            message = "Invalid tenant name"
            raise ValueError(message)
        with self.transaction() as connection:
            authorize(connection, self.actor, Need.INSTALL)
            # The schema has no constraint for this; the write lock makes check and insert one step.
            if connection.execute("SELECT 1 FROM tenants WHERE name = ?", (name,)).fetchone():
                message = "Tenant name is taken"
                raise DuplicateNameError(message)
            connection.execute("INSERT INTO tenants(id, name) VALUES (?, ?)", (tenant_id, name))
            audit.record(connection, self.actor, audit.Entry("tenant.create", name, tenant_id))

    def add_domain(self, command: DomainCommand) -> ChangeResult:
        self._check_domain_name(command.name)

        def insert(connection):
            connection.execute(
                "INSERT INTO domains(id, tenant_id, name, enabled) VALUES (?, ?, ?, 0)",
                (command.domain_id, command.tenant_id, command.name),
            )
            connection.execute("INSERT INTO dns_monitor_jobs(domain_id, due_at) VALUES (?, 0)", (command.domain_id,))

        return self._apply(command, "domain.create", command.domain_id, insert)

    @staticmethod
    def _check_domain_name(name: str) -> None:
        if not isinstance(name, str) or len(name) > MAX_DOMAIN_NAME or name != name.lower():
            message = "Domain must be canonical lowercase ASCII"
            raise ValueError(message)
        labels = name.split(".")
        if len(labels) < MIN_DOMAIN_LABELS or any(
            not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels
        ):
            message = "Invalid canonical domain"
            raise ValueError(message)

    def create_domain_bound(self, command: DomainCommand) -> ChangeResult:
        """Create the private owner and disabled domain in the same change transaction."""
        self._check_domain_name(command.name)
        check_projected_id(command.tenant_id)
        check_projected_id(command.domain_id)
        if type(command.expected_revision) is not int or command.expected_revision != 0:
            message = "Direct creation has no expected revision"
            raise ValueError(message)

        def insert(connection):
            connection.execute(
                "INSERT INTO domains(id, tenant_id, name, enabled) VALUES (?, ?, ?, 0)",
                (command.domain_id, command.tenant_id, command.name),
            )
            connection.execute("INSERT INTO dns_monitor_jobs(domain_id, due_at) VALUES (?, 0)", (command.domain_id,))

        fields = asdict(command) | {
            "_domain_binding": {
                "domain_id": command.domain_id,
                "resource_kind": "domain",
                "resource_id": command.domain_id,
            }
        }
        return self._apply(_DomainCreation(**asdict(command)), "domain.create", command.domain_id, insert, fields)

    def apply_in_domain(self, domain_id: str, command, kind: str) -> ChangeResult:
        """Closed canonical dispatch; only this store copy carries the server-derived domain binding."""
        check_projected_id(domain_id)
        bound = copy.copy(self)
        bound.command_domain = domain_id
        methods = {
            "domain.set_enabled": bound.set_domain_enabled,
            "domain.set_catchall": bound.set_domain_catchall,
            "mailbox.create": bound.add_mailbox,
            "mailbox.set_enabled": bound.set_mailbox_enabled,
            "mailbox.set_reception": bound.set_mailbox_reception,
            "mailbox.set_send_limits": bound.set_mailbox_send_limits,
            "mailbox.set_password": bound.set_mailbox_password,
            "alias.create": bound.add_alias,
            "alias.set_targets": bound.set_alias_targets,
            "alias.delete": bound.delete_alias,
        }
        if kind not in methods:
            message = "Unsupported domain change"
            raise ValueError(message)
        return methods[kind](command)

    def add_mailbox(self, command: MailboxCommand) -> ChangeResult:
        check_projected_id(command.mailbox_id)
        identifier(command.domain_id)
        nonnegative(command.quota_bytes)
        if command.quota_bytes > MAX_INT:
            message = "Quota exceeds the projectable range"
            raise ValueError(message)
        check_bool(command.enabled)
        check_local_part(command.local_part)

        limits = (command.send_per_hour, command.send_per_day)
        _check_send_limits(*limits)

        def insert(connection):
            _claim_address(connection, command.tenant_id, command.domain_id, command.local_part)
            connection.execute(
                """INSERT INTO mailboxes(id, tenant_id, domain_id, local_part, quota_bytes, enabled,
                   send_per_hour, send_per_day) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    command.mailbox_id,
                    command.tenant_id,
                    command.domain_id,
                    command.local_part,
                    command.quota_bytes,
                    int(command.enabled),
                    *limits,
                ),
            )
            return None if limits == (None, None) else _send_change((None, None), limits)

        return self._apply(command, "mailbox.create", command.mailbox_id, insert)

    def add_alias(self, command: AliasCommand) -> ChangeResult:
        check_projected_id(command.alias_id)
        identifier(command.domain_id)
        check_local_part(command.local_part)
        _check_targets(command.targets)

        def insert(connection):
            address = _claim_address(connection, command.tenant_id, command.domain_id, command.local_part)
            _check_edge_total(connection, len(command.targets))
            _check_chain(connection, command.tenant_id, address, command.targets)
            connection.execute(
                "INSERT INTO aliases(id, tenant_id, domain_id, local_part) VALUES (?, ?, ?, ?)",
                (command.alias_id, command.tenant_id, command.domain_id, command.local_part),
            )
            self._insert_targets(connection, command.alias_id, command.targets)

        return self._apply(command, "alias.create", command.alias_id, insert)

    def set_alias_targets(self, command: AliasTargetsCommand) -> ChangeResult:
        _check_targets(command.targets)

        def update(connection):
            address = self._alias_address(connection, command.tenant_id, command.alias_id)
            old = set(_alias_targets(connection, command.tenant_id, address))
            shrinks = set(command.targets) <= old
            if not shrinks:
                _check_edge_total(connection, len(command.targets) - len(old))
            _check_chain(connection, command.tenant_id, address, command.targets)
            with self._keeping_role_addresses(command.tenant_id):
                connection.execute("DELETE FROM alias_targets WHERE alias_id = ?", (command.alias_id,))
                self._insert_targets(connection, command.alias_id, command.targets)
            return shrinks

        return self._apply(command, "alias.set_targets", command.alias_id, update)

    def delete_alias(self, command: DeleteCommand) -> ChangeResult:
        """An alias that another alias still names stays, so that no target ever leads nowhere."""

        def delete(connection):
            address = self._alias_address(connection, command.tenant_id, command.resource_id)
            opens_delivery = connection.execute(
                """SELECT 1 FROM aliases a JOIN domains d ON d.id = a.domain_id
                   JOIN domain_catchalls c ON c.domain_id = d.id
                   JOIN mailboxes m ON m.id = c.mailbox_id
                   WHERE a.tenant_id = ? AND a.id = ? AND d.enabled = 1 AND m.enabled = 1
                   AND m.password_hash IS NOT NULL AND m.receive_no_mail = 0""",
                (command.tenant_id, command.resource_id),
            ).fetchone()
            referrers = _referrers(connection, command.tenant_id, address)
            # A lost role address is the answer even when the alias is also in use.
            with self._keeping_role_addresses(command.tenant_id):
                connection.execute("DELETE FROM alias_targets WHERE alias_id = ?", (command.resource_id,))
                connection.execute("DELETE FROM aliases WHERE id = ?", (command.resource_id,))
            if referrers:
                message = "Alias is a target of another alias"
                raise AliasError("alias_in_use", message, tuple(referrers))
            return not bool(opens_delivery)

        # The request names the alias, so that a transfer finds it like every other resource.
        fields = asdict(command)
        fields["alias_id"] = fields.pop("resource_id")
        return self._apply(command, "alias.delete", command.resource_id, delete, fields)

    @staticmethod
    def _insert_targets(connection, alias_id: str, targets: tuple[str, ...]) -> None:
        connection.executemany(
            "INSERT INTO alias_targets(alias_id, target) VALUES (?, ?)", [(alias_id, t) for t in targets]
        )

    @staticmethod
    def _alias_address(connection, tenant_id: str, alias_id: str) -> str:
        row = connection.execute(
            """SELECT a.local_part || '@' || d.name FROM aliases a JOIN domains d ON d.id = a.domain_id
               WHERE a.tenant_id = ? AND a.id = ?""",
            (tenant_id, alias_id),
        ).fetchone()
        if not row:
            message = "Resource not found"
            raise NotFoundError(message)
        return row[0]

    def set_mail_size(self, command: MailSizeCommand) -> ChangeResult:
        if type(command.max_message_bytes) is not int or command.max_message_bytes < 1:
            message = "Invalid message size"
            raise ValueError(message)
        values = {"max_message_bytes": command.max_message_bytes}
        change = SettingsChange("settings.mail_size", values, command.expected_revision, command.idempotency_key)
        return self.change_settings(replace(change, transfer=True))

    def change_settings(self, change: SettingsChange) -> ChangeResult:
        """An installation-wide change: its operation has no tenant, its revision is the settings'."""
        values, expected_revision, require = change.values, change.expected_revision, change.require
        kind, recorded, transfer = change.kind, change.recorded, change.transfer
        idempotency_key = change.idempotency_key or uuid.uuid4().hex
        identifier(idempotency_key)
        request = json.dumps(
            {
                "kind": kind,
                **{name: values[name] for name in (values if recorded is None else recorded)},
                "expected_revision": expected_revision,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        with self.transaction() as connection:
            authorize(connection, self.actor, Need.INSTALL)
            prior = connection.execute(
                "SELECT request_json, result_json FROM operations WHERE tenant_id IS NULL AND idempotency_key = ?",
                (idempotency_key,),
            ).fetchone()
            if prior:
                if prior[0] != request:
                    message = "Idempotency key belongs to a different command"
                    raise IdempotencyConflictError(message)
                return ChangeResult(**json.loads(prior[1]))
            found = self._fetch("SELECT * FROM settings", ())
            revision = found[0]["revision"] if found else 0
            if expected_revision is not None and revision != expected_revision:
                message = "Settings revision changed"
                raise RevisionConflictError(message)
            if require:
                require(found[0] if found else {})
            result = ChangeResult(uuid.uuid4().hex, "settings", revision + 1)
            connection.execute("INSERT OR IGNORE INTO settings(id, revision) VALUES (1, 0)")
            row = self._fetch("SELECT * FROM settings", ())[0]
            connection.execute(_WRITE_SETTINGS, {**row, **values, "revision": result.revision})
            if "smtp_sending_addresses" in values and values["smtp_sending_addresses"] != row["smtp_sending_addresses"]:
                connection.execute(
                    "UPDATE dns_monitor_jobs SET due_at = 0, requested = requested + 1, lease_token = NULL, "
                    "lease_until = NULL, leased_request = NULL"
                )
                connection.execute("UPDATE dns_monitor_results SET state = 'unknown', reason = 'inputs_changed'")
            if "session_days" in values:
                # Only ever earlier: a longer lifetime starts with the next sign-in and revives nothing.
                connection.execute(
                    "UPDATE sessions SET expires_at = MIN(expires_at, created_at + ?)",
                    (session_seconds(values["session_days"]),),
                )
            sequence = connection.execute("SELECT COALESCE(MAX(sequence), 0) + 1 FROM operations").fetchone()[0]
            connection.execute(
                """INSERT INTO operations(id, tenant_id, idempotency_key, request_json, revision, result_json,
                   sequence) VALUES (?, NULL, ?, ?, ?, ?, ?)""",
                (
                    result.operation_id,
                    idempotency_key,
                    request,
                    result.revision,
                    json.dumps(asdict(result), sort_keys=True),
                    sequence,
                ),
            )
            audit.record(connection, self.actor, audit.Entry(kind))
            if transfer:
                connection.execute(
                    "INSERT INTO outbox_jobs(id, tenant_id, operation_id) VALUES (?, NULL, ?)",
                    (uuid.uuid4().hex, result.operation_id),
                )
        if transfer or "smtp_sending_addresses" in values:
            self.on_commit()
        return result

    def set_smtp_sending_addresses(
        self, addresses: list[str], expected_revision: int, idempotency_key: str
    ) -> ChangeResult:
        canonical = smtp_addresses(addresses)
        change = SettingsChange(
            "settings.smtp_sending_addresses",
            {"smtp_sending_addresses": json.dumps(canonical)},
            expected_revision,
            idempotency_key,
        )
        return self.change_settings(change)

    def dashboard_layout(self) -> str | None:
        """The actor's own saved layout."""
        self._require_actor()
        found = self._rows("SELECT layout FROM dashboard_layouts WHERE admin_id = ?", (self.actor.user_id,))
        return found[0]["layout"] if found else None

    def save_dashboard_layout(self, layout: str) -> None:
        with self.transaction() as connection:
            authorize(connection, self.actor, Need.ACCOUNT)
            connection.execute(
                """INSERT INTO dashboard_layouts(admin_id, layout) VALUES (?, ?)
                   ON CONFLICT(admin_id) DO UPDATE SET layout = excluded.layout""",
                (self.actor.user_id, layout),
            )

    def setup_draft(self) -> dict | None:
        found = self._rows("SELECT * FROM setup_draft", ())
        return found[0] if found else None

    def save_setup_draft(self, values: dict, expected_version: int) -> int:
        """An edit: it needs the version it was based on and forgets an earlier installation."""
        with self.transaction() as connection:
            authorize(connection, self.actor, Need.INSTALL)
            found = self._fetch("SELECT * FROM setup_draft", ())
            row = found[0] if found else {"version": 0}
            if row["version"] != expected_version:
                message = "Setup draft changed"
                raise RevisionConflictError(message)
            empty = dict.fromkeys(_DRAFT_COLUMNS) | {"created": "[]", "retired": "[]", "terms_accepted": 0}
            row = empty | row | values | {"id": 1, "version": expected_version + 1}
            row |= dict.fromkeys(("install_key", "install_expected", "installed_revision", "completed_revision"))
            connection.execute(_WRITE_DRAFT, row)
            audit.record(connection, self.actor, audit.Entry("setup.tls" if "tls_mode" in values else "setup.identity"))
            return row["version"]

    def note_setup(self, version: int, *, answered: bool = False, **progress) -> None:
        """Progress of the confirm step on the unchanged draft; `answered` stores a broker answer in any case."""
        self._require_actor()
        with self.transaction() as connection:
            if not answered:
                authorize(connection, self.actor, Need.INSTALL)
            found = self._fetch("SELECT * FROM setup_draft WHERE version = ?", (version,))
            if not found:
                message = "Setup draft changed"
                raise RevisionConflictError(message)
            connection.execute(_WRITE_DRAFT, found[0] | progress)

    def domain_owner(self, name: str) -> dict | None:
        self._require_actor()
        found = self._rows("SELECT id, tenant_id, enabled FROM domains WHERE name = ?", (name,))
        return found[0] if found else None

    def address_holder(self, domain_id: str, local_part: str) -> dict | None:
        """The mailbox or alias with this address, and whether a mailbox is enabled and has a password."""
        self._require_actor()
        found = self._rows(
            """SELECT id, 'mailbox' AS kind, password_hash IS NOT NULL AS has_password, enabled FROM mailboxes
               WHERE domain_id = ?1 AND local_part = ?2
               UNION ALL SELECT id, 'alias', 0, 1 FROM aliases WHERE domain_id = ?1 AND local_part = ?2""",
            (domain_id, local_part),
        )
        return found[0] if found else None

    def tenant_named(self, name: str) -> str | None:
        self._require_actor()
        found = self._rows("SELECT id FROM tenants WHERE name = ?", (name,))
        return found[0]["id"] if found else None

    def domains_by_id(self, ids: list[str]) -> list[dict]:
        self._require_actor()
        return self._rows(
            """SELECT id, tenant_id, name, enabled FROM domains
               WHERE id IN (SELECT value FROM json_each(?)) ORDER BY name""",
            (json.dumps(ids),),
        )

    def access(self) -> dict:
        """What the guard needs for one request, in one read."""
        return self._rows(
            """SELECT EXISTS(SELECT 1 FROM admins) AS has_admin, s.public_url, s.pending_url, s.pending_until,
               s.trusted_proxies FROM (SELECT 1) LEFT JOIN settings s ON s.id = 1""",
            (),
        )[0]

    def mail_settings(self) -> dict:
        """The stored size and the newest settings change with its transfer job."""
        with self._snapshot():
            found = self._fetch(
                "SELECT revision, max_message_bytes, session_days, smtp_sending_addresses FROM settings", ()
            )
            jobs = self._fetch(
                """SELECT o.revision, j.status, j.last_error, j.outcome FROM operations o
                   JOIN outbox_jobs j ON j.operation_id = o.id
                   WHERE o.tenant_id IS NULL ORDER BY o.revision DESC LIMIT 1""",
                (),
            )
        row = (
            found[0]
            if found
            else {"revision": 0, "max_message_bytes": None, "session_days": None, "smtp_sending_addresses": "[]"}
        )
        return {**row, "job": jobs[0] if jobs else None}

    def set_mailbox_password(self, command: PasswordCommand) -> ChangeResult:
        record = {
            "tenant_id": "t",
            "mailbox_id": "m",
            "address": "a@example.test",
            "password_hash": command.password_hash,
            "quota_bytes": 0,
        }
        if not SCHEMAS["dovecot"]["users.json"]({"users": [record]}):
            message = "Unsupported password verifier"
            raise ValueError(message)
        # The stored request keeps only a fingerprint, so the verifier exists in one column.
        request = asdict(command)
        request["password_fingerprint"] = hashlib.sha256(request.pop("password_hash").encode()).hexdigest()

        def update(connection):
            self._change(
                connection,
                "UPDATE mailboxes SET password_hash = ? WHERE tenant_id = ? AND id = ?",
                (command.password_hash, command.tenant_id, command.mailbox_id),
            )

        return self._apply(command, "mailbox.set_password", command.mailbox_id, update, request)

    def set_mailbox_enabled(self, command: EnabledCommand) -> ChangeResult:
        return self._set_enabled(command, "mailbox", "UPDATE mailboxes SET enabled = ? WHERE tenant_id = ? AND id = ?")

    def set_mailbox_send_limits(self, command: MailboxSendLimitsCommand) -> ChangeResult:
        limits = (command.send_per_hour, command.send_per_day)
        _check_send_limits(*limits)

        def update(connection):
            old = connection.execute(
                """SELECT send_per_hour, send_per_day, send_hour_since, send_day_since FROM mailboxes
                   WHERE tenant_id = ? AND id = ?""",
                (command.tenant_id, command.mailbox_id),
            ).fetchone()
            if not old:
                message = "Resource not found"
                raise NotFoundError(message)
            # A changed effective number gets a counter name no earlier value of this mailbox used.
            since = [
                command.expected_revision + 1 if (new or default) != (before or default) else kept
                for new, before, kept, default in zip(
                    limits, old[:2], old[2:], (DEFAULT_SEND_PER_HOUR, DEFAULT_SEND_PER_DAY), strict=True
                )
            ]
            connection.execute(
                """UPDATE mailboxes SET send_per_hour = ?, send_per_day = ?, send_hour_since = ?,
                   send_day_since = ? WHERE tenant_id = ? AND id = ?""",
                (*limits, *since, command.tenant_id, command.mailbox_id),
            )
            return _send_change(old[:2], limits)

        return self._apply(command, "mailbox.set_send_limits", command.mailbox_id, update)

    def set_mailbox_reception(self, command: MailboxReceptionCommand) -> ChangeResult:
        check_bool(command.receive_no_mail)

        def update(connection):
            found = connection.execute(
                """SELECT m.local_part || '@' || d.name FROM mailboxes m JOIN domains d ON d.id = m.domain_id
                   WHERE m.tenant_id = ? AND m.id = ?""",
                (command.tenant_id, command.mailbox_id),
            ).fetchone()
            if not found:
                message = "Resource not found"
                raise NotFoundError(message)
            if command.receive_no_mail:
                self._protect_catchall(connection, command.tenant_id, command.mailbox_id)
                if _referrers(connection, command.tenant_id, found[0]):
                    state, enabled = self._tenant_state(command.tenant_id)
                    before, required = self._role_delivery(command.tenant_id)
                    proposed = replace(
                        state, mailboxes=tuple(row for row in state.mailboxes if row[1] != command.mailbox_id)
                    )
                    lost = (before & required) - set(deliveries(proposed, enabled, required))
                    if lost:
                        raise RoleAddressError(tuple(sorted(lost)))
                    raise ReceptionError("alias_receive_blocked")
            with self._keeping_role_addresses(command.tenant_id):
                self._change(
                    connection,
                    "UPDATE mailboxes SET receive_no_mail = ? WHERE tenant_id = ? AND id = ?",
                    (int(command.receive_no_mail), command.tenant_id, command.mailbox_id),
                )
            return command.receive_no_mail

        return self._apply(command, "mailbox.set_reception", command.mailbox_id, update)

    def set_domain_catchall(self, command: DomainCatchallCommand) -> ChangeResult:
        if command.mailbox_id is not None:
            check_projected_id(command.mailbox_id)

        def update(connection):
            domain = connection.execute(
                "SELECT name FROM domains WHERE tenant_id = ? AND id = ?", (command.tenant_id, command.domain_id)
            ).fetchone()
            if not domain:
                message = "Resource not found"
                raise NotFoundError(message)
            if command.mailbox_id is None:
                connection.execute("DELETE FROM domain_catchalls WHERE domain_id = ?", (command.domain_id,))
                return True
            mailbox = connection.execute(
                """SELECT tenant_id, id AS mailbox_id, local_part || '@' || ? AS address,
                   password_hash, quota_bytes, enabled, receive_no_mail FROM mailboxes
                   WHERE tenant_id = ? AND domain_id = ? AND id = ?""",
                (domain[0], command.tenant_id, command.domain_id, command.mailbox_id),
            )
            names = [column[0] for column in mailbox.description]
            row = mailbox.fetchone()
            if row is None:
                message = "Resource not found"
                raise NotFoundError(message)
            record = dict(zip(names, row, strict=True))
            enabled, blocked = record.pop("enabled"), record.pop("receive_no_mail")
            if not enabled or blocked or not SCHEMAS["dovecot"]["users.json"]({"users": [record]}):
                raise ReceptionError("catchall_target_unavailable")
            connection.execute(
                """INSERT INTO domain_catchalls(domain_id, tenant_id, mailbox_id) VALUES (?, ?, ?)
                   ON CONFLICT(domain_id) DO UPDATE SET mailbox_id = excluded.mailbox_id""",
                (command.domain_id, command.tenant_id, command.mailbox_id),
            )
            return False

        return self._apply(command, "domain.set_catchall", command.domain_id, update)

    @staticmethod
    def _protect_catchall(connection, tenant_id: str, mailbox_id: str) -> None:
        if connection.execute(
            "SELECT 1 FROM domain_catchalls WHERE tenant_id = ? AND mailbox_id = ?", (tenant_id, mailbox_id)
        ).fetchone():
            raise ReceptionError("catchall_in_use")

    def set_domain_enabled(self, command: EnabledCommand) -> ChangeResult:
        return self._set_enabled(command, "domain", "UPDATE domains SET enabled = ? WHERE tenant_id = ? AND id = ?")

    def set_domain_signing(self, command: DomainSigningCommand) -> ChangeResult:
        def update(connection):
            self._change(
                connection,
                "UPDATE domains SET signing_selector = ? WHERE tenant_id = ? AND id = ?",
                (command.selector, command.tenant_id, command.domain_id),
            )
            connection.execute("UPDATE dns_monitor_jobs SET due_at = 0 WHERE domain_id = ?", (command.domain_id,))
            connection.execute(
                "UPDATE dns_monitor_results SET state = 'unknown', reason = 'inputs_changed' WHERE domain_id = ?",
                (command.domain_id,),
            )

        return self._apply(command, "domain.set_signing", command.domain_id, update)

    def domain_signing(self, domain_id: str) -> tuple[str | None, int]:
        with self._snapshot() as connection:
            domain = self._domain_view(connection, domain_id)
            return connection.execute(
                "SELECT d.signing_selector, t.revision FROM domains d "
                "JOIN tenants t ON t.id = d.tenant_id WHERE d.id = ?",
                (domain["id"],),
            ).fetchone()

    @staticmethod
    def _dns_source(connection, domain_id: str) -> dict | None:
        row = connection.execute(
            "SELECT tenant_id, name, signing_selector FROM domains WHERE id = ?",
            (domain_id,),
        ).fetchone()
        if row is None:
            return None
        settings = connection.execute("SELECT smtp_sending_addresses FROM settings WHERE id = 1").fetchone()
        return dict(zip(("tenant_id", "name", "signing_selector"), row, strict=True)) | {
            "smtp_sending_addresses": json.loads(settings[0]) if settings else []
        }

    def request_dns_check(self, domain_id: str, *, invalidate: bool = False) -> dict:
        """Authorize before coalescing; this is monitoring intent, never a configuration operation."""
        with self.transaction() as connection:
            source = self._dns_source(connection, domain_id)
            if source is None or not authorize(connection, self.actor, Need.WRITE, source["tenant_id"]):
                message = "Domain not found"
                raise NotFoundError(message)
            changed = connection.execute(
                """UPDATE dns_monitor_jobs SET requested = requested + 1, due_at = 0
                   WHERE domain_id = ? AND (requested = completed OR requested = leased_request)""",
                (domain_id,),
            ).rowcount
            if invalidate:
                connection.execute(
                    "UPDATE dns_monitor_results SET state = 'unknown', reason = 'inputs_changed' WHERE domain_id = ?",
                    (domain_id,),
                )
                connection.execute(
                    "UPDATE dns_monitor_jobs SET due_at = 0, lease_token = NULL, lease_until = NULL, "
                    "leased_request = NULL WHERE domain_id = ?",
                    (domain_id,),
                )
            if changed and not invalidate:
                audit.record(
                    connection, self.actor, audit.Entry("dns.check_requested", source["name"], source["tenant_id"])
                )
        self.on_commit()
        return self.dns_monitor_view(domain_id)

    def dns_monitor_view(self, domain_id: str) -> dict:
        with self._snapshot() as connection:
            domain = self._domain_view(connection, domain_id)
            source = self._dns_source(connection, domain_id)
            job = connection.execute(
                "SELECT due_at, lease_token, last_attempt_at, last_completed_at "
                "FROM dns_monitor_jobs WHERE domain_id = ?",
                (domain_id,),
            ).fetchone()
            rows = self._fetch(
                "SELECT kind, selector, state, reason, checked_at, found_json, expected_json, source_json, "
                "input_digest, alarm_json FROM dns_monitor_results WHERE domain_id = ? ORDER BY kind, selector",
                (domain_id,),
            )
            writable = self.actor.system or allows(*session_grant(connection, self.actor)[:2], Need.WRITE)
            checks = []
            for row in rows:
                stale = json.loads(row.pop("source_json")) != source
                row["found"] = json.loads(row.pop("found_json"))
                row["expected"] = json.loads(row.pop("expected_json"))
                alarm = row.pop("alarm_json")
                row["alarm"] = json.loads(alarm) if alarm else None
                row["historical"] = stale
                if stale:
                    row.update(state="unknown", reason="inputs_changed")
                checks.append(row)
            for kind in ("mx", "spf", "dkim", "certificate", "dmarc", "a", "aaaa", "ptr"):
                if not any(row["kind"] == kind for row in checks):
                    checks.append(
                        {
                            "kind": kind,
                            "selector": "",
                            "state": "unknown",
                            "reason": "not_checked",
                            "checked_at": None,
                            "found": [],
                            "expected": None,
                            "alarm": None,
                            "historical": False,
                        }
                    )
            return {
                "domain_id": domain_id,
                "domain": domain["name"],
                "checks": checks,
                "execution": "running" if job[1] else "scheduled" if job[0] == 0 else "idle",
                "due_at": job[0],
                "last_attempt_at": job[2],
                "last_completed_at": job[3],
                "state": "wrong" if any(row["state"] == "wrong" for row in checks) else "unknown",
                "allowed_actions": ["Check now"] if writable else [],
            }

    def lease_dns_check(self, now: int, lease_seconds: int = 60) -> dict | None:
        self._require_system()
        nonnegative(now)
        if type(lease_seconds) is not int or not 1 <= lease_seconds <= MAX_LEASE_SECONDS:
            message = "Invalid monitoring lease"
            raise ValueError(message)
        with self.transaction() as connection:
            job = connection.execute(
                "SELECT domain_id, requested FROM dns_monitor_jobs WHERE due_at <= ? "
                "AND (lease_token IS NULL OR lease_until <= ?) ORDER BY due_at, domain_id LIMIT 1",
                (now, now),
            ).fetchone()
            if job is None:
                return None
            token = uuid.uuid4().hex
            connection.execute(
                "UPDATE dns_monitor_jobs SET lease_token = ?, lease_until = ?, leased_request = ?, last_attempt_at = ? "
                "WHERE domain_id = ?",
                (token, now + lease_seconds, job[1], now, job[0]),
            )
            return {
                "domain_id": job[0],
                "token": token,
                "requested": job[1],
                "source": self._dns_source(connection, job[0]),
            }

    def finish_dns_check(
        self, lease: dict, checks: list[dict], input_digest: str, now: int, *, stale: bool = False
    ) -> list[dict]:
        """Publish only the owned lease and unchanged local inputs; keep alarms through Unknown."""
        self._require_system()
        nonnegative(now)
        if len(checks) > MAX_DNS_CHECKS or len(json.dumps(checks).encode()) > MAX_DNS_RESULT_BYTES:
            message = "Monitoring result exceeds its bounds"
            raise ValueError(message)
        transitions = []
        with self.transaction() as connection:
            job = connection.execute(
                "SELECT requested, failures, lease_until FROM dns_monitor_jobs WHERE domain_id = ? AND lease_token = ?",
                (lease["domain_id"], lease["token"]),
            ).fetchone()
            if job is None or job[2] <= now:
                return transitions
            stale = stale or self._dns_source(connection, lease["domain_id"]) != lease["source"]
            if not stale:
                wanted = {(check["kind"], check["selector"]) for check in checks}
                existing = connection.execute(
                    "SELECT kind, selector FROM dns_monitor_results WHERE domain_id = ?", (lease["domain_id"],)
                ).fetchall()
                for kind, selector in existing:
                    if (kind, selector) not in wanted:
                        connection.execute(
                            "UPDATE dns_monitor_results SET state = 'unknown', reason = 'key_set_changed' "
                            "WHERE domain_id = ? AND kind = ? AND selector = ?",
                            (lease["domain_id"], kind, selector),
                        )
                for check in checks:
                    previous = connection.execute(
                        "SELECT alarm_json FROM dns_monitor_results WHERE domain_id = ? AND kind = ? AND selector = ?",
                        (lease["domain_id"], check["kind"], check["selector"]),
                    ).fetchone()
                    alarm = json.loads(previous[0]) if previous and previous[0] else None
                    event = None
                    if check["state"] == "wrong" and alarm is None:
                        alarm = {"since": now, "found": check["found"], "expected": check["expected"]}
                        event = "dns.finding"
                    elif check["state"] == "correct" and alarm is not None:
                        alarm = None
                        event = "dns.finding_cleared"
                    connection.execute(
                        """INSERT OR REPLACE INTO dns_monitor_results
                           (domain_id, kind, selector, state, reason, checked_at, found_json, expected_json,
                            source_json, input_digest, alarm_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                        (
                            lease["domain_id"],
                            check["kind"],
                            check["selector"],
                            check["state"],
                            check["reason"],
                            now,
                            json.dumps(check["found"]),
                            json.dumps(check["expected"]),
                            json.dumps(lease["source"]),
                            input_digest,
                            json.dumps(alarm) if alarm else None,
                        ),
                    )
                    if event:
                        detail = {"event": event, "domain": lease["source"]["name"], **check}
                        audit.record(
                            connection,
                            self.actor,
                            audit.Entry(
                                event,
                                lease["source"]["name"],
                                lease["source"]["tenant_id"],
                                change=json.dumps(detail, ensure_ascii=True),
                            ),
                        )
                        transitions.append(detail)
            else:
                connection.execute(
                    "UPDATE dns_monitor_results SET state = 'unknown', reason = 'inputs_changed' WHERE domain_id = ?",
                    (lease["domain_id"],),
                )
            unavailable = stale or any(
                check["state"] == "unknown"
                and check["reason"]
                not in ("sending_addresses_unavailable", "certificate_unverified", "address_family_unconfigured")
                for check in checks
            )
            failures = min(job[1] + 1, 7) if unavailable else 0
            due = now + min(60 * 2 ** max(failures - 1, 0), 3600) if unavailable else now + 86400
            if job[0] > lease["requested"]:
                due = now
            connection.execute(
                """UPDATE dns_monitor_jobs SET due_at = ?, completed = ?, failures = ?, lease_token = NULL,
                   lease_until = NULL, leased_request = NULL, last_completed_at = ? WHERE domain_id = ?""",
                (due, lease["requested"], failures, now, lease["domain_id"]),
            )
        return transitions

    def _set_enabled(self, command: EnabledCommand, kind: str, statement: str) -> ChangeResult:
        check_bool(command.enabled)

        def update(connection):
            if kind == "mailbox" and not command.enabled:
                self._protect_catchall(connection, command.tenant_id, command.resource_id)
            enabling = command.resource_id if kind == "domain" and command.enabled else None
            with self._keeping_role_addresses(command.tenant_id, enabling=enabling):
                self._change(connection, statement, (int(command.enabled), command.tenant_id, command.resource_id))

        return self._apply(command, f"{kind}.set_enabled", command.resource_id, update)

    @staticmethod
    def _change(connection, statement: str, values: tuple) -> None:
        if connection.execute(statement, values).rowcount != 1:
            message = "Resource not found"
            raise NotFoundError(message)

    def _command_request(self, command, kind: str, resource_id: str, fields: dict | None) -> str:
        recorded = {"kind": kind, **(fields or asdict(command))}
        if self.command_domain is not None:
            recorded["_domain_binding"] = {
                "domain_id": self.command_domain,
                "resource_kind": kind.partition(".")[0],
                "resource_id": resource_id,
            }
        return json.dumps(recorded, sort_keys=True, separators=(",", ":"))

    def _check_command_source(self, connection, command) -> None:
        if self.command_domain is not None:
            source = self._domain_view(connection, self.command_domain)
            if source["tenant_id"] != command.tenant_id:
                message = "Resource not found"
                raise NotFoundError(message)

    def _check_command_resource(self, connection, command, kind: str, resource_id: str) -> None:
        domain_id = self.command_domain
        if domain_id is None:
            return
        if kind.startswith("domain."):
            matches = resource_id == domain_id
        elif kind in ("mailbox.create", "alias.create"):
            matches = command.domain_id == domain_id
        elif kind in ("alias.set_targets", "alias.delete"):
            matches = (
                connection.execute(
                    "SELECT 1 FROM aliases WHERE id = ? AND domain_id = ? AND tenant_id = ?",
                    (resource_id, domain_id, command.tenant_id),
                ).fetchone()
                is not None
            )
        else:
            matches = (
                connection.execute(
                    "SELECT 1 FROM mailboxes WHERE id = ? AND domain_id = ? AND tenant_id = ?",
                    (resource_id, domain_id, command.tenant_id),
                ).fetchone()
                is not None
            )
        if not matches:
            message = "Resource not found"
            raise NotFoundError(message)
        if (
            kind == "domain.set_catchall"
            and command.mailbox_id is not None
            and not connection.execute(
                "SELECT 1 FROM mailboxes WHERE id = ? AND domain_id = ?",
                (command.mailbox_id, domain_id),
            ).fetchone()
        ):
            message = "Resource not found"
            raise NotFoundError(message)

    def replay_domain_signing(self, command: DomainSigningCommand) -> ChangeResult | None:
        request = self._command_request(command, "domain.set_signing", command.domain_id, None)
        with self.transaction() as connection:
            if not authorize(connection, self.actor, Need.WRITE, command.tenant_id):
                message = "Tenant not found"
                raise NotFoundError(message)
            self._check_command_source(connection, command)
            prior = connection.execute(
                "SELECT id, tenant_id, idempotency_key, revision, request_json, result_json FROM operations "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (command.tenant_id, command.idempotency_key),
            ).fetchone()
            return self._command_replay(command, prior, request) if prior else None

    def _apply(self, command, kind: str, resource_id: str, mutate, fields: dict | None = None) -> ChangeResult:
        """`mutate` returns an explicit delivery effect, the audit text of what changed, or None."""
        for value in (command.tenant_id, resource_id, command.idempotency_key):
            identifier(value)
        nonnegative(command.expected_revision)
        request = self._command_request(command, kind, resource_id, fields)
        with self.transaction() as connection:
            # Before the replay lookup, so that a replay is no way around the scope.
            if not authorize(
                connection,
                self.actor,
                Need.INSTALL if isinstance(command, _DomainCreation) else Need.WRITE,
                command.tenant_id,
            ):
                message = "Tenant not found"
                raise NotFoundError(message)
            self._check_command_source(connection, command)
            prior = connection.execute(
                "SELECT id, tenant_id, idempotency_key, revision, request_json, result_json FROM operations "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (command.tenant_id, command.idempotency_key),
            ).fetchone()
            if prior:
                return self._command_replay(command, prior, request)
            self._check_command_resource(connection, command, kind, resource_id)
            if isinstance(command, _DomainCreation):
                owner_name = f"domain-{command.domain_id}"
                if connection.execute("SELECT 1 FROM tenants WHERE name = ?", (owner_name,)).fetchone():
                    message = "Name is already in use"
                    raise DuplicateNameError(message)
                connection.execute("INSERT INTO tenants(id, name) VALUES (?, ?)", (command.tenant_id, owner_name))
            tenant = connection.execute("SELECT revision FROM tenants WHERE id = ?", (command.tenant_id,)).fetchone()
            if not tenant:
                message = "Tenant not found"
                raise NotFoundError(message)
            if tenant[0] != command.expected_revision:
                message = "Tenant revision changed"
                raise RevisionConflictError(message)
            nonnegative(tenant[0] + 1)
            # Read before and after, as the change may delete or create the object.
            target = audit.label(connection, resource_id, command.tenant_id)
            narrowed = mutate(connection)
            change = ""
            if isinstance(narrowed, str):
                change, narrowed = narrowed, None
            if narrowed is not None:
                request = json.dumps(
                    json.loads(request) | {"_delivery_shrinks": narrowed}, sort_keys=True, separators=(",", ":")
                )
            target = target or audit.label(connection, resource_id, command.tenant_id) or resource_id
            audit.record(connection, self.actor, audit.Entry(kind, target, command.tenant_id, change=change))
            result = ChangeResult(uuid.uuid4().hex, resource_id, tenant[0] + 1)
            connection.execute("UPDATE tenants SET revision = ? WHERE id = ?", (result.revision, command.tenant_id))
            sequence = connection.execute("SELECT COALESCE(MAX(sequence), 0) + 1 FROM operations").fetchone()[0]
            connection.execute(
                """INSERT INTO operations(id, tenant_id, idempotency_key, request_json, revision, result_json,
                   sequence) VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (
                    result.operation_id,
                    command.tenant_id,
                    command.idempotency_key,
                    request,
                    result.revision,
                    json.dumps(asdict(result), sort_keys=True),
                    sequence,
                ),
            )
            connection.execute(
                "INSERT INTO outbox_jobs(id, tenant_id, operation_id) VALUES (?, ?, ?)",
                (uuid.uuid4().hex, command.tenant_id, result.operation_id),
            )
            # What only shrinks a generation stays possible in any state.
            effect = connection.execute("SELECT shrinks FROM operation_effects WHERE id = ?", (result.operation_id,))
            if not narrowed and not effect.fetchone()[0]:
                self._require_capacity()
        self.on_commit()
        return result

    def _command_replay(self, command, prior: tuple, request: str) -> ChangeResult:
        source = command.domain_id if isinstance(command, _DomainCreation) else self.command_domain
        if source is not None and self._bound_operation(prior, source) is None:
            message = "Idempotency key belongs to an inconsistent domain command"
            raise IdempotencyConflictError(message)
        previous = json.loads(prior[4])
        previous.pop("_delivery_shrinks", None)
        if previous != json.loads(request):
            message = "Idempotency key belongs to a different command"
            raise IdempotencyConflictError(message)
        return ChangeResult(**json.loads(prior[5]))

    @contextmanager
    def _keeping_role_addresses(self, tenant_id: str, *, enabling: str | None = None):
        """Keep what enabled domains deliver; `enabling` names a domain that then needs both role addresses."""
        before = self._role_delivery(tenant_id)[0]
        yield
        after, required = self._role_delivery(tenant_id)
        wanted = before & required
        if enabling:
            found = self.connection.execute("SELECT name FROM domains WHERE id = ?", (enabling,)).fetchone()
            wanted |= {f"{role}@{found[0]}" for role in ROLE_ADDRESSES if found}
        if wanted - after:
            raise RoleAddressError(tuple(sorted(wanted - after)))

    def _role_delivery(self, tenant_id: str) -> tuple[set[str], set[str]]:
        """The delivered role addresses of the tenant, and those its enabled domains require."""
        state, enabled = self._tenant_state(tenant_id)
        required = {f"{role}@{name}" for name in enabled for role in ROLE_ADDRESSES}
        return set(deliveries(state, enabled, required)), required

    @contextmanager
    def _snapshot(self):
        """One consistent read over several statements."""
        with self.lock:
            self.connection.execute("BEGIN")
            try:
                yield self.connection
            finally:
                self.connection.execute("COMMIT")

    def tenant_state(self, tenant_id: str) -> tuple[State, set[str]]:
        """What `render.deliveries` needs for one tenant, and the names of its enabled domains."""
        self._require_actor()
        identifier(tenant_id)
        with self._snapshot():
            return self._tenant_state(tenant_id)

    def _tenant_state(self, tenant_id: str) -> tuple[State, set[str]]:
        def read(statement: str) -> tuple[tuple, ...]:
            return tuple(tuple(row) for row in self.connection.execute(statement, (tenant_id,)))

        state = State(
            0,
            (),
            read(
                """SELECT m.tenant_id, m.id, m.local_part || '@' || d.name, m.password_hash, m.quota_bytes
                   FROM mailboxes m JOIN domains d ON d.id = m.domain_id
                   WHERE m.tenant_id = ? AND m.enabled = 1 AND m.password_hash IS NOT NULL
                   AND m.receive_no_mail = 0"""
            ),
            read(
                """SELECT a.tenant_id, a.id, a.local_part || '@' || d.name, t.target, d.enabled
                   FROM aliases a JOIN domains d ON d.id = a.domain_id
                    LEFT JOIN alias_targets t ON t.alias_id = a.id WHERE a.tenant_id = ? ORDER BY 3, 4"""
            ),
            occupied=self._occupied(tenant_id),
        )
        return state, {row[0] for row in read("SELECT name FROM domains WHERE tenant_id = ? AND enabled = 1")}

    def alias_page(self, tenant_id: str, *, after: str = "", limit: int, alias_id: str | None = None) -> list[dict]:
        self._require_actor()
        with self._snapshot() as connection:
            rows = self._fetch(
                """SELECT a.id, a.domain_id, a.local_part || '@' || d.name AS address, d.enabled AS domain_enabled
                   FROM aliases a JOIN domains d ON d.id = a.domain_id
                   WHERE a.tenant_id = ? AND a.local_part || '@' || d.name > ? AND (? IS NULL OR a.id = ?)
                   ORDER BY address LIMIT ?""",
                (tenant_id, after, alias_id, alias_id, limit),
            )
            for row in rows:
                targets = connection.execute(
                    "SELECT target FROM alias_targets WHERE alias_id = ? ORDER BY target", (row["id"],)
                )
                row["targets"] = [target for (target,) in targets]
                row["used_by"] = _referrers(connection, tenant_id, row["address"])
        return rows

    def role_aliases(self, tenant_id: str) -> dict[str, str]:
        self._require_actor()
        rows = self._rows(
            """SELECT a.id, a.local_part || '@' || d.name AS address FROM aliases a
               JOIN domains d ON d.id = a.domain_id
               WHERE a.tenant_id = ? AND a.local_part IN (SELECT value FROM json_each(?))""",
            (tenant_id, json.dumps(ROLE_ADDRESSES)),
        )
        return {row["address"]: row["id"] for row in rows}

    def role_mailboxes(self, tenant_id: str) -> set[str]:
        """The role addresses that are mailboxes, whether or not they can receive mail."""
        self._require_actor()
        rows = self._rows(
            """SELECT m.local_part || '@' || d.name AS address FROM mailboxes m
               JOIN domains d ON d.id = m.domain_id
               WHERE m.tenant_id = ? AND m.local_part IN (SELECT value FROM json_each(?))""",
            (tenant_id, json.dumps(ROLE_ADDRESSES)),
        )
        return {row["address"] for row in rows}

    def domains(self, tenant_id: str) -> list[dict]:
        self._require_actor()
        identifier(tenant_id)
        with self.lock:
            return [
                {"id": row[0], "name": row[1]}
                for row in self.connection.execute(
                    "SELECT id, name FROM domains WHERE tenant_id = ? ORDER BY name",
                    (tenant_id,),
                )
            ]

    def _domain_context(self, rows: list[dict]) -> dict:
        contexts = {}
        for tenant_id in {row["tenant_id"] for row in rows}:
            state, enabled = self._tenant_state(tenant_id)
            ids = [
                value for row in rows if row["tenant_id"] == tenant_id for value in (row["id"], row.get("domain_id"))
            ]
            jobs = self._fetch(
                """SELECT json_extract(o.result_json, '$.resource_id') AS resource_id,
                    MAX(o.revision) AS revision, j.status, j.last_error, j.outcome
                    FROM operations o JOIN outbox_jobs j ON j.operation_id = o.id WHERE o.tenant_id = ?
                    AND json_extract(o.result_json, '$.resource_id') IN (SELECT value FROM json_each(?))
                    GROUP BY json_extract(o.result_json, '$.resource_id')""",
                (tenant_id, json.dumps(ids)),
            )
            roles = self._fetch(
                """SELECT a.id, a.local_part || '@' || d.name AS address, 'alias' AS kind FROM aliases a
                    JOIN domains d ON d.id = a.domain_id WHERE a.tenant_id = ?1
                    AND a.local_part IN (SELECT value FROM json_each(?2)) UNION ALL
                    SELECT m.id, m.local_part || '@' || d.name, 'mailbox' FROM mailboxes m
                    JOIN domains d ON d.id = m.domain_id WHERE m.tenant_id = ?1
                    AND m.local_part IN (SELECT value FROM json_each(?2))""",
                (tenant_id, json.dumps(ROLE_ADDRESSES)),
            )
            contexts[tenant_id] = {
                "state": state,
                "enabled": enabled,
                "roles": roles,
                "jobs": {job["resource_id"]: job for job in jobs},
                "writable": self.actor.system or allows(*session_grant(self.connection, self.actor)[:2], Need.WRITE),
            }
        return contexts

    def list_domain_catalog(self, query: str, after: str, limit: int) -> dict:
        escaped = query.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        with self._snapshot() as connection:
            authorize(connection, self.actor, Need.READ)
            role, all_tenants = (
                ("administrator", True) if self.actor.system else session_grant(connection, self.actor)[:2]
            )
            user_id = None if all_tenants else self.actor.user_id
            values = (f"%{escaped}%", user_id)
            total = connection.execute(
                """SELECT count(*) FROM domains d WHERE d.name LIKE ?1 ESCAPE '\\'
                    AND (?2 IS NULL OR d.tenant_id IN
                    (SELECT tenant_id FROM admin_tenants WHERE admin_id = ?2))""",
                values,
            ).fetchone()[0]
            rows = self._fetch(
                """SELECT d.id, d.tenant_id, d.name, d.enabled, t.revision,
                    c.mailbox_id AS catchall_mailbox_id FROM domains d JOIN tenants t ON t.id = d.tenant_id
                    LEFT JOIN domain_catchalls c ON c.domain_id = d.id WHERE d.name LIKE ?1 ESCAPE '\\'
                    AND (?2 IS NULL OR d.tenant_id IN
                    (SELECT tenant_id FROM admin_tenants WHERE admin_id = ?2))
                    AND d.name > ?3 ORDER BY d.name LIMIT ?4""",
                (*values, after, limit + 1),
            )
            return {
                "items": rows[:limit],
                "total": total,
                "next": rows[limit - 1]["name"] if len(rows) > limit else None,
                "allowed_create": allows(role, all_tenants, Need.INSTALL),
                "context": self._domain_context(rows[:limit]),
            }

    def _domain_view(self, connection, domain_id: str) -> dict:
        authorize(connection, self.actor, Need.READ)
        rows = self._fetch(
            """SELECT d.id, d.tenant_id, d.name, d.enabled, t.revision,
                c.mailbox_id AS catchall_mailbox_id FROM domains d JOIN tenants t ON t.id = d.tenant_id
                LEFT JOIN domain_catchalls c ON c.domain_id = d.id WHERE d.id = ?""",
            (domain_id,),
        )
        if not rows or not authorize(connection, self.actor, Need.READ, rows[0]["tenant_id"]):
            message = "Domain not found"
            raise NotFoundError(message)
        return rows[0]

    def domain_view(self, domain_id: str) -> dict:
        with self._snapshot() as connection:
            row = self._domain_view(connection, domain_id)
            return {"items": [row], "context": self._domain_context([row])}

    def domain_mailboxes(self, domain_id: str, after: str, limit: int) -> dict:
        return self._domain_resources(domain_id, "mailboxes", after, limit)

    def domain_aliases(self, domain_id: str, after: str, limit: int) -> dict:
        return self._domain_resources(domain_id, "aliases", after, limit)

    def _domain_resources(self, domain_id: str, kind: str, after: str, limit: int) -> dict:
        with self._snapshot() as connection:
            domain = self._domain_view(connection, domain_id)
            if kind == "mailboxes":
                total_sql = "SELECT count(*) FROM mailboxes WHERE domain_id = ?"
                statement = """SELECT m.id, m.tenant_id, m.domain_id, m.local_part || '@' || d.name AS address,
                    m.quota_bytes, m.enabled, m.password_hash IS NOT NULL AS has_password, m.receive_no_mail,
                    c.mailbox_id = m.id AS catch_all, m.send_per_hour, m.send_per_day FROM mailboxes m
                    JOIN domains d ON d.id = m.domain_id LEFT JOIN domain_catchalls c ON c.domain_id = d.id
                    WHERE m.domain_id = ? AND m.local_part || '@' || d.name > ? ORDER BY address LIMIT ?"""
            elif kind == "aliases":
                total_sql = "SELECT count(*) FROM aliases WHERE domain_id = ?"
                statement = """SELECT a.id, a.tenant_id, a.domain_id, a.local_part || '@' || d.name AS address
                    FROM aliases a JOIN domains d ON d.id = a.domain_id
                    WHERE a.domain_id = ? AND a.local_part || '@' || d.name > ? ORDER BY address LIMIT ?"""
            else:
                message = "Unsupported domain resource"
                raise ValueError(message)
            total = connection.execute(total_sql, (domain_id,)).fetchone()[0]
            rows = self._fetch(statement, (domain_id, after, limit + 1))
            if kind == "aliases":
                for row in rows[:limit]:
                    row["targets"] = [
                        value[0]
                        for value in connection.execute(
                            "SELECT target FROM alias_targets WHERE alias_id = ? ORDER BY target", (row["id"],)
                        )
                    ]
                    row["used_by"] = [
                        value[0]
                        for value in connection.execute(
                            """SELECT a.local_part || '@' || d.name FROM alias_targets t
                            JOIN aliases a ON a.id = t.alias_id JOIN domains d ON d.id = a.domain_id
                            WHERE a.domain_id = ? AND t.target = ? ORDER BY 1""",
                            (domain_id, row["address"]),
                        )
                    ]
            return {
                "items": rows[:limit],
                "total": total,
                "next": rows[limit - 1]["address"] if len(rows) > limit else None,
                "domain": domain,
                "context": self._domain_context([domain, *rows[:limit]]),
            }

    def _rows(self, statement: str, values: tuple) -> list[dict]:
        with self.lock:
            return self._fetch(statement, values)

    def _fetch(self, statement: str, values: tuple) -> list[dict]:
        cursor = self.connection.execute(statement, values)
        names = [column[0] for column in cursor.description]
        return [dict(zip(names, row, strict=True)) for row in cursor]

    def tenants(self, *, after: str = "", limit: int, user_id: str | None = None) -> list[dict]:
        """`user_id` limits the result to the tenants of that user."""
        self._require_actor()
        return self._rows(
            """SELECT id, name, revision FROM tenants WHERE name > ?1
               AND (?3 IS NULL OR id IN (SELECT tenant_id FROM admin_tenants WHERE admin_id = ?3))
               ORDER BY name LIMIT ?2""",
            (after, limit, user_id),
        )

    def tenant(self, tenant_id: str) -> dict | None:
        self._require_actor()
        found = self._rows("SELECT id, name, revision FROM tenants WHERE id = ?", (tenant_id,))
        return found[0] if found else None

    def domain_page(self, tenant_id: str, *, after: str = "", limit: int, domain_id: str | None = None) -> list[dict]:
        self._require_actor()
        return self._rows(
            """SELECT d.id, d.name, d.enabled, c.mailbox_id AS catchall_mailbox_id
               FROM domains d LEFT JOIN domain_catchalls c ON c.domain_id = d.id
               WHERE d.tenant_id = ? AND d.name > ? AND (? IS NULL OR d.id = ?)
               ORDER BY d.name LIMIT ?""",
            (tenant_id, after, domain_id, domain_id, limit),
        )

    def mailbox_page(self, tenant_id: str, *, after: str = "", limit: int, mailbox_id: str | None = None) -> list[dict]:
        """Never returns the verifier, only whether one exists."""
        self._require_actor()
        return self._rows(
            """SELECT m.id, m.domain_id, m.local_part || '@' || d.name AS address, m.quota_bytes, m.enabled,
                   d.enabled AS domain_enabled, m.password_hash IS NOT NULL AS has_password,
                   m.receive_no_mail, c.mailbox_id = m.id AS catch_all,
                   m.send_per_hour, m.send_per_day
               FROM mailboxes m JOIN domains d ON d.id = m.domain_id
               LEFT JOIN domain_catchalls c ON c.domain_id = d.id
               WHERE m.tenant_id = ? AND m.local_part || '@' || d.name > ? AND (? IS NULL OR m.id = ?)
               ORDER BY address LIMIT ?""",
            (tenant_id, after, mailbox_id, mailbox_id, limit),
        )

    def latest_operations(self, tenant_id: str, resource_ids: list[str]) -> dict[str, dict]:
        """The newest operation of each resource, with its transfer job."""
        self._require_actor()
        rows = self._rows(
            """SELECT json_extract(o.result_json, '$.resource_id') AS resource_id,
                   MAX(o.revision) AS revision, j.status, j.last_error, j.outcome
               FROM operations o JOIN outbox_jobs j ON j.operation_id = o.id
               WHERE o.tenant_id = ?
               AND json_extract(o.result_json, '$.resource_id') IN (SELECT value FROM json_each(?))
               GROUP BY json_extract(o.result_json, '$.resource_id')""",
            (tenant_id, json.dumps(resource_ids)),
        )
        return {row["resource_id"]: row for row in rows}

    def password_change(
        self, tenant_id: str, idempotency_key: str, *, domain: tuple[str, str, int] | None = None
    ) -> dict | None:
        """A recorded command under this key, and the verifier its mailbox holds now."""
        self._require_actor()
        if domain is not None:
            domain_id, mailbox_id, expected_revision = domain
            with self._snapshot() as connection:
                source = self._domain_view(connection, domain_id)
                tenant_id = source["tenant_id"]
                if not authorize(connection, self.actor, Need.WRITE, tenant_id):
                    message = "Resource not found"
                    raise NotFoundError(message)
                row = connection.execute(
                    "SELECT id, tenant_id, idempotency_key, revision, request_json, result_json FROM operations "
                    "WHERE tenant_id = ? AND idempotency_key = ?",
                    (tenant_id, idempotency_key),
                ).fetchone()
                result = self._bound_operation(row, domain_id) if row else None
                request = json.loads(row[4]) if result else None
                if row and (
                    result is None
                    or (request["kind"], result.resource_id, request["expected_revision"])
                    != ("mailbox.set_password", mailbox_id, expected_revision)
                ):
                    message = "Idempotency key belongs to a different domain command"
                    raise IdempotencyConflictError(message)
                mailbox = connection.execute(
                    "SELECT m.domain_id, m.local_part || '@' || d.name, m.password_hash FROM mailboxes m "
                    "JOIN domains d ON d.id = m.domain_id WHERE m.tenant_id = ? AND m.id = ?",
                    (tenant_id, mailbox_id),
                ).fetchone()
                if row is None and (mailbox is None or mailbox[0] != domain_id):
                    message = "Resource not found"
                    raise NotFoundError(message)
                operation = None
                if result is not None:
                    job = connection.execute(
                        "SELECT status, last_error, outcome FROM outbox_jobs WHERE tenant_id = ? AND operation_id = ?",
                        (tenant_id, result.operation_id),
                    ).fetchone()
                    if job is None:
                        message = "Recorded password operation has no matching job"
                        raise IdempotencyConflictError(message)
                    operation = self._operation_state(job)
                return {
                    "tenant_id": tenant_id,
                    "address": mailbox[1] if mailbox else None,
                    "request": request,
                    "result": result,
                    "password_hash": mailbox[2] if mailbox else None,
                    "operation": operation,
                }
        found = self._rows(
            """SELECT o.request_json, o.result_json, m.password_hash FROM operations o
               LEFT JOIN mailboxes m ON m.tenant_id = o.tenant_id
                   AND m.id = json_extract(o.request_json, '$.mailbox_id')
               WHERE o.tenant_id = ? AND o.idempotency_key = ?""",
            (tenant_id, idempotency_key),
        )
        if not found:
            return None
        return {
            "request": json.loads(found[0]["request_json"]),
            "result": ChangeResult(**json.loads(found[0]["result_json"])),
            "password_hash": found[0]["password_hash"],
        }

    def lease_job(self, *, now: int, lease_seconds: int) -> OutboxJob | None:
        self._require_system()
        nonnegative(now)
        if type(lease_seconds) is not int or not 1 <= lease_seconds <= MAX_LEASE_SECONDS:
            message = "Invalid outbox lease duration"
            raise ValueError(message)
        nonnegative(now + lease_seconds)
        with self.transaction() as connection:
            row = connection.execute(
                _LEASABLE,
                (now, now),
            ).fetchone()
            if not row:
                return None
            token = uuid.uuid4().hex
            connection.execute(
                """UPDATE outbox_jobs SET status = 'leased', lease_token = ?, lease_until = ?,
                   attempts = attempts + 1 WHERE id = ?""",
                (token, now + lease_seconds, row[0]),
            )
            return OutboxJob(
                job_id=row[0],
                tenant_id=row[1],
                operation_id=row[2],
                revision=row[3],
                request=json.loads(row[4]),
                lease_token=token,
                lease_until=now + lease_seconds,
                attempts=row[5] + 1,
                sequence=row[6],
                shrinks=bool(row[7]),
            )

    def complete_job(self, job_id: str, lease_token: str, *, now: int) -> None:
        self._require_system()
        identifier(job_id)
        identifier(lease_token)
        nonnegative(now)
        with self.transaction() as connection:
            changed = connection.execute(
                """UPDATE outbox_jobs SET status = 'completed', lease_token = NULL, lease_until = NULL,
                   last_error = NULL WHERE id = ? AND status = 'leased' AND lease_token = ? AND lease_until > ?""",
                (job_id, lease_token, now),
            ).rowcount
            if not changed:
                message = "Outbox lease is expired or owned by another worker"
                raise LeaseConflictError(message)
            connection.execute("UPDATE outbox_jobs SET outcome = ? WHERE id = ?", (self._outcome(job_id), job_id))

    def _outcome(self, job_id: str) -> str | None:
        """Why the job's resource is absent from the applied generations; None when they hold it.

        A mailbox needs both engines, domains and aliases exist only in kumomta.
        """
        tenant_id, request_json, shrinks = self.connection.execute(
            """SELECT o.tenant_id, o.request_json, o.shrinks FROM outbox_jobs j
               JOIN operation_effects o ON o.id = j.operation_id WHERE j.id = ?""",
            (job_id,),
        ).fetchone()
        request = json.loads(request_json)
        # Target removal needs priority, but a later deletion still makes its object absent.
        if shrinks and not request.get("_delivery_shrinks"):
            return None
        kind = request["kind"].partition(".")[0]
        if tenant_id is None:
            return None
        resource = request.get("resource_id") or request[f"{kind}_id"]
        for engine in ("kumomta", "dovecot") if kind == "mailbox" else ("kumomta",):
            applied = self.connection.execute(
                "SELECT absent, sequence FROM generation_attempts WHERE engine = ? AND state = 'applied'", (engine,)
            ).fetchone()
            if not applied:
                continue
            # A delete that this generation already contains; a later one leaves the finished job as it was.
            if kind == "alias" and self._deleted(tenant_id, resource, applied[1]):
                return "deleted"
            if reason := json.loads(applied[0]).get(f"{kind}:{resource}"):
                return reason
        return None

    def _deleted(self, tenant_id: str, alias_id: str, sequence: int) -> bool:
        return bool(
            self.connection.execute(
                """SELECT 1 FROM operations WHERE tenant_id = ? AND sequence <= ?
                   AND json_extract(request_json, '$.kind') = 'alias.delete'
                   AND json_extract(request_json, '$.alias_id') = ?""",
                (tenant_id, sequence, alias_id),
            ).fetchone()
        )

    def defer_job(self, job_id: str, lease_token: str, reason: str, *, now: int) -> None:
        """Release a definitely failed job with a growing delay; the reason stays visible."""
        self._require_system()
        identifier(job_id)
        identifier(lease_token)
        nonnegative(now)
        with self.transaction() as connection:
            row = connection.execute(
                "SELECT failures FROM outbox_jobs WHERE id = ? AND status = 'leased' AND lease_token = ?",
                (job_id, lease_token),
            ).fetchone()
            if not row:
                message = "Outbox lease is owned by another worker"
                raise LeaseConflictError(message)
            delay = min(RETRY_SECONDS * 2 ** min(row[0], 10), MAX_RETRY_SECONDS)
            connection.execute(
                """UPDATE outbox_jobs SET status = 'pending', lease_token = NULL, lease_until = NULL,
                   failures = failures + 1, retry_at = ?, last_error = ? WHERE id = ?""",
                (now + delay, reason, job_id),
            )

    def note_job(self, job_id: str, lease_token: str, reason: str, *, now: int, lease_seconds: int) -> None:
        """Make an unsettled outcome visible; the lease, doubled per unsettled try, keeps bounding the retry."""
        self._require_system()
        with self.transaction() as connection:
            row = connection.execute(
                "SELECT attempts - failures FROM outbox_jobs WHERE id = ? AND lease_token = ?", (job_id, lease_token)
            ).fetchone()
            if not row:
                return
            # Capped low, because later changes wait behind this lease.
            delay = min(lease_seconds * 2 ** min(max(row[0] - 1, 0), 10), MAX_LEASE_SECONDS)
            connection.execute(
                "UPDATE outbox_jobs SET last_error = ?, lease_until = ? WHERE id = ?", (reason, now + delay, job_id)
            )

    def operation_state(self, tenant_id: str, operation_id: str) -> dict:
        self._require_actor()
        identifier(tenant_id)
        identifier(operation_id)
        with self.lock:
            row = self.connection.execute(
                "SELECT status, last_error, outcome FROM outbox_jobs WHERE tenant_id = ? AND operation_id = ?",
                (tenant_id, operation_id),
            ).fetchone()
        if not row:
            message = "Operation not found"
            raise NotFoundError(message)
        return self._operation_state(row)

    @staticmethod
    def _operation_state(row: tuple) -> dict:
        status, error, outcome = row
        if status == "completed":
            return {"state": "not_effective" if outcome else "applied", "reason": outcome}
        if error in UNSETTLED:
            return {"state": "unconfirmed", "reason": error}  # the change may already be active
        return {"state": "failed" if error else "pending", "reason": error}

    def domain_operation(self, domain_id: str, operation_id: str) -> dict:
        with self._snapshot() as connection:
            domain = self._domain_view(connection, domain_id)
            row = connection.execute(
                """SELECT o.id, o.tenant_id, o.idempotency_key, o.revision, o.request_json, o.result_json,
                    j.status, j.last_error, j.outcome FROM operations o JOIN outbox_jobs j
                    ON j.operation_id = o.id AND j.tenant_id = o.tenant_id
                    WHERE o.tenant_id = ? AND o.id = ?""",
                (domain["tenant_id"], operation_id),
            ).fetchone()
            if row is None or self._bound_operation(row[:6], domain_id) is None:
                message = "Operation not found"
                raise NotFoundError(message)
            return self._operation_state(row[6:])

    @staticmethod
    def _bound_operation(row: tuple, domain_id: str) -> ChangeResult | None:
        """Validate recorded identity only; deleted resources never acquire a replacement's identity."""

        def unique_fields(pairs: list[tuple]) -> dict:
            fields = dict(pairs)
            if len(fields) != len(pairs):
                message = "Duplicate recorded operation field"
                raise ValueError(message)
            return fields

        operation_id, tenant_id, key, revision, request_json, result_json = row
        try:
            request = json.loads(request_json, object_pairs_hook=unique_fields)
            result = json.loads(result_json, object_pairs_hook=unique_fields)
        except ValueError, RecursionError:
            return None
        if not isinstance(request, dict) or not isinstance(result, dict):
            return None
        resource_fields = {
            "domain.create": ("domain_id", {"domain_id", "name"}),
            "domain.set_enabled": ("resource_id", {"resource_id", "enabled"}),
            "domain.set_catchall": ("domain_id", {"domain_id", "mailbox_id"}),
            "domain.set_signing": ("domain_id", {"domain_id", "selector"}),
            "mailbox.create": (
                "mailbox_id",
                {"mailbox_id", "domain_id", "local_part", "quota_bytes", "enabled", "send_per_hour", "send_per_day"},
            ),
            "mailbox.set_enabled": ("resource_id", {"resource_id", "enabled"}),
            "mailbox.set_reception": ("mailbox_id", {"mailbox_id", "receive_no_mail"}),
            "mailbox.set_send_limits": ("mailbox_id", {"mailbox_id", "send_per_hour", "send_per_day"}),
            "mailbox.set_password": ("mailbox_id", {"mailbox_id", "password_fingerprint"}),
            "alias.create": ("alias_id", {"alias_id", "domain_id", "local_part", "targets"}),
            "alias.set_targets": ("alias_id", {"alias_id", "targets"}),
            "alias.delete": ("alias_id", {"alias_id"}),
        }
        kind = request.get("kind")
        if not isinstance(kind, str) or kind not in resource_fields:
            return None
        identity, fields = resource_fields[kind]
        fields = fields | {"kind", "tenant_id", "idempotency_key", "expected_revision", "_domain_binding"}
        if "_delivery_shrinks" in request:
            fields.add("_delivery_shrinks")
        if (
            set(request) != fields
            or set(result) != {"operation_id", "resource_id", "revision"}
            or ("_delivery_shrinks" in request and type(request["_delivery_shrinks"]) is not bool)
        ):
            return None
        resource_id = request[identity]
        binding = {"domain_id": domain_id, "resource_kind": kind.partition(".")[0], "resource_id": resource_id}
        if (
            request["_domain_binding"] != binding
            or request["tenant_id"] != tenant_id
            or request["idempotency_key"] != key
            or not all(is_id(value) for value in (operation_id, resource_id, key, tenant_id, domain_id))
            or type(request["expected_revision"]) is not int
            or not 0 <= request["expected_revision"] <= MAX_INT
            or result != {"operation_id": operation_id, "resource_id": resource_id, "revision": revision}
            or type(result["revision"]) is not int
            or revision != request["expected_revision"] + 1
            or ("domain_id" in request and request["domain_id"] != domain_id)
            or (kind.startswith("domain.") and resource_id != domain_id)
        ):
            return None
        if kind == "mailbox.set_password":
            fingerprint = request["password_fingerprint"]
            valid = isinstance(fingerprint, str) and re.fullmatch(r"[0-9a-f]{64}", fingerprint)
        else:
            valid = ManagementStore._bound_values(request)
        return ChangeResult(**result) if valid else None

    @staticmethod
    def _bound_values(request: dict) -> bool:
        try:
            for name in ("enabled", "receive_no_mail"):
                if name in request:
                    check_bool(request[name])
            if "local_part" in request:
                check_local_part(request["local_part"])
            if "targets" in request:
                targets = request["targets"]
                if not isinstance(targets, list):
                    return False
                _check_targets(tuple(targets))
                for target in targets:
                    local, at, domain = target.partition("@")
                    check_local_part(local)
                    ManagementStore._check_domain_name(domain)
                    if not at or len(target) > MAX_ADDRESS:
                        return False
            if "quota_bytes" in request and (
                type(request["quota_bytes"]) is not int or not 0 <= request["quota_bytes"] <= MAX_INT
            ):
                return False
            if "send_per_hour" in request:
                _check_send_limits(request["send_per_hour"], request["send_per_day"])
            if request["kind"] == "domain.create":
                ManagementStore._check_domain_name(request["name"])
            if request["kind"] == "domain.set_catchall" and request["mailbox_id"] is not None:
                check_projected_id(request["mailbox_id"])
        except ValueError:
            return False
        return True

    def apply_problems(self) -> list[dict]:
        self._require_system()
        with self.lock:
            rows = self.connection.execute(
                """SELECT tenant_id, operation_id, last_error, failures, retry_at FROM outbox_jobs
                   WHERE status <> 'completed' AND last_error IS NOT NULL ORDER BY rowid"""
            ).fetchall()
        names = ("tenant_id", "operation_id", "error", "failures", "retry_at")
        return [dict(zip(names, row, strict=True)) for row in rows]

    def has_leasable_job(self, now: int) -> bool:
        """Whether `lease_job` would find one, without opening a write transaction."""
        self._require_system()
        with self.lock:
            return self.connection.execute(_LEASABLE, (now, now)).fetchone() is not None

    def open_jobs(self, user_id: str | None = None) -> list[dict]:
        """Unfinished transfers (of the tenants of `user_id`), without anything that names a tenant or resource."""
        self._require_actor()
        with self.lock:
            rows = self.connection.execute(
                """SELECT last_error, failures, retry_at, lease_until FROM outbox_jobs
                   WHERE status IN ('pending', 'leased') AND (?1 IS NULL OR tenant_id IS NULL
                   OR tenant_id IN (SELECT tenant_id FROM admin_tenants WHERE admin_id = ?1)) ORDER BY rowid""",
                (user_id,),
            ).fetchall()
        names = ("error", "failures", "retry_at", "lease_until")
        return [dict(zip(names, row, strict=True)) for row in rows]

    def state(self) -> State:
        self._require_system()
        with self._snapshot():
            return self._read_state()

    def _read_state(self) -> State:
        def read(statement: str) -> tuple[tuple, ...]:
            return tuple(tuple(row) for row in self.connection.execute(statement))

        return State(
            read("SELECT COALESCE(MAX(sequence), 0) FROM operations")[0][0],
            read("SELECT tenant_id, id, name FROM domains WHERE enabled = 1 ORDER BY name"),
            read(
                """SELECT m.tenant_id, m.id, m.local_part || '@' || d.name, m.password_hash, m.quota_bytes
                   FROM mailboxes m JOIN domains d ON d.id = m.domain_id
                   WHERE m.enabled = 1 AND d.enabled = 1 AND m.password_hash IS NOT NULL ORDER BY 3"""
            ),
            read(
                """SELECT a.tenant_id, a.id, a.local_part || '@' || d.name, t.target, d.enabled
                   FROM aliases a JOIN domains d ON d.id = a.domain_id
                   LEFT JOIN alias_targets t ON t.alias_id = a.id ORDER BY 3, 4"""
            ),
            read(
                """SELECT 'domain:' || id, 'domain_disabled' FROM domains WHERE enabled = 0
                   UNION ALL
                   SELECT 'mailbox:' || m.id, CASE WHEN d.enabled = 0 THEN 'domain_disabled'
                       WHEN m.enabled = 0 THEN 'mailbox_disabled' ELSE 'no_password' END
                   FROM mailboxes m JOIN domains d ON d.id = m.domain_id
                   WHERE d.enabled = 0 OR m.enabled = 0 OR m.password_hash IS NULL ORDER BY 1"""
            ),
            next(
                (value for (value,) in read("SELECT max_message_bytes FROM settings") if value is not None),
                DEFAULT_MESSAGE_BYTES,
            ),
            namespace_domains=read("SELECT tenant_id, id, name, enabled FROM domains ORDER BY name"),
            occupied=self._occupied(),
            catchalls=read(
                """SELECT c.tenant_id, d.name, m.local_part || '@' || d.name FROM domain_catchalls c
                   JOIN domains d ON d.id = c.domain_id JOIN mailboxes m ON m.id = c.mailbox_id ORDER BY d.name"""
            ),
            signing=read(
                "SELECT tenant_id, name, signing_selector FROM domains "
                "WHERE enabled = 1 AND signing_selector IS NOT NULL ORDER BY name"
            ),
            send_limits=tuple(
                tuple(row)
                for row in self.connection.execute(
                    """SELECT m.local_part || '@' || d.name, COALESCE(m.send_per_hour, ?), m.send_hour_since,
                       COALESCE(m.send_per_day, ?), m.send_day_since
                       FROM mailboxes m JOIN domains d ON d.id = m.domain_id
                       WHERE m.send_per_hour IS NOT NULL OR m.send_per_day IS NOT NULL
                       OR m.send_hour_since > 0 OR m.send_day_since > 0 ORDER BY 1""",
                    (DEFAULT_SEND_PER_HOUR, DEFAULT_SEND_PER_DAY),
                )
            ),
        )

    def _occupied(self, tenant_id: str | None = None) -> tuple[tuple, ...]:
        return tuple(
            tuple(row)
            for row in self.connection.execute(
                """SELECT m.tenant_id, m.id, m.local_part || '@' || d.name, 'mailbox',
                   CASE WHEN d.enabled = 0 THEN 'domain_disabled' WHEN m.enabled = 0 THEN 'mailbox_disabled'
                   WHEN m.password_hash IS NULL THEN 'no_password' WHEN m.receive_no_mail = 1 THEN 'receive_blocked'
                   ELSE 'ready' END FROM mailboxes m JOIN domains d ON d.id = m.domain_id
                   WHERE (?1 IS NULL OR m.tenant_id = ?1)
                   UNION ALL SELECT a.tenant_id, a.id, a.local_part || '@' || d.name, 'alias',
                   CASE WHEN d.enabled = 0 THEN 'domain_disabled' ELSE 'no_live_target' END
                   FROM aliases a JOIN domains d ON d.id = a.domain_id WHERE (?1 IS NULL OR a.tenant_id = ?1)
                   ORDER BY 3""",
                (tenant_id,),
            )
        )

    def _require_capacity(self) -> None:
        """Refuse inside the command's transaction what no generation could hold for any tenant."""
        require_capacity(self._read_state())

    def record_attempt(self, attempt: Attempt) -> None:
        self._require_system()
        with self.transaction() as connection:
            connection.execute(
                """INSERT INTO generation_attempts(request_key, engine, generation, expected_generation,
                   manifest_digest, sequence, state, absent) VALUES (?, ?, ?, ?, ?, ?, 'sending', ?)""",
                (
                    attempt.request_key,
                    attempt.engine,
                    attempt.generation,
                    attempt.expected_generation,
                    attempt.manifest_digest,
                    attempt.sequence,
                    attempt.absent,
                ),
            )

    def settle_attempt(self, request_key: str, *, applied: bool, reason: str | None = None) -> None:
        self._require_system()
        with self.transaction() as connection:
            connection.execute(
                "UPDATE generation_attempts SET state = ?, reason = ? WHERE request_key = ? AND state = 'sending'",
                ("applied" if applied else "not_applied", reason, request_key),
            )
            # The active generation is the applied row or a later one; anything else settled is history.
            connection.execute(_PRUNE_APPLIED if applied else _PRUNE_FAILED, (request_key,))

    def pending_attempts(self) -> list[Attempt]:
        self._require_system()
        return self._attempts(_ATTEMPTS + " WHERE state = 'sending'", ())

    def applied_attempt(self, engine: str) -> Attempt | None:
        self._require_system()
        found = self._attempts(_ATTEMPTS + " WHERE engine = ? AND state = 'applied'", (engine,))
        return found[0] if found else None

    def shrinking_transfer_is_safe(self) -> bool:
        """Do not publish newly deliverable mailboxes before their Dovecot prerequisite."""
        self._require_system()
        with self._snapshot() as connection:
            return not self._dovecot_prerequisite_pending(connection)

    def shrinking_transfer_state(self) -> State | None:
        """Check prerequisites and render input from the same snapshot, not two raced reads."""
        self._require_system()
        with self._snapshot() as connection:
            return None if self._dovecot_prerequisite_pending(connection) else self._read_state()

    @staticmethod
    def _dovecot_prerequisite_pending(connection) -> bool:
        sequence = connection.execute("""SELECT COALESCE(MAX(sequence), 0) FROM generation_attempts
            WHERE engine = 'dovecot' AND state = 'applied'""").fetchone()[0]
        return (
            connection.execute(
                """SELECT 1 FROM operation_effects WHERE sequence > ? AND shrinks = 0
                   AND (json_extract(request_json, '$.kind') LIKE 'mailbox.%'
                        OR json_extract(request_json, '$.kind') = 'domain.set_enabled') LIMIT 1""",
                (sequence,),
            ).fetchone()
            is not None
        )

    def find_attempt(self, engine: str, generation: int, manifest_digest: str) -> Attempt | None:
        self._require_system()
        found = self._attempts(
            _ATTEMPTS + " WHERE engine = ? AND generation = ? AND manifest_digest = ?",
            (engine, generation, manifest_digest),
        )
        return found[0] if found else None

    def _attempts(self, statement: str, values: tuple) -> list[Attempt]:
        with self.lock:
            rows = self.connection.execute(statement, values).fetchall()
        return [Attempt(*row) for row in rows]
