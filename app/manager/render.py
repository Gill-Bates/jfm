#
# app/manager/render.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Pure rendering of a management state snapshot into the broker's closed data files."""

import json
from collections.abc import Callable
from dataclasses import dataclass, replace

from app.broker import builder, projections

from .mailsize import DEFAULT_MESSAGE_BYTES

MAX_ALIAS_DEPTH = 8
MAX_ALIAS_TARGETS = 100
ROLE_ADDRESSES = ("postmaster", "abuse")
# rspamd is absent: the state holds neither signing keys nor scores.
DATA_FILES = {"dovecot": "users.json", "kumomta": "policy.json"}
MAX_MESSAGE_BYTES = 512 * 1024 * 1024
LIMIT_MESSAGE = "The installation would not fit one engine generation"
# Page slack of the builder's B-trees; only recipient rows can grow far beyond their JSON size.
MAX_ESTIMATE = builder.MAX_DATABASE * 7 // 10
ROW_OVERHEAD = 32


class LimitError(ValueError):
    """The state does not fit one engine generation of the broker."""


@dataclass(frozen=True)
class State:
    """One consistent snapshot of everything a generation is rendered from."""

    sequence: int
    domains: tuple[tuple, ...]
    mailboxes: tuple[tuple, ...]
    aliases: tuple[tuple, ...]
    # ("kind:id", reason) of domains and mailboxes that no generation of this snapshot holds.
    inactive: tuple[tuple[str, str], ...] = ()
    max_message_bytes: int = DEFAULT_MESSAGE_BYTES


@dataclass(frozen=True)
class Rendered:
    data: bytes
    # (kind, resource ID) pairs left out because a record does not fit the broker's schema.
    excluded: frozenset[tuple[str, str]]
    # Why "kind:id" is absent from this generation.
    absent: dict[str, str]


def _fits(engine: str, **lists) -> bool:
    empty = (
        {"users": []}
        if engine == "dovecot"
        else {"domains": [], "recipients": [], "required_tls_domains": [], "max_message_bytes": 1}
    )
    return projections.SCHEMAS[engine][DATA_FILES[engine]]({**empty, **lists})


def _users(state: State, excluded: set[tuple[str, str]], fits: Callable) -> list[dict]:
    users = []
    for tenant_id, mailbox_id, address, password_hash, quota_bytes in state.mailboxes:
        user = {
            "tenant_id": tenant_id,
            "mailbox_id": mailbox_id,
            "address": address,
            "password_hash": password_hash,
            "quota_bytes": quota_bytes,
        }
        if fits("dovecot", users=[user]):
            users.append(user)
        else:
            excluded.add(("mailbox", mailbox_id))
    return users


def resolve_alias(address: str, targets_of: Callable, memo: dict) -> tuple[int, frozenset[str]]:
    """Alias depth and reached non-alias addresses; every address is expanded once per `memo`.

    `targets_of` returns None for an address that is no alias, which has depth 0 live or not.
    """
    if address not in memo:
        memo[address] = (0, frozenset())  # ends a cycle
        targets = targets_of(address)
        if targets is None:
            memo[address] = (0, frozenset({address}))
        else:
            found = [resolve_alias(target, targets_of, memo) for target in targets]
            depth = 1 + max((depth for depth, _ in found), default=0)
            memo[address] = (depth, frozenset().union(*(leafs for _, leafs in found)))
    return memo[address]


def _aliases(state: State) -> dict[str, tuple[str, str, bool, list[str]]]:
    aliases: dict[str, tuple[str, str, bool, list[str]]] = {}
    for tenant_id, alias_id, address, target, enabled in state.aliases:
        aliases.setdefault(address, (tenant_id, alias_id, bool(enabled), []))[3].append(target)
    return aliases


def _lookup(aliases: dict, tenant_id: str) -> Callable:
    def targets_of(address: str) -> list[str] | None:
        alias = aliases.get(address)
        if not alias or alias[0] != tenant_id:
            return None
        return alias[3] if alias[2] else []

    return targets_of


def _reach(address: str, aliases: dict, mailboxes: dict[str, str], memos: dict) -> tuple[int, list[str]]:
    """An alias's depth and the live mailboxes of its tenant behind it."""
    tenant_id = aliases[address][0]
    depth, reached = resolve_alias(address, _lookup(aliases, tenant_id), memos.setdefault(tenant_id, {}))
    return depth, sorted(leaf for leaf in reached if mailboxes.get(leaf) == tenant_id)


def _projectable(record: dict, depth: int, fits: Callable) -> bool:
    return depth <= MAX_ALIAS_DEPTH and fits("kumomta", recipients=[record])


def deliveries(state: State, enabled: set[str], addresses: set[str]) -> dict[str, list[str]]:
    """The mailboxes behind each deliverable one of `addresses` when exactly the domains in `enabled` are.

    `state` also holds the live mailboxes and the aliases of disabled domains.
    """

    def on(address: str) -> bool:
        return address.rpartition("@")[2] in enabled

    aliases = {address: (row[0], row[1], on(address), row[3]) for address, row in _aliases(state).items()}
    reached: set[str] = set()
    waiting = list(addresses)
    while waiting:
        address = waiting.pop()
        if address not in reached:
            reached.add(address)
            waiting.extend(aliases[address][3] if address in aliases else ())
    part = replace(state, mailboxes=tuple(row for row in state.mailboxes if row[2] in reached and on(row[2])))
    mailboxes = {user["address"]: user["tenant_id"] for user in _users(part, set(), _fits)}
    memos: dict[str, dict] = {}
    found = {address: [address] for address in addresses if address in mailboxes}
    for address in addresses:
        if address not in aliases or not on(address):
            continue
        depth, leafs = _reach(address, aliases, mailboxes, memos)
        record = {"tenant_id": aliases[address][0], "address": address, "targets": leafs}
        if leafs and _projectable(record, depth, _fits):
            found[address] = leafs
    return found


def _recipients(
    state: State, users: list[dict], excluded: set[tuple[str, str]], absent: dict[str, str], fits: Callable
) -> list[dict]:
    mailboxes = {user["address"]: user["tenant_id"] for user in users}
    aliases = _aliases(state)
    memos: dict[str, dict] = {}
    recipients = [{"tenant_id": t, "address": a, "targets": [a]} for a, t in mailboxes.items()]
    total = len(recipients)
    for address, (tenant_id, alias_id, enabled, _) in aliases.items():
        depth, leafs = _reach(address, aliases, mailboxes, memos)
        if not enabled or not leafs:
            absent[f"alias:{alias_id}"] = "no_live_target" if enabled else "domain_disabled"
            continue
        total += len(leafs)
        if total > projections.MAX_TOTAL_TARGETS:
            raise LimitError(LIMIT_MESSAGE)
        record = {"tenant_id": tenant_id, "address": address, "targets": leafs}
        if _projectable(record, depth, fits):
            recipients.append(record)
        else:
            excluded.add(("alias", alias_id))
    return sorted(recipients, key=lambda record: record["address"])


def _database_estimate(domains: list[dict], recipients: list[dict]) -> int:
    """Upper bound of the built rows: every target is stored in the recipients table and in its key index."""
    size = sum(2 * len(d["name"]) + len(d["tenant_id"]) + ROW_OVERHEAD for d in domains)
    for record in recipients:
        row = 2 * len(record["address"]) + len(record["tenant_id"]) + ROW_OVERHEAD
        size += len(record["targets"]) * row + 2 * sum(map(len, record["targets"]))
    return size


def _body(engine: str, state: State, max_message_bytes: int, fits: Callable) -> tuple[dict, set, dict[str, str]]:
    excluded: set[tuple[str, str]] = set()
    users = _users(state, excluded, fits)
    absent = dict(state.inactive)
    if engine == "dovecot":
        return {"users": users}, excluded, absent
    domains = []
    for tenant_id, domain_id, name in state.domains:
        domain = {"tenant_id": tenant_id, "name": name}
        if fits("kumomta", domains=[domain]):
            domains.append(domain)
        else:
            excluded.add(("domain", domain_id))
    recipients = _recipients(state, users, excluded, absent, fits)
    if _database_estimate(domains, recipients) > MAX_ESTIMATE:
        raise LimitError(LIMIT_MESSAGE)
    body = {
        "domains": domains,
        "recipients": recipients,
        "required_tls_domains": [],
        "max_message_bytes": max_message_bytes,
    }
    return body, excluded, absent


def _encode(body: dict) -> bytes:
    data = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    if len(data) > projections.MAX_DATA_FILE:
        raise LimitError(LIMIT_MESSAGE)
    return data


def require_capacity(state: State) -> None:
    """Raise LimitError by sizes and counts alone; schema validation is left to `render` for speed."""
    for engine in DATA_FILES:
        body = _body(engine, state, MAX_MESSAGE_BYTES, lambda *_args, **_lists: True)[0]
        rows = [len(value) for value in body.values() if isinstance(value, list)]
        targets = sum(len(record["targets"]) for record in body.get("recipients", ()))
        if max(*rows, targets) > projections.MAX_TOTAL_TARGETS:
            raise LimitError(LIMIT_MESSAGE)
        _encode(body)


def render(engine: str, state: State) -> Rendered:
    body, excluded, absent = _body(engine, state, state.max_message_bytes, _fits)
    data = _encode(body)
    if projections.validate_data(engine, DATA_FILES[engine], data) is None:
        raise LimitError(LIMIT_MESSAGE)
    return Rendered(data, frozenset(excluded), absent)
