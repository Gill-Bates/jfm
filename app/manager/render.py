#!/usr/bin/env python3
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
DATA_FILES = {"dovecot": "users.json", "kumomta": "policy.json", "rspamd": "settings.json"}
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
    namespace_domains: tuple[tuple, ...] | None = None
    occupied: tuple[tuple, ...] | None = None
    catchalls: tuple[tuple, ...] = ()
    # (address, per hour, since revision, per day, since revision) of mailboxes that differ from the default.
    send_limits: tuple[tuple, ...] = ()
    signing: tuple[tuple[str, str, str], ...] = ()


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
        else {
            "domains": [],
            "occupied": [],
            "recipients": [],
            "senders": [],
            "catchalls": [],
            "send_limits": [],
            "required_tls_domains": [],
            "max_message_bytes": 1,
        }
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
        row = aliases.setdefault(address, (tenant_id, alias_id, bool(enabled), []))
        if target is not None:
            row[3].append(target)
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
    blocked = {row[2] for row in state.occupied or () if row[3] == "mailbox" and row[4] == "receive_blocked"}
    for address in blocked:
        mailboxes.pop(address, None)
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
    for row in state.occupied or ():
        if row[3] == "mailbox" and row[4] != "ready":
            mailboxes.pop(row[2], None)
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


def _database_estimate(domains: list[dict], recipients: list[dict], *tables: list[dict]) -> int:
    """Upper bound of the built rows: every target is stored in the recipients table and in its key index."""
    size = sum(2 * len(d["name"]) + len(d["tenant_id"]) + ROW_OVERHEAD for d in domains)
    for record in recipients:
        row = 2 * len(record["address"]) + len(record["tenant_id"]) + ROW_OVERHEAD
        size += len(record["targets"]) * row + 2 * sum(map(len, record["targets"]))
    for records in tables:
        size += sum(2 * sum(len(str(value)) for value in record.values()) + ROW_OVERHEAD for record in records)
    return size


def _occupancy(state: State, receiving: set[str], absent: dict, fits: Callable) -> list[dict]:
    occupancy = state.occupied
    if occupancy is None:
        occupancy = tuple((t, m, a, "mailbox", "ready") for t, m, a, *_ in state.mailboxes)
        occupancy += tuple((t, m, a, "alias", "no_live_target") for a, (t, m, *_rest) in _aliases(state).items())
    occupied = []
    for tenant_id, resource_id, address, kind, stored_reason in occupancy:
        reason = stored_reason
        if kind == "alias" and address in receiving:
            reason = "ready"
        elif kind == "mailbox" and reason == "ready" and address not in receiving:
            reason = "no_password"
        record = {"tenant_id": tenant_id, "address": address, "kind": kind, "receive_state": reason}
        if not fits("kumomta", occupied=[record]):
            raise LimitError(LIMIT_MESSAGE)
        occupied.append(record)
        if kind == "mailbox" and reason not in {"ready", "receive_blocked"}:
            absent[f"mailbox:{resource_id}"] = reason
    return occupied


def _body(engine: str, state: State, max_message_bytes: int, fits: Callable) -> tuple[dict, set, dict[str, str]]:
    if engine == "rspamd":
        signing = [
            {
                "tenant_id": tenant,
                "domain": domain,
                "selector": selector,
            }
            for tenant, domain, selector in state.signing
        ]
        return {"signing": signing, "add_header_score": 5, "reject_score": 15}, set(), {}
    excluded: set[tuple[str, str]] = set()
    users = _users(state, excluded, fits)
    absent = dict(state.inactive)
    if engine == "dovecot":
        return {"users": users}, excluded, absent
    domains = []
    namespace = state.namespace_domains
    if namespace is None:
        namespace = tuple((*row, True) for row in state.domains)
    for tenant_id, _domain_id, name, enabled in namespace:
        domain = {"tenant_id": tenant_id, "name": name, "enabled": bool(enabled)}
        if fits("kumomta", domains=[domain]):
            domains.append(domain)
        else:
            raise LimitError(LIMIT_MESSAGE)
    recipients = _recipients(state, users, excluded, absent, fits)
    receiving = {record["address"] for record in recipients}
    auth = {user["address"]: user["tenant_id"] for user in users}
    occupied = _occupancy(state, receiving, absent, fits)
    senders = [{"tenant_id": tenant_id, "address": address, "mailbox": address} for address, tenant_id in auth.items()]
    aliases, memos = _aliases(state), {}
    for address, (tenant_id, _alias_id, enabled, _targets) in aliases.items():
        depth, targets = _reach(address, aliases, auth, memos)
        if enabled and address in receiving and depth <= MAX_ALIAS_DEPTH and len(targets) == 1:
            senders.append({"tenant_id": tenant_id, "address": address, "mailbox": targets[0]})
    catchalls = [
        {"tenant_id": tenant_id, "domain": domain, "target": target}
        for tenant_id, domain, target in state.catchalls
        if target in receiving
    ]
    keys = ("mailbox", "hour", "hour_since", "day", "day_since")
    send_limits = [dict(zip(keys, row, strict=True)) for row in state.send_limits if row[0] in auth]
    if _database_estimate(domains, recipients, occupied, senders, catchalls, send_limits) > MAX_ESTIMATE:
        raise LimitError(LIMIT_MESSAGE)
    body = {
        "domains": domains,
        "occupied": occupied,
        "recipients": recipients,
        "senders": sorted(senders, key=lambda record: record["address"]),
        "catchalls": catchalls,
        "send_limits": send_limits,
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
