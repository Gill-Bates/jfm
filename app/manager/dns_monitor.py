#!/usr/bin/env python3
#
# app/manager/dns_monitor.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Durable monitoring attempts; never apply configuration or infer production readiness."""

import base64
import binascii
import hashlib
import ipaddress
import json
import logging
import re
import threading
from dataclasses import asdict, replace
from urllib.parse import unquote_to_bytes, urlsplit

from app.broker.errors import Status
from app.broker.fields import is_domain, is_selector

from . import dns, spf, tls_probe
from .dkim import before
from .worker import _without_message

log = logging.getLogger("uvicorn.error.dns")
log.addFilter(_without_message)
MAX_PERCENT = 100
MAX_PERCENT_DIGITS = 3
IPV6 = 6
MAX_INTERVAL = (1 << 32) - 1
MAX_REPORT_SIZE = (1 << 64) - 1
ASCII_SPACE = 32
ASCII_DELETE = 127


def _check(kind, state, reason, found, expected) -> dict:
    return {"kind": kind, "selector": "", "state": state, "reason": reason, "found": found, "expected": expected}


def _permits(value: str, required: set[str]) -> bool:
    unfolded = re.sub(r"\r\n(?=[ \t])", "", value)
    tokens = [token.strip(" \t") for token in unfolded.split(":")]
    word = r"[A-Za-z](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
    pattern = rf"(?:{word}|\*)" if "*" in required else word
    return all(re.fullmatch(pattern, token) for token in tokens) and bool(required.intersection(tokens))


def _dkim(record: str, expected: str) -> bool:
    tags = {}
    for part in record.split(";"):
        if not part.strip():
            continue
        key, separator, value = part.partition("=")
        key = key.strip()
        if not separator or not key or key in tags:
            return False
        tags[key] = value if key in {"h", "s"} else value.strip(" \t")
    if tags.get("v", "DKIM1") != "DKIM1" or tags.get("k", "rsa") != "rsa" or "y" in tags.get("t", "").split(":"):
        return False
    if "h" in tags and not _permits(tags["h"], {"sha256"}):
        return False
    if "s" in tags and not _permits(tags["s"], {"*", "email"}):
        return False
    try:
        found = base64.b64decode("".join(tags.get("p", "").split()), validate=True)
        return bool(found) and found == base64.b64decode(expected, validate=True)
    except ValueError, binascii.Error:
        return False


def evaluate(observations: tuple[dns.Observation, ...], inputs: dict | None) -> list[dict]:
    mx, txt = observations[:2]
    keys = [row for row in observations[2:] if "._domainkey." in row.name]
    host = inputs["host_name"] if inputs else None
    found = [asdict(record) for record in mx.records]
    state, reason = "unknown", mx.reason or "setup_unavailable"
    if inputs and mx.state != "unknown":
        state = "correct" if mx.state == "observed" and all(record.name == host for record in mx.records) else "wrong"
        reason = "matches_host" if state == "correct" else "mx_missing_or_elsewhere"
    checks = [
        _check("mx", state, reason, found, host),
        _check(
            "spf",
            "unknown",
            txt.reason if txt.state == "unknown" and txt.reason else "sending_addresses_unavailable",
            list(txt.records),
            None,
        ),
        _check("certificate", "unknown", "certificate_unverified", [], host),
    ]
    if inputs is None or not inputs["keys"]:
        checks.append(_check("dkim", "unknown", "keys_unavailable" if inputs is None else "no_active_key", [], None))
    else:
        for observation, key in zip(keys, inputs["keys"], strict=True):
            state, reason = "unknown", observation.reason
            if observation.state != "unknown":
                state = (
                    "correct"
                    if len(observation.records) == 1 and _dkim(observation.records[0], key["public_key"])
                    else "wrong"
                )
                reason = "key_matches" if state == "correct" else "key_missing_or_mismatched"
            checks.append(
                _check("dkim", state, reason, list(observation.records), key["public_key"])
                | {"selector": key["selector"]}
            )
    return checks


def _dmarc(row):
    found = [value for value in row.records if re.match(r"v[ \t]*=[ \t]*DMARC1(?:[ \t]*;|[ \t]*$)", value)]
    state, reason = "unknown", row.reason or "not_observed"
    if row.state != "unknown":
        valid = len(found) == 1
        tags = {}
        parts = found[0].split(";") if valid else []
        if parts and not parts[-1].strip(" \t"):
            parts.pop()
        for part in parts:
            key, separator, value = part.partition("=")
            key, value = key.strip(" \t"), value.strip(" \t")
            if (
                not separator
                or not re.fullmatch("[a-z][a-z0-9]*", key)
                or not value
                or key in tags
                or any(
                    (ord(character) < ASCII_SPACE and character != "\t") or ord(character) == ASCII_DELETE
                    for character in part
                )
            ):
                valid = False
            tags[key] = value
        valid = valid and list(tags)[:2] == ["v", "p"] and tags.get("v") == "DMARC1"
        valid = valid and tags.get("p") in {"none", "quarantine", "reject"}
        valid = valid and all(tags.get(key, "r") in {"r", "s"} for key in ("adkim", "aspf"))
        valid = valid and ("sp" not in tags or tags["sp"] in {"none", "quarantine", "reject"})
        valid = valid and (
            "pct" not in tags or (len(tags["pct"]) <= MAX_PERCENT_DIGITS and _unsigned(tags["pct"], MAX_PERCENT))
        )
        valid = valid and ("ri" not in tags or _unsigned(tags["ri"], MAX_INTERVAL))
        valid = valid and ("fo" not in tags or all(value in {"0", "1", "d", "s"} for value in tags["fo"].split(":")))
        valid = valid and (
            "rf" not in tags or all(re.fullmatch("[a-z][a-z0-9-]*", value) for value in tags["rf"].split(":"))
        )
        valid = valid and all(
            _report_uri(value.strip(" \t")) for key in ("rua", "ruf") if key in tags for value in tags[key].split(",")
        )
        state, reason = ("correct", "domain_record_valid") if valid else ("wrong", "dmarc_missing_or_invalid")
    return _check(
        "dmarc",
        state,
        reason,
        list(row.records),
        {"name": row.name, "scope": "exact_domain_no_org_fallback", "report_uri_profile": "ascii_mailto_no_headers"},
    )


def _unsigned(value, maximum):
    if not re.fullmatch("[0-9]+", value):
        return False
    significant = value.lstrip("0") or "0"
    return len(significant) <= len(str(maximum)) and int(significant) <= maximum


def _report_uri(value):
    if not value.isascii() or any(
        ord(character) <= ASCII_SPACE or ord(character) == ASCII_DELETE for character in value
    ):
        return False
    uri, separator, size = value.partition("!")
    if separator and (not re.fullmatch("[0-9]+[kmgt]?", size) or not _unsigned(size.rstrip("kmgt"), MAX_REPORT_SIZE)):
        return False
    if re.search(r"%(?![0-9A-Fa-f]{2})", uri):
        return False
    parsed = urlsplit(uri)
    if (
        parsed.scheme != "mailto"
        or parsed.netloc
        or parsed.query
        or parsed.fragment
        or parsed.path.count("@") != 1
        or not re.fullmatch(r"(?:[A-Za-z0-9._~$'()*+:@-]|%[0-9A-Fa-f]{2})+", parsed.path)
    ):
        return False
    try:
        decoded = unquote_to_bytes(parsed.path).decode("ascii")
    except UnicodeError:
        return False
    local, separator, domain = decoded.rpartition("@")
    atom = r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+"
    quoted = r'"(?:[\x20\x21\x23-\x5b\x5d-\x7e]|\\[\x20-\x7e])*"'
    return (
        separator == "@"
        and is_domain(domain.lower())
        and bool(re.fullmatch(rf"(?:{atom}(?:\.{atom})*|{quoted})", local))
    )


def additional(observations, inputs, addresses):
    host = inputs["host_name"]
    domain = observations[0].name
    rows = {(row.kind, row.name): row for row in observations}
    result = [_dmarc(rows[("txt", "_dmarc." + domain)])]
    for kind, version in (("a", 4), ("aaaa", IPV6)):
        row = rows[(kind, host)]
        expected = [address for address in addresses if (":" in address) == (version == IPV6)]
        state, reason = "unknown", (row.reason or "native_error") if expected else "address_family_unconfigured"
        if expected and row.state != "unknown":
            state = "correct" if set(row.records) == set(expected) else "wrong"
            reason = "declared_addresses_match" if state == "correct" else "forward_mismatch"
        result.append(_check(kind, state, reason, list(row.records), expected))
    for address in addresses:
        row = rows[("ptr", ipaddress.ip_address(address).reverse_pointer)]
        forward = rows[("aaaa" if ":" in address else "a", host)]
        state, reason = "unknown", row.reason or forward.reason
        if row.state != "unknown" and forward.state != "unknown":
            state = (
                "correct" if row.state == "observed" and host in row.records and address in forward.records else "wrong"
            )
            reason = "forward_confirmed_ptr" if state == "correct" else "ptr_mismatch"
        result.append(_check("ptr", state, reason, list(row.records), host) | {"selector": address})
    if not addresses:
        result.append(_check("ptr", "unknown", "sending_addresses_unavailable", [], host))
    result.append(spf.observe(domain, host, addresses, (rows[("txt", domain)], rows[("txt", host)])))
    return result


def snapshot(broker, domain: str) -> dict | None:
    """Trusted broker setup and public keys, without private material or a claimed cross-store epoch."""
    setup = broker.ownership()
    if setup.status != Status.SUCCEEDED or not setup.result or not setup.result.get("setup_available"):
        return None
    host = setup.result.get("host_name")
    revision = setup.result.get("revision")
    if not is_domain(host) or type(revision) is not int or revision <= 0:
        return None
    result = broker.observe_dkim(before(domain))
    if result.status != Status.SUCCEEDED or result.result is None or domain in result.result["unreadable"]:
        return None
    keys = sorted(
        (key for key in result.result["keys"] if key["domain"] == domain and key["retired_at"] is None),
        key=lambda key: key["selector"],
    )
    if len(keys) > dns.MAX_SELECTORS or any(not is_selector(key["selector"]) for key in keys):
        return None
    return {
        "host_name": host,
        "revision": revision,
        "keys": [{"selector": key["selector"], "public_key": key["public_key"]} for key in keys],
    }


class DnsMonitor:
    def __init__(self, store, broker, clock, observe=dns.observe):
        self.store, self.broker, self.clock, self.observe = store, replace(broker, timeout=3.0), clock, observe
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._thread = threading.Thread(target=self._run, name="dns-monitor", daemon=True)

    @property
    def alive(self):
        return self._thread.is_alive()

    def start(self):
        self._thread.start()

    def wake(self):
        self._wake.set()

    def stop(self):
        self._stop.set()
        self._wake.set()
        if self._thread.ident is not None:
            # Native I/O is bounded; closing the borrowed database before this join is unsafe.
            self._thread.join()

    def cycle(self):
        lease = self.store.lease_dns_check(int(self.clock()))
        if lease is None:
            return False
        inputs = None
        try:
            inputs = snapshot(self.broker, lease["source"]["name"])
            selectors = tuple(key["selector"] for key in inputs["keys"]) if inputs else ()
            addresses = tuple(lease["source"].get("smtp_sending_addresses", []))
            observed = (
                self.observe(lease["source"]["name"], selectors, inputs["host_name"], addresses)
                if inputs
                else self.observe(lease["source"]["name"], selectors)
            )
            checks = evaluate(observed, inputs)
            if inputs:
                extra = additional(observed, inputs, addresses)
                checks = [check for check in checks if check["kind"] != "spf"] + extra
                certificate = tls_probe.observe(inputs["host_name"], inputs["revision"])
                checks = [certificate if check["kind"] == "certificate" else check for check in checks]
            current = snapshot(self.broker, lease["source"]["name"])
            stale = inputs != current
        except Exception:
            log.exception("event=dns_attempt_failed")
            checks = [
                _check(kind, "unknown", "monitor_unavailable", [], None)
                for kind in ("mx", "spf", "dkim", "certificate")
            ]
            stale = False
        digest = hashlib.sha256(json.dumps(inputs, sort_keys=True).encode()).hexdigest()
        transitions = self.store.finish_dns_check(lease, checks, digest, int(self.clock()), stale=stale)
        for transition in transitions:
            log.warning("%s", json.dumps(transition, ensure_ascii=True))
        return True

    def _run(self):
        while not self._stop.is_set():
            self._wake.clear()
            try:
                worked = self.cycle()
            except Exception:
                log.exception("event=dns_monitor_cycle_failed")
                worked = False
            if not worked:
                self._wake.wait(5)
            else:
                self._stop.wait(0.05)
