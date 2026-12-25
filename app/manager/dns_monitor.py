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
import json
import logging
import re
import threading
from dataclasses import asdict, replace

from app.broker.errors import Status
from app.broker.fields import is_domain, is_selector

from . import dns, tls_probe
from .dkim import before
from .worker import _without_message

log = logging.getLogger("uvicorn.error.dns")
log.addFilter(_without_message)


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
    mx, txt, *keys = observations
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
            observed = self.observe(lease["source"]["name"], selectors)
            checks = evaluate(observed, inputs)
            if inputs:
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
