#!/usr/bin/env python3
#
# app/manager/web/status.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Plain words for the observed transfer and service states; nothing observed is never shown as healthy."""

import time
from datetime import UTC, datetime

from app.broker.errors import Status
from app.broker.protocol import CORE_ENGINES, SERVICES

from ..broker import BrokerClient, BrokerReply, BrokerUnavailableError
from ..store import UNSETTLED
from ..worker import Worker

_SERVICE_NAMES = {"clamav": "Virus scanner (ClamAV)", "managesieve": "ManageSieve", "pop3": "POP3"}
_SERVICE_STATES = {
    "running": ("success", "Running"),
    "failed": ("danger", "Failed"),
    "disabled": ("neutral", "Off"),
    "pending_enable": ("warning", "Starting"),
    "pending_disable": ("warning", "Stopping"),
}
# Program name: plain name with its job, and what stops while it is down.
_ENGINES = {
    "kumod": ("Receives and sends mail (KumoMTA)", "No mail is received or sent."),
    "dovecot": ("Stores mail and serves mailboxes (Dovecot)", "Mail cannot be delivered to mailboxes or read."),
    "rspamd": ("Filters spam (Rspamd)", "Mail cannot be checked."),
    "valkey": ("Keeps the filter's data (Valkey)", "The mail filter cannot do its checks."),
    "unbound": ("Resolves domain names (Unbound)", "Recipient servers and sender checks cannot be looked up."),
}
_ENGINE_STATES = {
    "running": ("success", "Running"),
    "starting": ("warning", "Starting"),
    "failed": ("danger", "Failed"),
}
_REASONS = {
    "foreign_generation": "A mail engine holds a configuration this database does not know, for example after a "
    "restore or reset. Nothing is overwritten. The operator has to resolve this.",
    "active_generation_unverifiable": "The configuration a mail engine is using cannot be verified.",
    "projection_invalid_or_too_large": "The configuration is invalid or too large for a mail engine.",
    "resource_not_projectable": "A changed entry cannot be represented in a mail engine.",
    "staging_failed": "The configuration could not be prepared on disk.",
    "unconfirmed": "A transfer was sent, but its result is not confirmed. The change may already be active.",
    "broker_unavailable": "The privileged service did not answer. The change may already be active.",
}


REASON_WORDS = _REASONS | {
    "no_password": "No password is set.",
    "domain_disabled": "The domain is disabled.",
    "mailbox_disabled": "The mailbox is disabled.",
    "no_live_target": "No target can receive mail.",
    "deleted": "It was deleted before the change reached the mail engines.",
}


def observe_services(broker: BrokerClient) -> tuple[float, dict, BrokerReply, float] | None:
    """One pass over services and engines; the first missing answer ends it, so a page waits for one timeout only."""
    replies = {}
    try:
        for service in SERVICES:
            replies[service] = broker.observe_service(service)
        engines = broker.observe_engines()
    except BrokerUnavailableError:
        return None
    return time.time(), replies, engines, time.monotonic()


def mail_engines(observed: tuple[float, dict, BrokerReply, float] | None) -> dict:
    """Every core engine is listed; one without a usable answer is not observable."""
    reply = observed[2] if observed else None
    result = reply.result if reply and reply.status == Status.SUCCEEDED and reply.result else {}
    rows = []
    for engine in CORE_ENGINES:
        name, impact = _ENGINES[engine]
        state, word = _ENGINE_STATES.get(result.get(engine), ("warning", "Not observable"))
        rows.append({"name": name, "state": state, "word": word, "impact": impact if state == "danger" else ""})
    return {"rows": rows, "failed": any(row["state"] == "danger" for row in rows)}


def mail_services(observed: tuple[float, dict, BrokerReply, float] | None) -> dict:
    if observed is None:
        detail = "The privileged service gave no observation."
        return {"rows": [], "state": "warning", "word": "Unavailable", "detail": detail}
    items = []
    for service, reply in observed[1].items():
        usable = reply.status == Status.SUCCEEDED and reply.result is not None
        value = reply.result.get("state") if usable else None
        state, word = _SERVICE_STATES.get(value, ("warning", "Not observable"))
        items.append({"name": _SERVICE_NAMES.get(service, service), "state": state, "word": word})
    return {"rows": items}


_CERTIFICATE_ERRORS = {
    "dns_mismatch": "The host name does not point to this server. Check its A and AAAA records.",
    "port80_unreachable": "The certificate authority cannot reach port 80. Open or forward it to this container; "
    "a reverse proxy has to forward /.well-known/acme-challenge/.",
    "rate_limited": "The certificate authority limits requests. Wait; test with the staging directory first.",
    "ca_refused": "The certificate authority refused the request. Check CAA records and the contact address.",
    "invalid_pair": "The certificate and key were refused: names, key match, expiry, key strength and a public chain.",
    "expired": "The certificate has expired.",
    "internal_error": "The certificate could not be processed here. It is tried again.",
}
WARNING_DAYS = 21
DANGER_DAYS = 7


def _usable(reply: BrokerReply | None) -> dict | None:
    result = reply.result if reply and reply.status == Status.SUCCEEDED else None
    return result if result and result.get("setup_available") is True else None


def setup_card(reply: BrokerReply | None) -> dict:
    found = _usable(reply)
    if found is None:
        return {"state": "danger", "word": "Unavailable", "detail": "No usable observation.", "start": False}
    if found.get("setup") == "sealed":
        return {"state": "success", "word": "Finished", "detail": "The setup is sealed.", "start": False}
    if found.get("revision") is None:
        detail = "No host name and certificate settings are installed."
        return {"state": "warning", "word": "Not set up", "detail": detail, "start": True}
    detail = f"Installed for {found.get('host_name')}. Mail reception is not switched on yet."
    return {"state": "warning", "word": "Installed, not finished", "detail": detail, "start": False}


def certificate(reply: BrokerReply | None, now: float) -> dict:
    return certificate_of(_usable(reply), now)


def certificate_of(found: dict | None, now: float) -> dict:
    """Success only for an observed, published certificate with enough lifetime left."""
    shown = {"expires": None, "next_attempt": None, "pending": False}
    if found is None:
        return shown | {"state": "warning", "word": "Unknown", "detail": "No certificate data is available."}
    expires = found.get("certificate_not_after")
    shown |= {"expires": expires, "next_attempt": found.get("next_attempt_at")}
    days = None
    if expires:
        days = (datetime.strptime(expires, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC).timestamp() - now) / 86400
    state, word, detail = _certificate_words(found, days)
    pending = found.get("revision") is not None and (word == "Pending" or found.get("certificate_state") == "failed")
    return shown | {"state": state, "word": word, "detail": detail, "pending": pending}


def _certificate_words(found: dict, days: float | None) -> tuple[str, str, str]:
    state, error = found.get("certificate_state"), found.get("certificate_error")
    detail = _CERTIFICATE_ERRORS.get(error, "")
    if found.get("revision") is None:
        shown = ("neutral", "None", "No certificate is requested yet.")
    elif error == "expired" or (days is not None and days <= 0):
        shown = ("danger", "Expired", detail or _CERTIFICATE_ERRORS["expired"])
    elif days is not None and days < DANGER_DAYS:
        shown = ("danger", "Expires soon", detail or "No renewal has succeeded.")
    elif state == "failed":
        shown = ("danger", "Failed", detail or "The request failed.")
    elif days is not None and days < WARNING_DAYS:
        shown = ("warning", "Expires soon", detail or "No renewal has succeeded.")
    elif state == "published" and days is not None:
        shown = ("success", "Issued", "A certificate is stored for the mail server.")
    elif state == "staging_issued":
        detail = "The test order succeeded. Switch to the production directory for a usable certificate."
        shown = ("warning", "Test certificate only", detail)
    elif found.get("tls_mode") == "manual":
        shown = ("warning", "Pending", "Waiting for the operator's files fullchain.pem and privkey.pem.")
    else:
        shown = ("warning", "Pending", "The certificate has not been obtained yet.")
    return shown


def transfer(worker: Worker, jobs: list[dict]) -> dict:
    state, word, detail = _transfer(worker, jobs)
    return {"state": state, "word": word, "detail": detail}


def _transfer(worker: Worker, jobs: list[dict]) -> tuple[str, str, str]:
    # The engine prefix names which one lags; the words do not depend on it.
    errors = [job["error"].rpartition(":")[2] for job in jobs if job["error"]]
    failed = [error for error in errors if error not in UNSETTLED]
    count = f"{len(jobs)} change(s) waiting."
    if not worker.alive:
        shown = ("danger", "Not running", "Changes are stored but not transferred. Restart the manager.")
    elif "foreign_generation" in errors:
        shown = ("danger", "Needs the operator", _REASONS["foreign_generation"])
    elif worker.state == "error":
        shown = ("danger", "Failed", "The transfer stopped on an internal error and is retried.")
    elif not jobs:
        shown = ("neutral", "No changes waiting", "Nothing is waiting for transfer.")
    elif failed:
        reason = _REASONS.get(failed[0], "A mail engine refused the configuration.")
        attempts = max(job["failures"] for job in jobs)
        shown = ("danger", "Failed", f"{reason} Failed attempts: {attempts}. {count}")
    elif errors:
        shown = ("warning", "Unconfirmed", f"{_REASONS[errors[0]]} {count}")
    elif worker.state == "waiting_for_ownership":
        shown = ("warning", "Pending", f"Waiting until the installation has a verified owner. {count}")
    else:
        shown = ("warning", "Pending", count)
    return shown
