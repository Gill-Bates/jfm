#
# app/manager/web/status.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Plain words for the observed transfer and service states; nothing observed is never shown as healthy."""

import time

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
