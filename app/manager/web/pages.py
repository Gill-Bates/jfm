#!/usr/bin/env python3
#
# app/manager/web/pages.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""The GUI pages and the routes of the listed assets."""

import asyncio
import json
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated
from urllib.parse import urlencode

from fastapi import APIRouter, FastAPI, Query, Request, Response
from fastapi.responses import HTMLResponse, RedirectResponse
from jinja2 import Environment, FileSystemLoader, StrictUndefined

from ..access import Need, allows, requires
from ..audit import KINDS, PAGE, AuditQuery
from ..dashboard import COLUMNS, MAX_HEIGHT, MAX_ROW, MIN_SIZE, arranged
from ..dkim import list_domain_keys
from ..management import ManagementError
from ..setup import DIRECTORIES, mail_domain_of
from ..users import Users
from .assets import Asset, load_assets
from .status import REASON_WORDS, certificate, certificate_of, mail_engines, mail_services, setup_card, transfer

TEMPLATES = Path(__file__).resolve().parents[1] / "templates"
PUBLIC_PAGES = ("/login", "/claim")
# Per observation; the shared broker call runs on after it.
PAGE_WAIT_SECONDS = 2.0
# Also the only return targets after a login.
PROTECTED_PAGES = (
    "/",
    "/dashboard",
    "/domains",
    "/mailboxes",
    "/aliases",
    "/settings",
    "/password",
    "/wizard",
    "/users",
    "/audit",
)
EFFECT_WORDS = {
    "pending": ("warning", "Pending"),
    "unconfirmed": ("warning", "Unconfirmed"),
    "effective": ("success", "Effective"),
    "not_effective": ("neutral", "Not effective"),
    "failed": ("danger", "Failed"),
}
GIB = 1024**3
MIB = 1024**2
MONITOR_PAGE_LIMIT = 10
CHECK_WORDS = {"correct": ("success", "Correct"), "wrong": ("danger", "Wrong"), "unknown": ("neutral", "Unknown")}

router = APIRouter(include_in_schema=False)


def _timestamp(value: float) -> str:
    return datetime.fromtimestamp(value, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _mib(value: int) -> str:
    return f"{value / MIB:.1f} MiB"


def _quota(value: int) -> str:
    if not value:
        return "Unlimited"
    for size, unit in ((GIB, "GiB"), (MIB, "MiB")):
        if value % size == 0:
            return f"{value // size} {unit}"
    return f"{value} bytes"


def _check_value(value) -> str:
    if value is None:
        return "Unknown"
    if isinstance(value, str):
        return value or "None found"
    return json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2)


def _dns_view(management, domain: dict) -> dict:
    try:
        view = management.dns_monitor_view(domain["id"])
    except ManagementError:
        return {"domain_id": domain["id"], "domain": domain["name"], "unavailable": True}
    checks = []
    for check in view["checks"]:
        alarm = check["alarm"]
        checks.append(
            check
            | {
                "label": check["kind"].replace("_", " ").upper(),
                "tone": CHECK_WORDS.get(check["state"], CHECK_WORDS["unknown"])[0],
                "word": CHECK_WORDS.get(check["state"], CHECK_WORDS["unknown"])[1],
                "checked": _timestamp(check["checked_at"]) if check["checked_at"] is not None else None,
                "found_text": _check_value(check["found"]),
                "expected_text": _check_value(check["expected"]),
                "alarm": alarm
                and {
                    "since": _timestamp(alarm["since"]),
                    "found_text": _check_value(alarm["found"]),
                    "expected_text": _check_value(alarm["expected"]),
                },
            }
        )
    return view | {
        "unavailable": False,
        "checks": checks,
        "due": _timestamp(view["due_at"]) if view["due_at"] else None,
        "attempted": _timestamp(view["last_attempt_at"]) if view["last_attempt_at"] is not None else None,
        "completed": _timestamp(view["last_completed_at"]) if view["last_completed_at"] is not None else None,
    }


def _dashboard_dns(management) -> dict:
    page = management.list_domain_catalog(limit=MONITOR_PAGE_LIMIT)
    return {"rows": [_dns_view(management, domain) for domain in page["items"]], "next": page["next"]}


def _listing(management, kind: str, wanted: str, after: str) -> dict:
    """The same application functions the REST adapter calls, read for one page."""
    tenants = management.tenant_choices()
    wanted = wanted or (tenants[0]["id"] if tenants else "")
    context = {
        "tenants": tenants,
        "tenant": None,
        "page": None,
        "domains": [],
        "choices": [],
        "missing": False,
        "pending": False,
    }
    if not wanted:
        return context
    try:
        tenant = management.tenant(wanted)
        readers = {"mailboxes": management.list_mailboxes, "aliases": management.list_aliases}
        page = readers[kind](wanted, after)
        context["domains"] = management.domain_choices(wanted)
    except ManagementError:
        return {**context, "missing": True}
    pending = any(item["effect"]["state"] in ("pending", "unconfirmed") for item in page["items"])
    return {**context, "tenant": {**tenant, "revision": page["revision"]}, "page": page, "pending": pending}


def _management(request: Request):
    session = request.state.session
    return request.app.state.management.acting(request.state.actor, all_tenants=session.all_tenants)


def _can(session, need: str) -> bool:
    return not session.must_change_password and allows(session.role, session.all_tenants, Need(need))


def _dkim_keys(state, management, domain_id: str) -> dict | None:
    """The keys of the one chosen domain, so that a page asks the broker once; `problem` when not observable."""
    if not domain_id:
        return None
    try:
        name = management.domain_view(domain_id)["name"]
    except ManagementError:
        return {"domain_id": None}
    try:
        return {
            "domain_id": domain_id,
            "problem": None,
            **list_domain_keys(management, state.broker, domain_id),
        }
    except ManagementError as error:
        if error.code == "not_found":
            return {"domain_id": None}
        return {"domain_id": domain_id, "domain": name, "problem": error.detail, "keys": [], "allowed_actions": []}


async def _listing_page(request: Request, kind: str, tenant: str, after: str) -> HTMLResponse:
    management = _management(request)
    context = await asyncio.to_thread(_listing, management, kind, tenant[:64], after[:320])
    return _render(request, f"{kind}.html", session=request.state.session, current=f"/{kind}", **context)


def _domain_listing(management, query: str, after: str) -> dict:
    try:
        page = management.list_domain_catalog(query=query, after=after, limit=MONITOR_PAGE_LIMIT)
    except ManagementError as error:
        return {"page": None, "catalog_error": error.detail, "pending": False}
    for item in page["items"]:
        item["monitoring"] = _dns_view(management, item)
        item["choices"] = []
        if not item["enabled"] and "Create alias" in item["allowed_actions"]:
            cursor = ""
            while True:
                try:
                    mailboxes = management.domain_mailboxes(item["id"], after=cursor)
                except ManagementError:
                    break
                item["choices"].extend(
                    mailbox["address"]
                    for mailbox in mailboxes["items"]
                    if mailbox["enabled"] and mailbox["has_password"] and not mailbox["receive_no_mail"]
                )
                if not mailboxes["next"]:
                    break
                cursor = mailboxes["next"]
    pending = any(item["effect"]["state"] in ("pending", "unconfirmed") for item in page["items"])
    return {"page": page, "catalog_error": None, "pending": pending}


def _render(request: Request, template: str, **context) -> HTMLResponse:
    page = request.app.state.templates.get_template(template)
    return HTMLResponse(page.render(**context))


@router.get("/")
@requires(Need.READ)
async def home() -> RedirectResponse:
    return RedirectResponse("/dashboard", status_code=303)


@router.get("/login")
@requires(Need.PUBLIC)
async def login_page(request: Request) -> HTMLResponse:
    return _render(request, "login.html", session=None)


@router.get("/claim")
@requires(Need.PUBLIC)
async def claim_page(request: Request) -> HTMLResponse:
    state = request.scope["state"]
    owner_missing, address_missing = state.get("owner_missing", False), state.get("address_missing", False)
    return _render(request, "claim.html", session=None, owner_missing=owner_missing, address_missing=address_missing)


@router.get("/password")
@requires(Need.ACCOUNT)
async def password_page(request: Request) -> Response:
    if not request.state.session.must_change_password:
        return RedirectResponse("/dashboard", status_code=303)
    return _render(request, "password.html", session=request.state.session, current="/password")


@router.get("/domains")
@requires(Need.READ)
async def domains_page(
    request: Request, q: Annotated[str, Query(max_length=253)] = "", after: str = "", dkim: str = ""
) -> HTMLResponse:
    management = _management(request)
    context = await asyncio.to_thread(_domain_listing, management, q, after)
    keys = await asyncio.to_thread(_dkim_keys, request.app.state, management, dkim)
    return _render(
        request,
        "domains.html",
        session=request.state.session,
        current="/domains",
        q=q,
        after=after,
        dkim=keys,
        **context,
    )


@router.get("/mailboxes")
@requires(Need.READ)
async def mailboxes_page(request: Request, tenant: str = "", after: str = "") -> HTMLResponse:
    return await _listing_page(request, "mailboxes", tenant, after)


@router.get("/aliases")
@requires(Need.READ)
async def aliases_page(request: Request, tenant: str = "", after: str = "") -> HTMLResponse:
    return await _listing_page(request, "aliases", tenant, after)


@router.get("/settings")
@requires(Need.INSTALL)
async def settings_page(request: Request) -> HTMLResponse:
    management = _management(request)
    settings = await asyncio.to_thread(management.settings)
    access = await asyncio.to_thread(management.access, int(request.app.state.clock()))
    effect = settings["mail_size"]["effect"]
    pending = bool(effect) and effect["state"] in ("pending", "unconfirmed")
    peer = request.client.host if request.client else ""
    forwarded = [value for key, value in request.headers.raw if key.lower() == b"x-forwarded-for"]
    change = access["pending"]
    return _render(
        request,
        "settings.html",
        session=request.state.session,
        current="/settings",
        revision=settings["revision"],
        size=settings["mail_size"],
        lifetime=settings["session"],
        sending=settings["smtp_sending_addresses"],
        pending=pending,
        public_url=access["public_url"] or request.state.settings.public_origin,
        change=change and {**change, "until": _timestamp(change["until"])},
        at_new_address=request.state.pending_address and change is not None,
        proxies=access["trusted_proxies"],
        peer=peer,
        client=request.state.settings.source(peer, [value.decode("latin-1") for value in forwarded]),
    )


@router.get("/dashboard")
@requires(Need.READ)
async def dashboard_page(request: Request) -> HTMLResponse:
    state = request.app.state
    reply = await state.claim_observer.latest(state.broker, PAGE_WAIT_SECONDS)
    ownership = None if reply is None or reply.result.get("available") is not True else reply.result.get("claim")
    session = request.state.session
    worker = state.worker
    rows = await asyncio.to_thread(
        state.store.acting(request.state.actor).open_jobs, None if session.all_tenants else session.admin_id
    )
    observed = await state.service_observer.latest(state.broker, PAGE_WAIT_SECONDS, stale=True)
    saved = await asyncio.to_thread(state.store.acting(request.state.actor).dashboard_layout)
    monitoring = await asyncio.to_thread(_dashboard_dns, _management(request))
    return _render(
        request,
        "dashboard.html",
        widgets=arranged(saved, all_tenants=session.all_tenants),
        default_widgets=arranged(None, all_tenants=session.all_tenants),
        bounds={"columns": COLUMNS, "min_size": MIN_SIZE, "max_height": MAX_HEIGHT, "max_row": MAX_ROW},
        session=session,
        current="/dashboard",
        ownership=ownership,
        transfer=transfer(worker, rows),
        services=mail_services(observed),
        engines=mail_engines(observed),
        setup=setup_card(reply),
        certificate=certificate(reply, state.clock()),
        answer_age=int(time.monotonic() - observed[3]) if observed else 0,
        stale_after=PAGE_WAIT_SECONDS + 1,
        services_at=_timestamp(observed[0]) if observed else None,
        since=_timestamp(worker.since) if rows and worker.since is not None else None,
        expires_at=_timestamp(session.expires_at),
        monitoring=monitoring,
    )


STEPS = ("identity", "tls", "summary", "status")


def _wizard(state, store, observed: dict | None, step: str) -> dict:
    """The values shown: the draft, else what the broker holds, else the suggestion."""
    draft = store.setup_draft()
    held = observed or {}
    host_name = held.get("host_name") or state.host_suggestion()
    values = {
        "version": 0,
        "host_name": host_name,
        "mail_domain": held.get("mail_domain") or mail_domain_of(host_name),
        "responsible": "",
        "abuse_target": "",
        "tls_mode": held.get("tls_mode") or "acme-http-01",
        "acme_directory": "letsencrypt",
        "acme_contact": "",
        "terms_accepted": 0,
        "installed_revision": None,
    }
    values |= {name: value for name, value in (draft or {}).items() if value is not None and name != "password_hash"}
    installed = held.get("revision") is not None
    created = json.loads(draft["created"]) if draft else []
    earlier = store.domains_by_id(created)
    earlier = [domain for domain in earlier if domain["name"] != held.get("mail_domain")]
    sealed = held.get("setup") == "sealed" and held.get("setup_available") is True
    if sealed or step not in STEPS:
        step = "status" if installed or sealed else "identity"
    complete = bool(draft) and draft["tls_mode"] is not None
    if step == "tls" and not draft:
        step = "identity"
    if step == "summary" and not complete:
        step = "tls" if draft else "identity"
    unfinished = installed and (not draft or draft["completed_revision"] != held["revision"])
    missing = None
    if not complete:
        missing = "tls" if draft else "identity"
    return {
        "values": values,
        "step": step,
        "sealed": sealed,
        "has_password": bool(draft),
        "unfinished": unfinished,
        "missing": missing,
        # Only what was installed as it stands may be completed without showing it again.
        "changed": complete and draft["installed_revision"] != held.get("revision"),
        "earlier": earlier,
        "observed": observed,
        "terms": DIRECTORIES,
    }


@router.get("/wizard")
@requires(Need.INSTALL)
async def wizard_page(request: Request, step: str = "") -> HTMLResponse:
    state = request.app.state
    reply = await state.claim_observer.latest(state.broker, PAGE_WAIT_SECONDS)
    observed = reply.result if reply and reply.result.get("setup_available") is True else None
    context = await asyncio.to_thread(_wizard, state, _management(request).store, observed, step)
    shown = certificate_of(observed, state.clock())
    return _render(
        request, "wizard.html", session=request.state.session, current="/wizard", certificate=shown, **context
    )


@router.get("/users")
@requires(Need.INSTALL)
async def users_page(request: Request, user: str = "") -> HTMLResponse:
    users = Users(request.app.state.store.acting(request.state.actor))
    found = await asyncio.to_thread(users.list_users)
    tenants = await asyncio.to_thread(_management(request).tenant_choices)
    chosen = next((item for item in found if item["id"] == user), None)
    return _render(
        request,
        "users.html",
        session=request.state.session,
        current="/users",
        users=found,
        tenants=tenants,
        chosen=chosen,
        missing=bool(user) and chosen is None,
    )


@router.get("/audit")
@requires(Need.AUDIT)
async def audit_page(request: Request, query: Annotated[AuditQuery, Query()]) -> HTMLResponse:
    management = _management(request)
    rows = await asyncio.to_thread(management.audit_entries, query.filters(), PAGE + 1)
    older = None
    if len(rows) > PAGE:
        values = query.model_dump(exclude={"before"}) | {"before": rows[PAGE - 1]["seq"]}
        older = f"/audit?{urlencode(values)}"
    return _render(
        request,
        "audit.html",
        session=request.state.session,
        current="/audit",
        entries=[{**row, "time": _timestamp(row["at"])} for row in rows[:PAGE]],
        tenants=await asyncio.to_thread(management.tenant_choices),
        kinds=KINDS,
        query=query,
        older=older,
    )


def _asset_route(asset: Asset):
    @requires(Need.PUBLIC)
    async def serve() -> Response:
        return Response(asset.content, media_type=asset.media_type)

    return serve


def install(app: FastAPI) -> None:
    urls, assets = load_assets()
    environment = Environment(loader=FileSystemLoader(TEMPLATES), autoescape=True, undefined=StrictUndefined)
    environment.globals["asset"] = urls.__getitem__
    environment.globals["can"] = _can
    environment.globals["effect_words"] = EFFECT_WORDS
    environment.globals["reason_words"] = REASON_WORDS
    environment.filters["quota"] = _quota
    environment.filters["mib"] = _mib
    app.state.templates = environment
    app.state.asset_paths = frozenset(assets)
    for url, asset in assets.items():
        app.add_api_route(url, _asset_route(asset), methods=["GET"], include_in_schema=False)
    app.include_router(router)
