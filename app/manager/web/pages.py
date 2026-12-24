#
# app/manager/web/pages.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""The GUI pages and the routes of the listed assets."""

import asyncio
import time
from datetime import UTC, datetime
from pathlib import Path

from fastapi import APIRouter, FastAPI, Request, Response
from fastapi.responses import HTMLResponse, RedirectResponse
from jinja2 import Environment, FileSystemLoader, StrictUndefined

from ..dkim import domain_name, list_keys
from ..management import ManagementError
from .assets import Asset, load_assets
from .status import REASON_WORDS, mail_engines, mail_services, transfer

TEMPLATES = Path(__file__).resolve().parents[1] / "templates"
PUBLIC_PAGES = ("/login", "/claim")
# Per observation; the shared broker call runs on after it.
PAGE_WAIT_SECONDS = 2.0
# Also the only return targets after a login.
PROTECTED_PAGES = ("/", "/dashboard", "/domains", "/mailboxes", "/aliases", "/settings", "/password")
EFFECT_WORDS = {
    "pending": ("warning", "Pending"),
    "unconfirmed": ("warning", "Unconfirmed"),
    "effective": ("success", "Effective"),
    "not_effective": ("neutral", "Not effective"),
    "failed": ("danger", "Failed"),
}
GIB = 1024**3
MIB = 1024**2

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
        readers = {
            "domains": management.list_domains,
            "mailboxes": management.list_mailboxes,
            "aliases": management.list_aliases,
        }
        page = readers[kind](wanted, after)
        if kind == "domains":
            context["choices"] = management.mailbox_choices(wanted)
        else:
            context["domains"] = management.domain_choices(wanted)
    except ManagementError:
        return {**context, "missing": True}
    pending = any(item["effect"]["state"] in ("pending", "unconfirmed") for item in page["items"])
    return {**context, "tenant": {**tenant, "revision": page["revision"]}, "page": page, "pending": pending}


def _dkim_keys(state, tenant: dict | None, domain_id: str) -> dict | None:
    """The keys of the one chosen domain, so that a page asks the broker once; `problem` when not observable."""
    if not tenant or not domain_id:
        return None
    try:
        name = domain_name(state.management, tenant["id"], domain_id)
    except ManagementError:
        return {"domain_id": None}
    try:
        return {
            "domain_id": domain_id,
            "problem": None,
            **list_keys(state.management, state.broker, tenant["id"], domain_id),
        }
    except ManagementError as error:
        return {"domain_id": domain_id, "domain": name, "problem": error.detail, "keys": []}


async def _listing_page(request: Request, kind: str, tenant: str, after: str, dkim: str = "") -> HTMLResponse:
    context = await asyncio.to_thread(_listing, request.app.state.management, kind, tenant[:64], after[:320])
    if kind == "domains":
        context["after"] = after[:320]
        context["dkim"] = await asyncio.to_thread(_dkim_keys, request.app.state, context["tenant"], dkim[:64])
    return _render(request, f"{kind}.html", session=request.state.session, current=f"/{kind}", **context)


def _render(request: Request, template: str, **context) -> HTMLResponse:
    page = request.app.state.templates.get_template(template)
    return HTMLResponse(page.render(**context))


@router.get("/")
async def home() -> RedirectResponse:
    return RedirectResponse("/dashboard", status_code=303)


@router.get("/login")
async def login_page(request: Request) -> HTMLResponse:
    return _render(request, "login.html", session=None)


@router.get("/claim")
async def claim_page(request: Request) -> HTMLResponse:
    return _render(request, "claim.html", session=None)


@router.get("/password")
async def password_page(request: Request) -> HTMLResponse:
    return _render(request, "password.html", session=request.state.session, current="/password")


@router.get("/domains")
async def domains_page(request: Request, tenant: str = "", after: str = "", dkim: str = "") -> HTMLResponse:
    return await _listing_page(request, "domains", tenant, after, dkim)


@router.get("/mailboxes")
async def mailboxes_page(request: Request, tenant: str = "", after: str = "") -> HTMLResponse:
    return await _listing_page(request, "mailboxes", tenant, after)


@router.get("/aliases")
async def aliases_page(request: Request, tenant: str = "", after: str = "") -> HTMLResponse:
    return await _listing_page(request, "aliases", tenant, after)


@router.get("/settings")
async def settings_page(request: Request) -> HTMLResponse:
    settings = await asyncio.to_thread(request.app.state.management.settings)
    effect = settings["mail_size"]["effect"]
    pending = bool(effect) and effect["state"] in ("pending", "unconfirmed")
    return _render(
        request,
        "settings.html",
        session=request.state.session,
        current="/settings",
        revision=settings["revision"],
        size=settings["mail_size"],
        pending=pending,
    )


@router.get("/dashboard")
async def dashboard_page(request: Request) -> HTMLResponse:
    state = request.app.state
    reply = await state.claim_observer.latest(state.broker, PAGE_WAIT_SECONDS)
    ownership = None if reply is None or reply.result.get("available") is not True else reply.result.get("claim")
    session = request.state.session
    worker = state.worker
    rows = await asyncio.to_thread(state.store.open_jobs)
    observed = await state.service_observer.latest(state.broker, PAGE_WAIT_SECONDS, stale=True)
    return _render(
        request,
        "dashboard.html",
        session=session,
        current="/dashboard",
        ownership=ownership,
        transfer=transfer(worker, rows),
        services=mail_services(observed),
        engines=mail_engines(observed),
        answer_age=int(time.monotonic() - observed[3]) if observed else 0,
        stale_after=PAGE_WAIT_SECONDS + 1,
        observed_at=_timestamp(state.clock()),
        services_at=_timestamp(observed[0]) if observed else None,
        since=_timestamp(worker.since) if rows and worker.since is not None else None,
        expires_at=_timestamp(session.expires_at),
    )


def _asset_route(asset: Asset):
    async def serve() -> Response:
        return Response(asset.content, media_type=asset.media_type)

    return serve


def install(app: FastAPI) -> None:
    urls, assets = load_assets()
    environment = Environment(loader=FileSystemLoader(TEMPLATES), autoescape=True, undefined=StrictUndefined)
    environment.globals["asset"] = urls.__getitem__
    environment.globals["effect_words"] = EFFECT_WORDS
    environment.globals["reason_words"] = REASON_WORDS
    environment.filters["quota"] = _quota
    environment.filters["mib"] = _mib
    app.state.templates = environment
    app.state.asset_paths = frozenset(assets)
    for url, asset in assets.items():
        app.add_api_route(url, _asset_route(asset), methods=["GET"], include_in_schema=False)
    app.include_router(router)
