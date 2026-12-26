#!/usr/bin/env python3
#
# app/manager/api.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""REST adapter for tenants, domains, mailboxes and aliases; the guard in front of it authorises every route."""

import asyncio
from typing import Annotated, Literal

from fastapi import APIRouter, Query, Request
from fastapi.responses import JSONResponse
from pydantic import Field, StrictBool, StrictInt, StrictStr

from . import dkim, services
from .access import Need, requires
from .auth import Body
from .dashboard import Layout
from .guard import header_values
from .management import MAX_PAGE_LIMIT, PAGE_LIMIT, Management, ManagementError, proxy_settings
from .passwords import MAX_PASSWORD
from .render import MAX_ALIAS_TARGETS
from .setup import MAX_MANUAL_CHAIN, MAX_MANUAL_KEY, SetupWizard

router = APIRouter(prefix="/api/v1/tenants")
domain_router = APIRouter(prefix="/api/v1/domains")
settings_router = APIRouter(prefix="/api/v1/settings")
dashboard_router = APIRouter(prefix="/api/v1/dashboard")
setup_router = APIRouter(prefix="/api/v1/setup")
services_router = APIRouter(prefix="/api/v1/services")

After = Annotated[str, Query(max_length=320)]
Limit = Annotated[int, Query(ge=1, le=MAX_PAGE_LIMIT)]


class Change(Body):
    expected_revision: StrictInt
    idempotency_key: StrictStr = Field(max_length=64)


class ServiceConfirmation(Body):
    service: StrictStr = Field(max_length=32)
    state: Literal["disabled"]
    expected_revision: StrictInt = Field(ge=0)


class ServiceState(Change):
    state: Literal["enabled", "disabled"]
    confirmation: ServiceConfirmation | None = None


@services_router.get("")
@requires(Need.INSTALL)
async def service_catalog(request: Request) -> dict:
    return await asyncio.to_thread(services.catalog, _management(request), request.app.state.broker)


@services_router.post("/{service}/state")
@requires(Need.INSTALL, "service.set_state")
async def service_state(request: Request, service: str, body: ServiceState) -> dict:
    management = _management(request)
    confirmation = services.DisableConfirmation(**body.confirmation.model_dump()) if body.confirmation else None
    change = services.ServiceChange(body.state, body.expected_revision, body.idempotency_key, confirmation)
    try:
        return await asyncio.to_thread(services.set_state, management, request.app.state.broker, service, change)
    finally:
        request.state.audited = management.recorded


Target = Annotated[StrictStr, Field(max_length=320)]


class NewTenant(Body):
    name: StrictStr = Field(max_length=400)
    idempotency_key: StrictStr = Field(max_length=64)


class NewDomain(Change):
    name: StrictStr = Field(max_length=400)


class DirectDomain(Body):
    name: StrictStr = Field(max_length=400)
    idempotency_key: StrictStr = Field(max_length=64)


class NewDkimKey(Body):
    selector: StrictStr = Field(default="", max_length=63)
    idempotency_key: StrictStr = Field(max_length=64)


class DkimRetirement(Body):
    idempotency_key: StrictStr = Field(max_length=64)


class DkimSigning(Change):
    selector: StrictStr | None = Field(max_length=63)


class NewMailbox(Change):
    domain_id: StrictStr = Field(max_length=64)
    local_part: StrictStr = Field(max_length=128)
    quota_bytes: StrictInt
    per_hour: StrictInt | None = None
    per_day: StrictInt | None = None


class DomainMailbox(Change):
    local_part: StrictStr = Field(max_length=128)
    quota_bytes: StrictInt
    per_hour: StrictInt | None = None
    per_day: StrictInt | None = None


class MailboxSendLimits(Change):
    per_hour: StrictInt | None
    per_day: StrictInt | None


class NewAlias(Change):
    domain_id: StrictStr = Field(max_length=64)
    local_part: StrictStr = Field(max_length=128)
    targets: list[Target] = Field(max_length=MAX_ALIAS_TARGETS)


class DomainAlias(Change):
    local_part: StrictStr = Field(max_length=128)
    targets: list[Target] = Field(max_length=MAX_ALIAS_TARGETS)


class AliasTargets(Change):
    targets: list[Target] = Field(max_length=MAX_ALIAS_TARGETS)


class Enabled(Change):
    enabled: StrictBool


class MailboxReception(Change):
    receive_no_mail: StrictBool


class DomainCatchall(Change):
    mailbox_id: StrictStr | None = Field(max_length=64)


class MailboxPassword(Change):
    password: StrictStr = Field(max_length=MAX_PASSWORD)


class MailSize(Change):
    attachment_mb: StrictInt


class SessionLifetime(Change):
    session_days: StrictInt | None


class SmtpSendingAddresses(Change):
    smtp_sending_addresses: list[Annotated[StrictStr, Field(max_length=64)]] = Field(max_length=8)


class PublicUrl(Change):
    public_url: StrictStr = Field(max_length=400)


Proxies = Annotated[list[Annotated[StrictStr, Field(max_length=64)]], Field(max_length=64)]


class ProxyPreview(Body):
    trusted_proxies: Proxies


class TrustedProxies(Change):
    trusted_proxies: Proxies


async def refused(_request: Request, error: ManagementError) -> JSONResponse:
    content = {"detail": error.detail, "code": error.code, "field": error.field}
    return JSONResponse(content, status_code=error.status)


def _management(request: Request) -> Management:
    """Bound to the caller, so that scope and permission are checked and the change is recorded."""
    session = request.state.session
    return request.app.state.management.acting(request.state.actor, all_tenants=session.all_tenants)


@domain_router.post("", status_code=201)
@requires(Need.INSTALL, "domain.create")
async def domain_create_direct(request: Request, body: DirectDomain) -> dict:
    return await asyncio.to_thread(_management(request).create_domain_direct, body.name, body.idempotency_key)


@domain_router.get("")
@requires(Need.READ)
async def domain_catalog(
    request: Request, q: Annotated[StrictStr, Query(max_length=253)] = "", after: After = "", limit: Limit = PAGE_LIMIT
) -> dict:
    return await asyncio.to_thread(_management(request).list_domain_catalog, q, after, limit)


@domain_router.get("/{domain_id}")
@requires(Need.READ)
async def domain_detail(request: Request, domain_id: str) -> dict:
    return await asyncio.to_thread(_management(request).domain_view, domain_id)


@domain_router.get("/{domain_id}/mailboxes")
@requires(Need.READ)
async def domain_mailboxes(request: Request, domain_id: str, after: After = "", limit: Limit = PAGE_LIMIT) -> dict:
    return await asyncio.to_thread(_management(request).domain_mailboxes, domain_id, after, limit)


@domain_router.get("/{domain_id}/dns")
@requires(Need.READ)
async def domain_dns(request: Request, domain_id: str) -> dict:
    return await asyncio.to_thread(_management(request).dns_monitor_view, domain_id)


class DnsCheck(Body):
    pass


@domain_router.post("/{domain_id}/dns/check", status_code=202)
@requires(Need.WRITE, "dns.check_requested")
async def domain_dns_check(request: Request, domain_id: str, body: DnsCheck) -> dict:
    if body.model_dump():
        raise ManagementError("invalid")
    task = asyncio.create_task(asyncio.to_thread(_management(request).request_dns_check, domain_id))
    cancelled = None
    while True:
        try:
            result = await asyncio.shield(task)
            break
        except asyncio.CancelledError as error:
            if task.cancelled():
                raise
            cancelled = error
    if cancelled is not None:
        raise cancelled
    return result


@domain_router.get("/{domain_id}/aliases")
@requires(Need.READ)
async def domain_aliases(request: Request, domain_id: str, after: After = "", limit: Limit = PAGE_LIMIT) -> dict:
    return await asyncio.to_thread(_management(request).domain_aliases, domain_id, after, limit)


@domain_router.get("/{domain_id}/dkim")
@requires(Need.READ)
async def domain_dkim_keys(request: Request, domain_id: str) -> dict:
    return await asyncio.to_thread(dkim.list_domain_keys, _management(request), request.app.state.broker, domain_id)


@domain_router.post("/{domain_id}/dkim", status_code=201)
@requires(Need.WRITE, "dkim.create")
async def domain_dkim_create(request: Request, domain_id: str, body: NewDkimKey) -> dict:
    management = _management(request)
    attempt = body.selector, body.idempotency_key
    try:
        return await asyncio.to_thread(
            dkim.change_domain_key, management, request.app.state.broker, domain_id, attempt, "dkim.create"
        )
    finally:
        request.state.audited = management.recorded


@domain_router.post("/{domain_id}/dkim/{selector}/retire")
@requires(Need.WRITE, "dkim.retire")
async def domain_dkim_retire(request: Request, domain_id: str, selector: str, body: DkimRetirement) -> dict:
    management = _management(request)
    attempt = selector, body.idempotency_key
    try:
        return await asyncio.to_thread(
            dkim.change_domain_key, management, request.app.state.broker, domain_id, attempt, "dkim.retire"
        )
    finally:
        request.state.audited = management.recorded


@domain_router.post("/{domain_id}/dkim/signing")
@requires(Need.WRITE, "domain.set_signing")
async def domain_dkim_signing(request: Request, domain_id: str, body: DkimSigning) -> dict:
    return await asyncio.to_thread(
        dkim.activate_domain_key,
        _management(request),
        request.app.state.broker,
        domain_id,
        body.selector,
        (body.expected_revision, body.idempotency_key),
    )


@domain_router.post("/{domain_id}/enabled")
@requires(Need.WRITE, "domain.set_enabled")
async def domain_enabled(request: Request, domain_id: str, body: Enabled) -> dict:
    return await asyncio.to_thread(
        _management(request).domain_change, domain_id, "domain.set_enabled", domain_id, body.model_dump()
    )


@domain_router.post("/{domain_id}/catchall")
@requires(Need.WRITE, "domain.set_catchall")
async def domain_catchall(request: Request, domain_id: str, body: DomainCatchall) -> dict:
    return await asyncio.to_thread(
        _management(request).domain_change, domain_id, "domain.set_catchall", domain_id, body.model_dump()
    )


@domain_router.post("/{domain_id}/mailboxes", status_code=201)
@requires(Need.WRITE, "mailbox.create")
async def domain_mailbox_create(request: Request, domain_id: str, body: DomainMailbox) -> dict:
    return await asyncio.to_thread(
        _management(request).domain_change, domain_id, "mailbox.create", "", body.model_dump()
    )


@domain_router.post("/{domain_id}/mailboxes/{mailbox_id}/enabled")
@requires(Need.WRITE, "mailbox.set_enabled")
async def domain_mailbox_enabled(request: Request, domain_id: str, mailbox_id: str, body: Enabled) -> dict:
    return await asyncio.to_thread(
        _management(request).domain_change, domain_id, "mailbox.set_enabled", mailbox_id, body.model_dump()
    )


@domain_router.post("/{domain_id}/mailboxes/{mailbox_id}/reception")
@requires(Need.WRITE, "mailbox.set_reception")
async def domain_mailbox_reception(request: Request, domain_id: str, mailbox_id: str, body: MailboxReception) -> dict:
    return await asyncio.to_thread(
        _management(request).domain_change, domain_id, "mailbox.set_reception", mailbox_id, body.model_dump()
    )


@domain_router.post("/{domain_id}/aliases", status_code=201)
@requires(Need.WRITE, "alias.create")
async def domain_alias_create(request: Request, domain_id: str, body: DomainAlias) -> dict:
    return await asyncio.to_thread(_management(request).domain_change, domain_id, "alias.create", "", body.model_dump())


@domain_router.post("/{domain_id}/mailboxes/{mailbox_id}/send-limits")
@requires(Need.WRITE, "mailbox.set_send_limits")
async def domain_mailbox_send_limits(
    request: Request, domain_id: str, mailbox_id: str, body: MailboxSendLimits
) -> dict:
    return await asyncio.to_thread(
        _management(request).domain_change, domain_id, "mailbox.set_send_limits", mailbox_id, body.model_dump()
    )


@domain_router.post("/{domain_id}/aliases/{alias_id}/targets")
@requires(Need.WRITE, "alias.set_targets")
async def domain_alias_targets(request: Request, domain_id: str, alias_id: str, body: AliasTargets) -> dict:
    return await asyncio.to_thread(
        _management(request).domain_change, domain_id, "alias.set_targets", alias_id, body.model_dump()
    )


@domain_router.post("/{domain_id}/mailboxes/{mailbox_id}/password")
@requires(Need.WRITE, "mailbox.set_password")
async def domain_mailbox_password(request: Request, domain_id: str, mailbox_id: str, body: MailboxPassword) -> dict:
    return await _management(request).set_domain_mailbox_password(domain_id, mailbox_id, body.model_dump())


@domain_router.post("/{domain_id}/aliases/{alias_id}/delete")
@requires(Need.WRITE, "alias.delete")
async def domain_alias_delete(request: Request, domain_id: str, alias_id: str, body: Change) -> dict:
    return await asyncio.to_thread(
        _management(request).domain_change, domain_id, "alias.delete", alias_id, body.model_dump()
    )


@domain_router.get("/{domain_id}/operations/{operation_id}")
@requires(Need.READ)
async def domain_operation(request: Request, domain_id: str, operation_id: str) -> dict:
    return await asyncio.to_thread(_management(request).domain_operation, domain_id, operation_id)


@router.get("")
@requires(Need.READ)
async def list_tenants(request: Request, after: After = "", limit: Limit = PAGE_LIMIT) -> dict:
    return await asyncio.to_thread(_management(request).list_tenants, after, limit)


@router.post("", status_code=201)
@requires(Need.INSTALL, "tenant.create")
async def create_tenant(request: Request, body: NewTenant) -> dict:
    return await _management(request).create_tenant(body.name, body.idempotency_key)


@router.get("/{tenant_id}/domains")
@requires(Need.READ)
async def list_domains(request: Request, tenant_id: str, after: After = "", limit: Limit = PAGE_LIMIT) -> dict:
    return await asyncio.to_thread(_management(request).list_domains, tenant_id, after, limit)


@router.post("/{tenant_id}/domains", status_code=201)
@requires(Need.WRITE, "domain.create")
async def create_domain(request: Request, tenant_id: str, body: NewDomain) -> dict:
    return await asyncio.to_thread(
        _management(request).create_domain, tenant_id, body.name, body.expected_revision, body.idempotency_key
    )


@router.post("/{tenant_id}/domains/{domain_id}/enabled")
@requires(Need.WRITE, "domain.set_enabled")
async def set_domain_enabled(request: Request, tenant_id: str, domain_id: str, body: Enabled) -> dict:
    return await asyncio.to_thread(
        _management(request).set_domain_enabled,
        tenant_id,
        domain_id,
        body.enabled,
        body.expected_revision,
        body.idempotency_key,
    )


@router.get("/{tenant_id}/domains/{domain_id}/dkim")
@requires(Need.READ)
async def list_dkim_keys(request: Request, tenant_id: str, domain_id: str) -> dict:
    state = request.app.state
    return await asyncio.to_thread(dkim.list_keys, _management(request), state.broker, tenant_id, domain_id)


@router.post("/{tenant_id}/domains/{domain_id}/dkim", status_code=201)
@requires(Need.WRITE, "dkim.create")
async def create_dkim_key(request: Request, tenant_id: str, domain_id: str, body: NewDkimKey) -> dict:
    state = request.app.state
    management = _management(request)
    change = (body.selector, body.idempotency_key)
    try:
        return await asyncio.to_thread(dkim.create_key, management, state.broker, tenant_id, domain_id, change)
    finally:
        request.state.audited = management.recorded


@router.post("/{tenant_id}/domains/{domain_id}/dkim/{selector}/retire")
@requires(Need.WRITE, "dkim.retire")
async def retire_dkim_key(
    request: Request, tenant_id: str, domain_id: str, selector: str, body: DkimRetirement
) -> dict:
    state = request.app.state
    management = _management(request)
    change = (selector, body.idempotency_key)
    try:
        return await asyncio.to_thread(dkim.retire_key, management, state.broker, tenant_id, domain_id, change)
    finally:
        request.state.audited = management.recorded


@router.get("/{tenant_id}/mailboxes")
@requires(Need.READ)
async def list_mailboxes(request: Request, tenant_id: str, after: After = "", limit: Limit = PAGE_LIMIT) -> dict:
    return await asyncio.to_thread(_management(request).list_mailboxes, tenant_id, after, limit)


@router.post("/{tenant_id}/domains/{domain_id}/catchall")
@requires(Need.WRITE, "domain.set_catchall")
async def set_domain_catchall(request: Request, tenant_id: str, domain_id: str, body: DomainCatchall) -> dict:
    return await asyncio.to_thread(
        _management(request).set_domain_catchall,
        tenant_id,
        domain_id,
        body.mailbox_id,
        body.expected_revision,
        body.idempotency_key,
    )


@router.post("/{tenant_id}/mailboxes/{mailbox_id}/reception")
@requires(Need.WRITE, "mailbox.set_reception")
async def set_mailbox_reception(request: Request, tenant_id: str, mailbox_id: str, body: MailboxReception) -> dict:
    return await asyncio.to_thread(
        _management(request).set_mailbox_reception,
        tenant_id,
        mailbox_id,
        body.receive_no_mail,
        body.expected_revision,
        body.idempotency_key,
    )


@router.post("/{tenant_id}/mailboxes/{mailbox_id}/send-limits")
@requires(Need.WRITE, "mailbox.set_send_limits")
async def set_mailbox_send_limits(request: Request, tenant_id: str, mailbox_id: str, body: MailboxSendLimits) -> dict:
    return await asyncio.to_thread(
        _management(request).set_mailbox_send_limits,
        tenant_id,
        mailbox_id,
        (body.per_hour, body.per_day),
        (body.expected_revision, body.idempotency_key),
    )


@router.post("/{tenant_id}/mailboxes", status_code=201)
@requires(Need.WRITE, "mailbox.create")
async def create_mailbox(request: Request, tenant_id: str, body: NewMailbox) -> dict:
    return await asyncio.to_thread(
        _management(request).create_mailbox,
        tenant_id,
        body.domain_id,
        body.local_part,
        body.quota_bytes,
        (body.expected_revision, body.idempotency_key),
        body.per_hour,
        body.per_day,
    )


@router.post("/{tenant_id}/mailboxes/{mailbox_id}/enabled")
@requires(Need.WRITE, "mailbox.set_enabled")
async def set_mailbox_enabled(request: Request, tenant_id: str, mailbox_id: str, body: Enabled) -> dict:
    return await asyncio.to_thread(
        _management(request).set_mailbox_enabled,
        tenant_id,
        mailbox_id,
        body.enabled,
        body.expected_revision,
        body.idempotency_key,
    )


@router.post("/{tenant_id}/mailboxes/{mailbox_id}/password")
@requires(Need.WRITE, "mailbox.set_password")
async def set_mailbox_password(request: Request, tenant_id: str, mailbox_id: str, body: MailboxPassword) -> dict:
    return await _management(request).set_mailbox_password(
        tenant_id, mailbox_id, body.password, body.expected_revision, body.idempotency_key
    )


@router.get("/{tenant_id}/aliases")
@requires(Need.READ)
async def list_aliases(request: Request, tenant_id: str, after: After = "", limit: Limit = PAGE_LIMIT) -> dict:
    return await asyncio.to_thread(_management(request).list_aliases, tenant_id, after, limit)


@router.post("/{tenant_id}/aliases", status_code=201)
@requires(Need.WRITE, "alias.create")
async def create_alias(request: Request, tenant_id: str, body: NewAlias) -> dict:
    return await asyncio.to_thread(
        _management(request).create_alias,
        tenant_id,
        body.domain_id,
        body.local_part,
        body.targets,
        (body.expected_revision, body.idempotency_key),
    )


@router.post("/{tenant_id}/aliases/{alias_id}/targets")
@requires(Need.WRITE, "alias.set_targets")
async def set_alias_targets(request: Request, tenant_id: str, alias_id: str, body: AliasTargets) -> dict:
    return await asyncio.to_thread(
        _management(request).set_alias_targets,
        tenant_id,
        alias_id,
        body.targets,
        (body.expected_revision, body.idempotency_key),
    )


@router.post("/{tenant_id}/aliases/{alias_id}/delete")
@requires(Need.WRITE, "alias.delete")
async def delete_alias(request: Request, tenant_id: str, alias_id: str, body: Change) -> dict:
    return await asyncio.to_thread(
        _management(request).delete_alias, tenant_id, alias_id, body.expected_revision, body.idempotency_key
    )


@router.get("/{tenant_id}/operations/{operation_id}")
@requires(Need.READ)
async def operation_state(request: Request, tenant_id: str, operation_id: str) -> dict:
    return await asyncio.to_thread(_management(request).operation, tenant_id, operation_id)


def client_addresses(request: Request, proposed: list[str] | None = None) -> dict:
    """The peer of this request and the client address it yields, now and with `proposed` proxies."""
    peer = request.client.host if request.client else ""
    forwarded = header_values(request.scope, b"x-forwarded-for")
    found = {"peer": peer, "client": request.state.settings.source(peer, forwarded)}
    if proposed is not None:
        found["client_after"] = proxy_settings(proposed).source(peer, forwarded)
    return found


async def _settings(request: Request) -> dict:
    management, now = _management(request), int(request.app.state.clock())
    mail = await asyncio.to_thread(management.settings)
    access = await asyncio.to_thread(management.access, now)
    return {**mail, **access, **client_addresses(request)}


@settings_router.get("")
@requires(Need.INSTALL)
async def read_settings(request: Request) -> dict:
    return await _settings(request)


@settings_router.post("/public-url")
@requires(Need.INSTALL, "settings.public_url_request")
async def request_public_url(request: Request, body: PublicUrl) -> dict:
    now = int(request.app.state.clock())
    change = (body.public_url, now, body.expected_revision, body.idempotency_key)
    await asyncio.to_thread(_management(request).request_public_url, *change)
    return await _settings(request)


@settings_router.post("/public-url/confirm")
@requires(Need.INSTALL, "settings.public_url_confirm")
async def confirm_public_url(request: Request) -> dict:
    if not request.state.pending_address:
        raise ManagementError("no_pending_address")
    address, now = request.state.settings.public_origin, int(request.app.state.clock())
    await asyncio.to_thread(_management(request).confirm_public_url, address, now)
    return {}


@settings_router.post("/public-url/cancel")
@requires(Need.INSTALL, "settings.public_url_cancel")
async def cancel_public_url(request: Request) -> dict:
    await asyncio.to_thread(_management(request).cancel_public_url)
    return {}


@settings_router.post("/trusted-proxies/preview")
@requires(Need.INSTALL)
async def preview_trusted_proxies(request: Request, body: ProxyPreview) -> dict:
    return client_addresses(request, body.trusted_proxies)


@settings_router.post("/trusted-proxies")
@requires(Need.INSTALL, "settings.trusted_proxies")
async def set_trusted_proxies(request: Request, body: TrustedProxies) -> dict:
    change = (body.trusted_proxies, body.expected_revision, body.idempotency_key)
    await asyncio.to_thread(_management(request).set_trusted_proxies, *change)
    return await _settings(request)


@settings_router.post("/mail-size")
@requires(Need.INSTALL, "settings.mail_size")
async def set_mail_size(request: Request, body: MailSize) -> dict:
    return await asyncio.to_thread(
        _management(request).set_mail_size, body.attachment_mb, body.expected_revision, body.idempotency_key
    )


@settings_router.post("/session-lifetime")
@requires(Need.INSTALL, "settings.session_lifetime")
async def set_session_lifetime(request: Request, body: SessionLifetime) -> dict:
    await asyncio.to_thread(
        _management(request).set_session_lifetime, body.session_days, body.expected_revision, body.idempotency_key
    )
    return await _settings(request)


@settings_router.post("/smtp-sending-addresses")
@requires(Need.INSTALL, "settings.smtp_sending_addresses")
async def set_smtp_sending_addresses(request: Request, body: SmtpSendingAddresses) -> dict:
    return await asyncio.to_thread(
        _management(request).set_smtp_sending_addresses,
        body.smtp_sending_addresses,
        body.expected_revision,
        body.idempotency_key,
    )


class SetupIdentity(Body):
    host_name: StrictStr = Field(max_length=253)
    mail_domain: StrictStr = Field(max_length=253)
    password: StrictStr = Field(max_length=MAX_PASSWORD)
    responsible: StrictStr = Field(max_length=400)
    abuse_target: StrictStr = Field(max_length=320)
    expected_version: StrictInt = Field(ge=0)


class SetupTls(Body):
    tls_mode: StrictStr = Field(max_length=32)
    directory: StrictStr = Field(max_length=32)
    contact: StrictStr = Field(max_length=320)
    accept_terms: StrictBool
    expected_version: StrictInt = Field(ge=0)


class SetupConfirm(Body):
    expected_version: StrictInt = Field(ge=0)


class SetupInstalled(SetupConfirm):
    expected_revision: StrictInt = Field(ge=1)


class SetupCertificate(SetupInstalled):
    chain: StrictStr = Field(min_length=1, max_length=MAX_MANUAL_CHAIN)
    key: StrictStr = Field(min_length=1, max_length=MAX_MANUAL_KEY)


def _wizard(request: Request) -> SetupWizard:
    return request.app.state.setup.acting(_management(request))


@setup_router.post("/identity")
@requires(Need.INSTALL, "setup.identity")
async def save_setup_identity(request: Request, body: SetupIdentity) -> dict:
    state = request.app.state
    values = body.model_dump(exclude={"expected_version"})
    return await _wizard(request).save_identity(state.broker, values, body.expected_version)


@setup_router.post("/tls")
@requires(Need.INSTALL, "setup.tls")
async def save_setup_tls(request: Request, body: SetupTls) -> dict:
    state = request.app.state
    values = body.model_dump(exclude={"expected_version"})
    return await _wizard(request).save_tls(state.broker, values, body.expected_version)


@setup_router.post("/confirm")
@requires(Need.INSTALL, "setup.confirm")
async def confirm_setup(request: Request, body: SetupConfirm) -> dict:
    state = request.app.state
    try:
        return await _wizard(request).confirm(state.broker, body.expected_version)
    finally:
        # The page shown next must not be the observation from before the install.
        state.claim_observer.invalidate()


@setup_router.post("/certificate")
@requires(Need.INSTALL, "setup.certificate")
async def publish_setup_certificate(request: Request, body: SetupCertificate) -> dict:
    state = request.app.state
    management = _management(request)
    try:
        return await state.setup.acting(management).publish_certificate(
            state.broker, {"chain": body.chain, "key": body.key}, body.expected_version, body.expected_revision
        )
    finally:
        request.state.audited = management.recorded
        state.claim_observer.invalidate()


@setup_router.post("/seal")
@requires(Need.INSTALL, "setup.seal")
async def seal_setup(request: Request, body: SetupInstalled) -> dict:
    state = request.app.state
    management = _management(request)
    try:
        return await state.setup.acting(management).seal(state.broker, body.expected_version, body.expected_revision)
    finally:
        request.state.audited = management.recorded
        state.claim_observer.invalidate()


@dashboard_router.put("/layout")
@requires(Need.ACCOUNT)
async def save_dashboard_layout(request: Request, body: Layout) -> dict:
    store = request.app.state.store.acting(request.state.actor)
    await asyncio.to_thread(store.save_dashboard_layout, body.model_dump_json())
    return {}


tenant_router = router
router = APIRouter()
router.include_router(tenant_router)
router.include_router(domain_router)
router.include_router(services_router)
