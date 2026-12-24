#
# app/manager/api.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""REST adapter for tenants, domains, mailboxes and aliases; the guard in front of it authorises every route."""

import asyncio
from typing import Annotated

from fastapi import APIRouter, Query, Request
from fastapi.responses import JSONResponse
from pydantic import Field, StrictBool, StrictInt, StrictStr

from . import dkim
from .auth import Body
from .management import MAX_PAGE_LIMIT, PAGE_LIMIT, Management, ManagementError
from .passwords import MAX_PASSWORD
from .render import MAX_ALIAS_TARGETS

router = APIRouter(prefix="/api/v1/tenants")
settings_router = APIRouter(prefix="/api/v1/settings")

After = Annotated[str, Query(max_length=320)]
Limit = Annotated[int, Query(ge=1, le=MAX_PAGE_LIMIT)]


class Change(Body):
    expected_revision: StrictInt
    idempotency_key: StrictStr = Field(max_length=64)


Target = Annotated[StrictStr, Field(max_length=320)]


class NewTenant(Body):
    name: StrictStr = Field(max_length=400)
    idempotency_key: StrictStr = Field(max_length=64)


class NewDomain(Change):
    name: StrictStr = Field(max_length=400)


class NewDkimKey(Body):
    selector: StrictStr = Field(default="", max_length=63)
    idempotency_key: StrictStr = Field(max_length=64)


class DkimRetirement(Body):
    idempotency_key: StrictStr = Field(max_length=64)


class NewMailbox(Change):
    domain_id: StrictStr = Field(max_length=64)
    local_part: StrictStr = Field(max_length=128)
    quota_bytes: StrictInt


class NewAlias(Change):
    domain_id: StrictStr = Field(max_length=64)
    local_part: StrictStr = Field(max_length=128)
    targets: list[Target] = Field(max_length=MAX_ALIAS_TARGETS)


class AliasTargets(Change):
    targets: list[Target] = Field(max_length=MAX_ALIAS_TARGETS)


class Enabled(Change):
    enabled: StrictBool


class MailboxPassword(Change):
    password: StrictStr = Field(max_length=MAX_PASSWORD)


class MailSize(Change):
    attachment_mb: StrictInt


async def refused(_request: Request, error: ManagementError) -> JSONResponse:
    content = {"detail": error.detail, "code": error.code, "field": error.field}
    return JSONResponse(content, status_code=error.status)


def _management(request: Request) -> Management:
    return request.app.state.management


@router.get("")
async def list_tenants(request: Request, after: After = "", limit: Limit = PAGE_LIMIT) -> dict:
    return await asyncio.to_thread(_management(request).list_tenants, after, limit)


@router.post("", status_code=201)
async def create_tenant(request: Request, body: NewTenant) -> dict:
    return await _management(request).create_tenant(body.name, body.idempotency_key)


@router.get("/{tenant_id}/domains")
async def list_domains(request: Request, tenant_id: str, after: After = "", limit: Limit = PAGE_LIMIT) -> dict:
    return await asyncio.to_thread(_management(request).list_domains, tenant_id, after, limit)


@router.post("/{tenant_id}/domains", status_code=201)
async def create_domain(request: Request, tenant_id: str, body: NewDomain) -> dict:
    return await asyncio.to_thread(
        _management(request).create_domain, tenant_id, body.name, body.expected_revision, body.idempotency_key
    )


@router.post("/{tenant_id}/domains/{domain_id}/enabled")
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
async def list_dkim_keys(request: Request, tenant_id: str, domain_id: str) -> dict:
    state = request.app.state
    return await asyncio.to_thread(dkim.list_keys, state.management, state.broker, tenant_id, domain_id)


@router.post("/{tenant_id}/domains/{domain_id}/dkim", status_code=201)
async def create_dkim_key(request: Request, tenant_id: str, domain_id: str, body: NewDkimKey) -> dict:
    state = request.app.state
    return await asyncio.to_thread(
        dkim.create_key, state.management, state.broker, tenant_id, domain_id, (body.selector, body.idempotency_key)
    )


@router.post("/{tenant_id}/domains/{domain_id}/dkim/{selector}/retire")
async def retire_dkim_key(
    request: Request, tenant_id: str, domain_id: str, selector: str, body: DkimRetirement
) -> dict:
    state = request.app.state
    return await asyncio.to_thread(
        dkim.retire_key, state.management, state.broker, tenant_id, domain_id, (selector, body.idempotency_key)
    )


@router.get("/{tenant_id}/mailboxes")
async def list_mailboxes(request: Request, tenant_id: str, after: After = "", limit: Limit = PAGE_LIMIT) -> dict:
    return await asyncio.to_thread(_management(request).list_mailboxes, tenant_id, after, limit)


@router.post("/{tenant_id}/mailboxes", status_code=201)
async def create_mailbox(request: Request, tenant_id: str, body: NewMailbox) -> dict:
    return await asyncio.to_thread(
        _management(request).create_mailbox,
        tenant_id,
        body.domain_id,
        body.local_part,
        body.quota_bytes,
        (body.expected_revision, body.idempotency_key),
    )


@router.post("/{tenant_id}/mailboxes/{mailbox_id}/enabled")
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
async def set_mailbox_password(request: Request, tenant_id: str, mailbox_id: str, body: MailboxPassword) -> dict:
    return await _management(request).set_mailbox_password(
        tenant_id, mailbox_id, body.password, body.expected_revision, body.idempotency_key
    )


@router.get("/{tenant_id}/aliases")
async def list_aliases(request: Request, tenant_id: str, after: After = "", limit: Limit = PAGE_LIMIT) -> dict:
    return await asyncio.to_thread(_management(request).list_aliases, tenant_id, after, limit)


@router.post("/{tenant_id}/aliases", status_code=201)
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
async def set_alias_targets(request: Request, tenant_id: str, alias_id: str, body: AliasTargets) -> dict:
    return await asyncio.to_thread(
        _management(request).set_alias_targets,
        tenant_id,
        alias_id,
        body.targets,
        (body.expected_revision, body.idempotency_key),
    )


@router.post("/{tenant_id}/aliases/{alias_id}/delete")
async def delete_alias(request: Request, tenant_id: str, alias_id: str, body: Change) -> dict:
    return await asyncio.to_thread(
        _management(request).delete_alias, tenant_id, alias_id, body.expected_revision, body.idempotency_key
    )


@router.get("/{tenant_id}/operations/{operation_id}")
async def operation_state(request: Request, tenant_id: str, operation_id: str) -> dict:
    return await asyncio.to_thread(_management(request).operation, tenant_id, operation_id)


@settings_router.get("")
async def read_settings(request: Request) -> dict:
    return await asyncio.to_thread(_management(request).settings)


@settings_router.post("/mail-size")
async def set_mail_size(request: Request, body: MailSize) -> dict:
    return await asyncio.to_thread(
        _management(request).set_mail_size, body.attachment_mb, body.expected_revision, body.idempotency_key
    )
