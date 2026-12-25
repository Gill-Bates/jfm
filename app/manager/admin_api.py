#!/usr/bin/env python3
#
# app/manager/admin_api.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""REST adapter for users and the audit log."""

import asyncio
from typing import Annotated

from fastapi import APIRouter, Query, Request
from pydantic import Field, StrictBool, StrictInt, StrictStr

from .access import Need, Role, requires
from .audit import PAGE, AuditQuery
from .auth import Body, _verified
from .management import ManagementError
from .passwords import MAX_PASSWORD, acceptable_name, acceptable_password
from .users import Grant, Users

users_router = APIRouter(prefix="/api/v1/users")
audit_router = APIRouter(prefix="/api/v1/audit")
_CREDENTIAL_RULE = "The password must have 12 to 128 characters and differ from the name."


class Confirmed(Body):
    current_password: StrictStr = Field(max_length=MAX_PASSWORD)


class UserGrant(Confirmed):
    role: Role
    all_tenants: StrictBool
    tenant_ids: list[Annotated[StrictStr, Field(max_length=64)]] = Field(default=[], max_length=200)


class NewUser(UserGrant):
    name: StrictStr = Field(max_length=64)
    password: StrictStr = Field(max_length=MAX_PASSWORD)


class ChangedGrant(UserGrant):
    revision: StrictInt


class UserEnabled(Confirmed):
    revision: StrictInt
    enabled: StrictBool


class UserPassword(Confirmed):
    revision: StrictInt
    password: StrictStr = Field(max_length=MAX_PASSWORD)


class UserRemoval(Confirmed):
    revision: StrictInt


def _users(request: Request) -> Users:
    return Users(request.app.state.store.acting(request.state.actor))


async def _reauthenticated(request: Request, password: str) -> Users:
    _admin, attempt = await _verified(request, request.state.session.name, password)
    await attempt.forgive(succeeded=True)
    return _users(request)


def _grant(body: UserGrant) -> Grant:
    return Grant(body.role, body.all_tenants, tuple(body.tenant_ids))


@users_router.get("")
@requires(Need.INSTALL)
async def list_users(request: Request) -> dict:
    return {"items": await asyncio.to_thread(_users(request).list_users)}


@users_router.post("", status_code=201)
@requires(Need.INSTALL, "user.create")
async def create_user(request: Request, body: NewUser) -> dict:
    name = body.name.lower()
    if not acceptable_name(name):
        raise ManagementError("invalid", "The name must be 3 to 64 characters of a-z, 0-9 and . _ @ -", "name")
    if not acceptable_password(body.password, name):
        raise ManagementError("invalid", _CREDENTIAL_RULE, "password")
    users = await _reauthenticated(request, body.current_password)
    password_hash = await request.app.state.passwords.hash(body.password)
    return {"id": await asyncio.to_thread(users.create, name, password_hash, _grant(body))}


@users_router.post("/{user_id}", status_code=204)
@requires(Need.INSTALL, "user.update")
async def set_user_grant(request: Request, user_id: str, body: ChangedGrant) -> None:
    users = await _reauthenticated(request, body.current_password)
    await asyncio.to_thread(users.set_grant, user_id, body.revision, _grant(body))


@users_router.post("/{user_id}/enabled", status_code=204)
@requires(Need.INSTALL, "user.set_enabled")
async def set_user_enabled(request: Request, user_id: str, body: UserEnabled) -> None:
    # A refusal is recorded with the requested direction, which the route cannot declare.
    request.state.audit_kind = "user.enable" if body.enabled else "user.disable"
    users = await _reauthenticated(request, body.current_password)
    await asyncio.to_thread(users.set_enabled, user_id, body.revision, body.enabled)


@users_router.post("/{user_id}/password", status_code=204)
@requires(Need.INSTALL, "user.password")
async def set_user_password(request: Request, user_id: str, body: UserPassword) -> None:
    users = await _reauthenticated(request, body.current_password)
    name = await asyncio.to_thread(users.name_of, user_id)
    if user_id == request.state.session.admin_id:
        raise ManagementError("invalid", "Change your own password on the Change password page.", "password")
    if not acceptable_password(body.password, name):
        raise ManagementError("invalid", _CREDENTIAL_RULE, "password")
    password_hash = await request.app.state.passwords.hash(body.password)
    await asyncio.to_thread(users.set_password, user_id, body.revision, password_hash)


@users_router.post("/{user_id}/delete", status_code=204)
@requires(Need.INSTALL, "user.delete")
async def delete_user(request: Request, user_id: str, body: UserRemoval) -> None:
    users = await _reauthenticated(request, body.current_password)
    await asyncio.to_thread(users.delete, user_id, body.revision)


@audit_router.get("")
@requires(Need.AUDIT)
async def read_audit(request: Request, query: Annotated[AuditQuery, Query()]) -> dict:
    session = request.state.session
    management = request.app.state.management.acting(request.state.actor, all_tenants=session.all_tenants)
    rows = await asyncio.to_thread(management.audit_entries, query.filters(), PAGE + 1)
    return {"items": rows[:PAGE], "next": rows[PAGE - 1]["seq"] if len(rows) > PAGE else None}
