#!/usr/bin/env python3
#
# tests/management/test_management_api.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""REST contract of tenants, domains, mailboxes and aliases: authorisation, isolation, replay and secrecy."""

import asyncio
import base64
import hashlib
import json
import logging
import os
import re
import secrets
import sqlite3
import stat
import threading
import time
from contextlib import closing
from dataclasses import replace
from datetime import UTC, datetime
from unittest import mock

import pytest

from app.broker import builder
from app.broker.dkim import MAX_SELECTORS_PER_DOMAIN, PAGE_KEYS
from app.broker.errors import Code, Reason, Status
from app.broker.fields import is_domain
from app.broker.protocol import Operation, parse_request
from app.manager import dkim, mailsize
from app.manager.access import SYSTEM
from app.manager.broker import BrokerReply, BrokerUnavailableError
from app.manager.management import ManagementError
from app.manager.render import render
from app.manager.setup import suggested_host_name
from app.manager.store import AliasCommand, MailSizeCommand
from app.manager.web.status import certificate_of
from tests.management.test_auth import PASSWORD, Client, FakeBroker, check, rows, running, scenario
from tests.management.test_gui import fetch
from tests.management.test_services import ServiceBroker
from tests.management.test_store import seed_enabled

MAILBOX_PASSWORD = secrets.token_urlsafe(24)
BASE = "/api/v1/tenants"
TOO_OBVIOUS = "user@a.example.test"
# The longest character string of a TXT record.
STRING_LIMIT = 255
ROUTES = [
    ("GET", BASE),
    ("POST", BASE),
    ("GET", f"{BASE}/t/domains"),
    ("POST", f"{BASE}/t/domains"),
    ("POST", f"{BASE}/t/domains/d/enabled"),
    ("POST", f"{BASE}/t/domains/d/catchall"),
    ("GET", f"{BASE}/t/domains/d/dkim"),
    ("POST", f"{BASE}/t/domains/d/dkim"),
    ("POST", f"{BASE}/t/domains/d/dkim/s/retire"),
    ("GET", f"{BASE}/t/mailboxes"),
    ("POST", f"{BASE}/t/mailboxes"),
    ("POST", f"{BASE}/t/mailboxes/m/enabled"),
    ("POST", f"{BASE}/t/mailboxes/m/reception"),
    ("POST", f"{BASE}/t/mailboxes/m/send-limits"),
    ("POST", f"{BASE}/t/mailboxes/m/password"),
    ("GET", f"{BASE}/t/aliases"),
    ("POST", f"{BASE}/t/aliases"),
    ("POST", f"{BASE}/t/aliases/a/targets"),
    ("POST", f"{BASE}/t/aliases/a/delete"),
    ("GET", f"{BASE}/t/operations/o"),
]
CANONICAL_ALIAS_ROUTES = [
    ("POST", "/api/v1/domains/d/aliases"),
    ("POST", "/api/v1/domains/d/aliases/a/targets"),
    ("POST", "/api/v1/domains/d/aliases/a/delete"),
    ("GET", "/api/v1/domains/d/operations/o"),
]
CANONICAL_DKIM_ROUTES = [
    ("GET", "/api/v1/domains/d/dkim"),
    ("POST", "/api/v1/domains/d/dkim"),
    ("POST", "/api/v1/domains/d/dkim/s/retire"),
]


async def signed_in(app):
    app.state.worker.stop()
    app.state.dns_monitor.stop()
    client = Client(app)
    await client.claim()
    status, _, _ = await client.login()
    check.assertEqual(status, 200)
    return client


@scenario
async def test_services_api_is_installation_only_strict_confirmed_audited_and_replayable(path):
    broker = ServiceBroker()
    async with running(path, broker) as app:
        client = await signed_in(app)
        url = "/api/v1/services/clamav/state"
        body = {"state": "enabled", "expected_revision": 0, "idempotency_key": "service-on"}
        check.assertEqual((await Client(app).call("GET", "/api/v1/services"))[0], 401)
        check.assertEqual((await Client(app).call("POST", url, body))[0], 401)
        check.assertEqual((await client.call("POST", url, body, headers={"x-csrf-token": None}))[0], 403)
        for extra in (
            {"state": True},
            {"state": "on"},
            {"expected_revision": True},
            {"expected_revision": -1},
            {"idempotency_key": "bad key"},
            {"owner": "forged"},
        ):
            check.assertEqual((await client.call("POST", url, body | extra))[0], 422)
        check.assertEqual((await client.call("POST", "/api/v1/services/pop3/state", body))[0], 404)
        check.assertEqual(broker.calls, [])
        status, first, _ = await client.call("POST", url, body)
        check.assertEqual((status, first["service"]["state"], first["service"]["revision"]), (200, "running", 1))
        check.assertEqual((await client.call("POST", url, body))[:2], (200, first))
        off = {"state": "disabled", "expected_revision": 1, "idempotency_key": "service-off"}
        check.assertEqual((await client.call("POST", url, off))[0], 409)
        confirmation = {"service": "clamav", "state": "disabled", "expected_revision": 1}
        forged = off | {"confirmation": confirmation | {"owner": "forged"}}
        check.assertEqual((await client.call("POST", url, forged))[0], 422)
        status, stopped, _ = await client.call("POST", url, off | {"confirmation": confirmation})
        check.assertEqual((status, stopped["service"]["state"]), (200, "disabled"))
        check.assertEqual(len(broker.changes), 2)
        query = "SELECT object, result FROM audit WHERE kind = 'service.set_state' AND result = 'accepted'"
        check.assertEqual(rows(path, query), [("clamav", "accepted")] * 3)
        for fields in (("operator", 1), ("reader", 1), ("administrator", 0)):
            with app.state.store.transaction() as connection:
                connection.execute("UPDATE admins SET role = ?, all_tenants = ?", fields)
            before = len(broker.calls)
            check.assertEqual((await client.call("GET", "/api/v1/services"))[0], 403)
            check.assertEqual((await client.call("POST", url, body))[0], 403)
            check.assertEqual(len(broker.calls), before)


@scenario
async def test_public_smtp_setting_is_installation_scoped_and_replayable(path):
    async with running(path) as app:
        client = await signed_in(app)
        url = "/api/v1/settings/smtp-sending-addresses"
        body = change(0, "smtp", smtp_sending_addresses=["8.8.8.8", "2606:4700:4700:0:0:0:0:1111"])
        check.assertEqual((await Client(app).call("POST", url, body))[0], 401)
        _, settings, _ = await client.call("GET", "/api/v1/settings")
        check.assertEqual(
            settings["smtp_sending_addresses"], {"addresses": [], "source": "operator_declared", "state": "unknown"}
        )
        for values in ([False], ["10.1.1.1"], ["8.8.8.8/32"], ["8.8.8.8"] * 9):
            check.assertEqual((await client.call("POST", url, body | {"smtp_sending_addresses": values}))[0], 422)
        check.assertEqual((await client.call("POST", url, body | {"expected_revision": True}))[0], 422)
        check.assertEqual((await client.call("POST", url, body | {"resolver": "foreign"}))[0], 422)
        before = rows(path, "SELECT count(*) FROM outbox_jobs")
        status, first, _ = await client.call("POST", url, body)
        check.assertEqual(status, 200)
        check.assertEqual(
            first["smtp_sending_addresses"],
            {"addresses": ["8.8.8.8", "2606:4700:4700::1111"], "source": "operator_declared", "state": "configured"},
        )
        check.assertEqual((await client.call("POST", url, body))[:2], (200, first))
        check.assertEqual((await client.call("POST", url, body | {"smtp_sending_addresses": ["1.1.1.1"]}))[0], 409)
        check.assertEqual((await client.call("POST", url, change(0, "stale", smtp_sending_addresses=[])))[0], 409)
        check.assertEqual(rows(path, "SELECT count(*) FROM outbox_jobs"), before)
        status, empty, _ = await client.call("POST", url, change(1, "empty", smtp_sending_addresses=[]))
        check.assertEqual((status, empty["smtp_sending_addresses"]["state"]), (200, "unknown"))
        with app.state.store.transaction() as connection:
            connection.execute("UPDATE admins SET role = 'operator'")
        check.assertEqual(
            (await client.call("POST", url, change(2, "denied", smtp_sending_addresses=["8.8.8.8"])))[0], 403
        )


@scenario
async def test_dns_check_api_is_scoped_coalesced_and_never_executes_lookup(path):
    async with running(path) as app:
        client = await signed_in(app)
        _tenant, domain_id, _ = await seeded(client)
        url = f"/api/v1/domains/{domain_id}/dns"
        check.assertEqual((await Client(app).call("GET", url))[0], 401)
        _, view, _ = await client.call("GET", url)
        check.assertEqual(view["state"], "unknown")
        check.assertEqual(view["allowed_actions"], ["Check now"])
        check.assertEqual((await client.call("POST", url + "/check", {"resolver": "foreign"}))[0], 422)
        before = rows(path, "SELECT count(*) FROM outbox_jobs")
        for _ in range(2):
            check.assertEqual((await client.call("POST", url + "/check", {}))[0], 202)
        check.assertEqual(rows(path, "SELECT count(*) FROM outbox_jobs"), before)
        check.assertEqual(rows(path, "SELECT requested FROM dns_monitor_jobs"), [(1,)])
        store = app.state.store.acting(SYSTEM)
        with store.transaction() as connection:
            connection.execute("UPDATE admins SET role = 'reader'")
        _, view, _ = await client.call("GET", url)
        check.assertEqual(view["allowed_actions"], [])
        check.assertEqual((await client.call("POST", url + "/check", {}))[0], 403)
        with store.transaction() as connection:
            connection.execute("UPDATE admins SET role = 'operator', all_tenants = 0")
        check.assertEqual((await client.call("GET", url))[0], 404)
        check.assertEqual((await client.call("POST", url + "/check", {}))[0], 404)
        check.assertNotIn("tenant_id", json.dumps(view))


@scenario
async def test_direct_domain_api_is_closed_canonical_disabled_and_replayable(path):
    async with running(path) as app:
        client = await signed_in(app)
        url = "/api/v1/domains"
        body = {"name": "B\u00fccher.example.", "idempotency_key": "direct"}
        check.assertEqual((await Client(app).call("POST", url, body))[0], 401)
        check.assertEqual((await client.call("POST", url, body, headers={"x-csrf-token": None}))[0], 403)
        for field in ("tenant_id", "domain_id", "expected_revision", "_domain_binding", "actor_scope"):
            check.assertEqual((await client.call("POST", url, body | {field: "forged"}))[0], 422)
        status, created, _ = await client.call("POST", url, body)
        check.assertEqual((status, created["revision"]), (201, 1))
        check.assertEqual((await client.call("POST", url, body))[:2], (201, created))
        check.assertEqual(rows(path, "SELECT name, enabled FROM domains"), [("xn--bcher-kva.example", 0)])
        check.assertNotIn("tenant_id", created)
        _, conflict, _ = await client.call("POST", url, body | {"name": "changed.example"})
        check.assertEqual(conflict["code"], "idempotency_conflict")
        _, duplicate, _ = await client.call("POST", url, body | {"idempotency_key": "duplicate"})
        check.assertEqual(duplicate["code"], "duplicate_name")
        check.assertEqual(rows(path, "SELECT count(*) FROM tenants"), [(1,)])
        check.assertEqual(rows(path, "SELECT count(*) FROM operations"), [(1,)])
        _, searched, _ = await client.call("GET", url + "?q=B%C3%BCcher.example")
        check.assertEqual((searched["total"], searched["items"][0]["id"]), (1, created["resource_id"]))


@scenario
async def test_direct_domain_api_rejects_reserved_generated_owner_name_without_adoption(path):
    async with running(path) as app:
        client = await signed_in(app)
        key = "reserved-direct"
        domain_id = app.state.management.derived_id("domain", key)
        generated = f"domain-{domain_id}"
        status, existing, _ = await client.call("POST", BASE, {"name": generated, "idempotency_key": "existing"})
        check.assertEqual(status, 201)
        queries = [
            "SELECT id, name, revision FROM tenants ORDER BY id",
            "SELECT * FROM domains",
            "SELECT * FROM operations",
            "SELECT * FROM outbox_jobs",
            "SELECT * FROM audit WHERE result = 'accepted' ORDER BY seq",
        ]
        before = [rows(path, query) for query in queries]
        status, refused, _ = await client.call(
            "POST", "/api/v1/domains", {"name": "direct.example.test", "idempotency_key": key}
        )
        check.assertEqual(
            (status, refused),
            (409, {"code": "duplicate_name", "detail": "This name is already in use.", "field": "name"}),
        )
        check.assertEqual([rows(path, query) for query in queries], before)
        check.assertNotIn(existing["id"], json.dumps(refused))
        check.assertNotIn(generated, json.dumps(refused))


@scenario
async def test_canonical_domain_reads_preserve_shared_owner_source_scope_and_metadata(path):
    async with running(path) as app:
        client = await signed_in(app)
        tenant, first, mailbox = await seeded(client)
        status, second, _ = await client.call("POST", f"{tenant}/domains", change(2, "second", name="b.example.test"))
        check.assertEqual(status, 201)
        second_id = second["resource_id"]
        status, _, _ = await client.call(
            "POST", f"{tenant}/mailboxes", change(3, "other-box", domain_id=second_id, local_part="aaa", quota_bytes=0)
        )
        check.assertEqual(status, 201)
        for revision, domain_id, key in ((4, second_id, "other-alias"), (5, first, "own-alias")):
            status, _, _ = await client.call(
                "POST",
                f"{tenant}/aliases",
                change(revision, key, domain_id=domain_id, local_part="team", targets=["user@a.example.test"]),
            )
            check.assertEqual(status, 201)
        url = "/api/v1/domains"
        _, catalog, _ = await client.call("GET", f"{url}?limit=1")
        check.assertEqual((catalog["total"], catalog["next"], catalog["allowed_create"]), (2, "a.example.test", True))
        _, rest, _ = await client.call("GET", f"{url}?after={catalog['next']}&limit=1")
        check.assertEqual((rest["total"], rest["items"][0]["id"], rest["next"]), (2, second_id, None))
        _, searched, _ = await client.call("GET", f"{url}?q=B.EXAMPLE")
        check.assertEqual([item["id"] for item in searched["items"]], [second_id])
        _, detail, _ = await client.call("GET", f"{url}/{first}")
        check.assertEqual(detail, catalog["items"][0])
        check.assertEqual(
            (detail["revision"], detail["missing_role_addresses"], detail["role_aliases"]),
            (6, ["postmaster", "abuse"], {}),
        )
        check.assertEqual(detail["effect"]["state"], "pending")
        _, boxes, _ = await client.call("GET", f"{url}/{first}/mailboxes?limit=1")
        check.assertEqual((boxes["total"], boxes["next"], boxes["items"][0]["id"]), (1, None, mailbox))
        check.assertEqual(boxes["items"][0]["send_limits"], {"per_hour": None, "per_day": None})
        _, aliases, _ = await client.call("GET", f"{url}/{first}/aliases?limit=1")
        check.assertEqual((aliases["total"], aliases["next"]), (1, None))
        check.assertEqual(
            (aliases["items"][0]["address"], aliases["items"][0]["targets"]),
            ("team@a.example.test", ["user@a.example.test"]),
        )
        for response in (catalog, rest, detail, boxes, aliases):
            check.assertNotIn("tenant_id", json.dumps(response))
            check.assertNotIn("password_hash", json.dumps(response))
        check.assertEqual(
            detail["allowed_actions"], ["Set enabled", "Select catch-all", "Create mailbox", "Create alias"]
        )
        check.assertEqual(
            boxes["items"][0]["allowed_actions"], ["Set enabled", "Set reception", "Set send limits", "Set password"]
        )
        check.assertEqual(aliases["items"][0]["allowed_actions"], ["Set targets", "Delete"])
        for suffix in ("", f"/{first}", f"/{first}/mailboxes", f"/{first}/aliases"):
            check.assertEqual((await Client(app).call("GET", url + suffix))[0], 401)
        for query in ("%25", "_", "%5C"):
            check.assertEqual((await client.call("GET", f"{url}?q={query}"))[1]["total"], 0)
        for query in ("q=" + "a" * 254, "limit=101", "limit=0", "after=" + "a" * 321):
            check.assertEqual((await client.call("GET", f"{url}?{query}"))[0], 422)


@scenario
async def test_canonical_domain_search_finds_match_beyond_default_page(path):
    async with running(path) as app:
        client = await signed_in(app)
        store = app.state.store.acting(SYSTEM)
        store.create_tenant("catalog-owner", "Catalog")
        with store.transaction() as connection:
            connection.executemany(
                "INSERT INTO domains(id, tenant_id, name, enabled) VALUES (?, 'catalog-owner', ?, 0)",
                [(f"d{index:03}", f"name{index:03}.example.test") for index in range(100)],
            )
        _, page, _ = await client.call("GET", "/api/v1/domains")
        check.assertEqual((len(page["items"]), page["total"]), (50, 100))
        _, found, _ = await client.call("GET", "/api/v1/domains?q=NAME099")
        check.assertEqual((found["total"], found["items"][0]["id"]), (1, "d099"))


@scenario
async def test_canonical_mutations_bind_shared_owner_resources_and_domain_scoped_keys(path):
    async with running(path) as app:
        client = await signed_in(app)
        tenant, first, first_box = await seeded(client)
        status, second, _ = await client.call("POST", f"{tenant}/domains", change(2, "second", name="b.example.test"))
        check.assertEqual(status, 201)
        second_id = second["resource_id"]
        url = "/api/v1/domains"
        status, second_box, _ = await client.call(
            "POST", f"{url}/{second_id}/mailboxes", change(3, "new", local_part="user", quota_bytes=0)
        )
        check.assertEqual(status, 201, second_box)
        foreign_box = second_box["resource_id"]
        queries = [
            "SELECT * FROM mailboxes ORDER BY id",
            "SELECT * FROM domains ORDER BY id",
            "SELECT * FROM tenants ORDER BY id",
            "SELECT * FROM operations ORDER BY id",
            "SELECT * FROM outbox_jobs ORDER BY id",
            "SELECT * FROM audit WHERE result = 'accepted'",
        ]
        before = [rows(path, query) for query in queries]
        for suffix, fields in (
            (f"mailboxes/{foreign_box}/enabled", {"enabled": False}),
            (f"mailboxes/{foreign_box}/reception", {"receive_no_mail": True}),
            ("catchall", {"mailbox_id": foreign_box}),
        ):
            status, refused, _ = await client.call(
                "POST", f"{url}/{first}/{suffix}", change(4, suffix.replace("/", "-"), **fields)
            )
            check.assertEqual((status, refused["code"]), (404, "not_found"))
        check.assertEqual([rows(path, query) for query in queries], before)
        for domain_id, revision in ((first, 4), (second_id, 5)):
            body = change(revision, "same-key", enabled=False)
            status, made, _ = await client.call("POST", f"{url}/{domain_id}/enabled", body)
            check.assertEqual(status, 200, made)
            check.assertEqual((await client.call("POST", f"{url}/{domain_id}/enabled", body))[:2], (200, made))
        keys = rows(path, "SELECT idempotency_key, request_json FROM operations WHERE revision IN (5, 6)")
        check.assertNotEqual(keys[0][0], keys[1][0])
        check.assertEqual(
            {json.loads(request)["_domain_binding"]["domain_id"] for _, request in keys}, {first, second_id}
        )
        body = change(6, "receive", receive_no_mail=True)
        status, made, _ = await client.call("POST", f"{url}/{first}/mailboxes/{first_box}/reception", body)
        check.assertEqual(status, 200, made)
        status, _, _ = await client.call(
            "POST", f"{url}/{first}/mailboxes/{first_box}/reception", body | {"receive_no_mail": False}
        )
        check.assertEqual(status, 409)
        for field in ("tenant_id", "domain_id", "_domain_binding"):
            status, _, _ = await client.call(
                "POST",
                f"{url}/{first}/mailboxes",
                change(7, "bad", local_part="new", quota_bytes=0) | {field: "forged"},
            )
            check.assertEqual(status, 422)
        check.assertEqual(
            (
                await client.call(
                    "POST", f"{url}/{first}/enabled", change(7, "csrf", enabled=False), headers={"x-csrf-token": None}
                )
            )[0],
            403,
        )


@scenario
async def test_canonical_catchall_and_mailbox_changes_preserve_existing_eligibility_and_replay(path):
    async with running(path) as app:
        client = await signed_in(app)
        tenant, domain, mailbox = await seeded(client)
        base = f"/api/v1/domains/{domain}"
        status, _, _ = await client.call(
            "POST", f"{tenant}/mailboxes/{mailbox}/password", change(2, "password", password=MAILBOX_PASSWORD)
        )
        check.assertEqual(status, 200)
        body = change(3, "catchall", mailbox_id=mailbox)
        status, made, _ = await client.call("POST", base + "/catchall", body)
        check.assertEqual(status, 200, made)
        check.assertEqual((await client.call("POST", base + "/catchall", body))[:2], (200, made))
        for suffix, fields in (("enabled", {"enabled": False}), ("reception", {"receive_no_mail": True})):
            status, refused, _ = await client.call(
                "POST", f"{base}/mailboxes/{mailbox}/{suffix}", change(4, suffix, **fields)
            )
            check.assertEqual((status, refused["code"]), (409, "catchall_in_use"))
        check.assertEqual((await client.call("POST", base + "/catchall", change(4, "clear", mailbox_id=None)))[0], 200)
        status, disabled, _ = await client.call(
            "POST", f"{base}/mailboxes/{mailbox}/enabled", change(5, "disabled", enabled=False)
        )
        check.assertEqual(status, 200, disabled)
        check.assertEqual((await client.call("POST", base + "/catchall", body))[:2], (200, made))
        for key, bad in (("unknown-key", "unknown"), ("invalid-key", "invalid!")):
            check.assertEqual((await client.call("POST", base + "/catchall", change(6, key, mailbox_id=bad)))[0], 404)
        status, refused, _ = await client.call("POST", base + "/enabled", change(6, "enable-domain", enabled=True))
        check.assertEqual((status, refused["code"]), (409, "mandatory_address_dependency"))
        _, listed, _ = await client.call("GET", base + "/mailboxes")
        check.assertEqual((listed["revision"], listed["items"][0]["enabled"]), (6, False))


@scenario
async def test_canonical_alias_api_is_strict_domain_bound_and_normalized_replayable(path):
    async with running(path) as app:
        client = await signed_in(app)
        tenant, first, _ = await seeded(client)
        _, second, _ = await client.call("POST", f"{tenant}/domains", change(2, "second", name="b.example.test"))
        second_id = second["resource_id"]
        base = f"/api/v1/domains/{first}"
        body = change(3, "same-key", local_part=" Team ", targets=[" USER@A.EXAMPLE.TEST. ", "user@a.example.test"])
        for field in ("tenant_id", "owner_id", "domain_id", "_domain_binding", "actor", "actor_scope"):
            check.assertEqual((await client.call("POST", base + "/aliases", body | {field: "forged"}))[0], 422)
        for fields in (
            {"local_part": 1},
            {"targets": [1]},
            {"targets": ["a" * 321]},
            {"targets": ["x"] * 101},
            {"expected_revision": True},
        ):
            check.assertEqual((await client.call("POST", base + "/aliases", body | fields))[0], 422)
        check.assertEqual((await client.call("POST", base + "/aliases", body, headers={"x-csrf-token": None}))[0], 403)
        status, created, _ = await client.call("POST", base + "/aliases", body)
        check.assertEqual(status, 201, created)
        normalized = body | {"local_part": "team", "targets": ["user@a.example.test"]}
        check.assertEqual((await client.call("POST", base + "/aliases", normalized))[:2], (201, created))
        check.assertEqual(
            (await client.call("POST", base + "/aliases", normalized | {"local_part": "changed"}))[0], 409
        )
        status, other, _ = await client.call(
            "POST", f"/api/v1/domains/{second_id}/aliases", normalized | {"expected_revision": 4}
        )
        check.assertEqual(status, 201, other)
        check.assertNotEqual(created["resource_id"], other["resource_id"])
        records = rows(path, "SELECT idempotency_key, request_json FROM operations WHERE revision IN (4, 5)")
        check.assertNotEqual(records[0][0], records[1][0])
        check.assertEqual(
            {json.loads(record)["_domain_binding"]["domain_id"] for _, record in records}, {first, second_id}
        )
        queries = [
            "SELECT * FROM aliases ORDER BY id",
            "SELECT * FROM alias_targets ORDER BY alias_id, target",
            "SELECT * FROM tenants ORDER BY id",
            "SELECT * FROM operations ORDER BY id",
            "SELECT * FROM outbox_jobs ORDER BY id",
            "SELECT * FROM audit WHERE result = 'accepted' ORDER BY seq",
        ]
        before = [rows(path, query) for query in queries]
        for action, fields in (("targets", {"targets": ["user@a.example.test"]}), ("delete", {})):
            for bad in (other["resource_id"], "unknown", "invalid!"):
                status, refused, _ = await client.call(
                    "POST", f"{base}/aliases/{bad}/{action}", change(5, action + "-" + str(len(bad)), **fields)
                )
                check.assertEqual((status, refused), (404, {"code": "not_found", "detail": "Not found", "field": None}))
            own_url = f"{base}/aliases/{created['resource_id']}/{action}"
            check.assertEqual(
                (await client.call("POST", own_url, change(5, action, **fields), headers={"x-csrf-token": None}))[0],
                403,
            )
            check.assertEqual(
                (await client.call("POST", own_url, change(5, action, **fields) | {"domain_id": second_id}))[0], 422
            )
        check.assertEqual([rows(path, query) for query in queries], before)
        targets = change(5, "targets", targets=[" USER@a.example.test ", "user@a.example.test"])
        own_url = f"{base}/aliases/{created['resource_id']}/targets"
        status, changed, _ = await client.call("POST", own_url, targets)
        check.assertEqual(status, 200, changed)
        check.assertEqual(
            (await client.call("POST", own_url, targets | {"targets": ["user@a.example.test"]}))[:2], (200, changed)
        )
        check.assertEqual((await client.call("POST", own_url, targets | {"targets": ["team@a.example.test"]}))[0], 409)
        _, page, _ = await client.call("GET", base + "/aliases")
        check.assertEqual(page["items"][0]["allowed_actions"], ["Set targets", "Delete"])
        check.assertEqual(page["items"][0]["targets"], ["user@a.example.test"])


@scenario
async def test_canonical_alias_delete_recreate_and_operation_read_keep_original_immutable_identity(path):
    async with running(path) as app:
        client = await signed_in(app)
        _, domain, _ = await seeded(client)
        base = f"/api/v1/domains/{domain}"
        body = change(2, "create", local_part="team", targets=["user@a.example.test"])
        status, original, _ = await client.call("POST", base + "/aliases", body)
        check.assertEqual(status, 201, original)
        alias = original["resource_id"]
        target_body = change(3, "targets", targets=["user@a.example.test"])
        status, changed, _ = await client.call("POST", f"{base}/aliases/{alias}/targets", target_body)
        check.assertEqual(status, 200, changed)
        delete_body = change(4, "delete")
        status, deleted, _ = await client.call("POST", f"{base}/aliases/{alias}/delete", delete_body)
        check.assertEqual(status, 200, deleted)
        status, replacement, _ = await client.call(
            "POST", base + "/aliases", body | {"expected_revision": 5, "idempotency_key": "replacement"}
        )
        check.assertEqual(status, 201, replacement)
        check.assertNotEqual(alias, replacement["resource_id"])
        before = rows(path, "SELECT * FROM operations ORDER BY id")
        for suffix, values, result, status in (
            ("aliases", body, original, 201),
            (f"aliases/{alias}/targets", target_body, changed, 200),
            (f"aliases/{alias}/delete", delete_body, deleted, 200),
        ):
            check.assertEqual((await client.call("POST", f"{base}/{suffix}", values))[:2], (status, result))
            operation = result["operation"]["operation_id"]
            check.assertEqual(
                (await client.call("GET", f"{base}/operations/{operation}"))[:2], (200, result["operation"])
            )
        check.assertEqual(rows(path, "SELECT * FROM operations ORDER BY id"), before)
        _, page, _ = await client.call("GET", base + "/aliases")
        check.assertEqual([row["id"] for row in page["items"]], [replacement["resource_id"]])


@scenario
async def test_canonical_operation_api_rejects_foreign_unbound_settings_and_sanitizes_public_state(path):
    async with running(path) as app:
        client = await signed_in(app)
        tenant, domain, _ = await seeded(client)
        _, second, _ = await client.call("POST", f"{tenant}/domains", change(2, "second", name="b.example.test"))
        base = f"/api/v1/domains/{domain}"
        _, made, _ = await client.call("POST", base + "/enabled", change(3, "bound", enabled=False))
        operation = made["operation"]["operation_id"]
        unbound = rows(path, "SELECT id FROM operations WHERE revision = 2")[0][0]
        settings = app.state.store.acting(SYSTEM).set_mail_size(
            MailSizeCommand(mailsize.DEFAULT_MESSAGE_BYTES, 0, "settings")
        )
        for source, op in (
            (second["resource_id"], operation),
            (domain, unbound),
            (domain, settings.operation_id),
            (domain, "invalid!"),
            (domain, "unknown"),
        ):
            status, refused, _ = await client.call("GET", f"/api/v1/domains/{source}/operations/{op}")
            check.assertEqual((status, refused), (404, {"code": "not_found", "detail": "Not found", "field": None}))
        db = app.state.store.connection
        for job_status, error, outcome, expected in (
            ("pending", None, None, ("pending", None)),
            ("pending", "broker_unavailable", None, ("unconfirmed", "broker_unavailable")),
            ("pending", "kumomta:invalid_generation", None, ("failed", "invalid_generation")),
            ("pending", "secret free text", None, ("failed", "refused")),
            ("completed", None, "kumomta:deleted", ("not_effective", "deleted")),
            ("completed", None, None, ("applied", None)),
        ):
            db.execute(
                "UPDATE outbox_jobs SET status = ?, last_error = ?, outcome = ? WHERE operation_id = ?",
                (job_status, error, outcome, operation),
            )
            status, answer, _ = await client.call("GET", f"{base}/operations/{operation}")
            check.assertEqual(status, 200)
            check.assertEqual(set(answer), {"operation_id", "state", "reason"})
            check.assertEqual((answer["state"], answer["reason"]), expected)


def change(revision, key, **fields):
    return {"expected_revision": revision, "idempotency_key": key, **fields}


async def seeded(client, tag="a"):
    """A tenant with one domain and one mailbox; returns their paths and identifiers."""
    _, tenant, _ = await client.call("POST", BASE, {"name": f"Tenant {tag}", "idempotency_key": f"t-{tag}"})
    path = f"{BASE}/{tenant['id']}"
    status, domain, _ = await client.call("POST", f"{path}/domains", change(0, "d", name=f"{tag}.example.test"))
    check.assertEqual(status, 201, domain)
    seed_enabled(client.app.state.store, domain["resource_id"])
    body = change(1, "m", domain_id=domain["resource_id"], local_part="User", quota_bytes=0)
    status, mailbox, _ = await client.call("POST", f"{path}/mailboxes", body)
    check.assertEqual(status, 201, mailbox)
    return path, domain["resource_id"], mailbox["resource_id"]


@scenario
async def test_every_management_route_needs_session_csrf_origin_and_host(path):
    async with running(path) as app:
        registered = [p for p, operations in app.openapi()["paths"].items() if p.startswith(BASE) for _ in operations]
        check.assertEqual(len(registered), len(ROUTES))
        client = await signed_in(app)
        anonymous = Client(app)
        for method, url in ROUTES + CANONICAL_ALIAS_ROUTES + CANONICAL_DKIM_ROUTES:
            body = {} if method == "POST" else None
            status, _, _ = await anonymous.call(method, url, body)
            check.assertEqual(status, 401, url)
            status, _, _ = await client.call(method, url, body, headers={"host": "evil.example.test"})
            check.assertEqual(status, 400, url)
            if method == "POST":
                for headers in ({"x-csrf-token": None}, {"origin": "https://evil.example.test"}):
                    status, _, _ = await client.call(method, url, body, headers=headers)
                    check.assertEqual(status, 403, url)


@scenario
async def test_another_tenants_objects_are_not_found(path):
    async with running(path) as app:
        client = await signed_in(app)
        first, domain, mailbox = await seeded(client, "a")
        second, _, _ = await seeded(client, "b")
        attempts = [
            (f"{second}/domains/{domain}/enabled", change(2, "x1", enabled=False)),
            (f"{second}/mailboxes/{mailbox}/enabled", change(2, "x2", enabled=False)),
            (f"{second}/mailboxes/{mailbox}/password", change(2, "x3", password=MAILBOX_PASSWORD)),
            (f"{second}/mailboxes", change(2, "x4", domain_id=domain, local_part="x", quota_bytes=0)),
            (f"{BASE}/unknown/domains", change(0, "x5", name="c.example.test")),
        ]
        for url, body in attempts:
            status, answer, _ = await client.call("POST", url, body)
            check.assertEqual((status, answer["code"]), (404, "not_found"), url)
        _, listed, _ = await client.call("GET", f"{first}/mailboxes")
        check.assertEqual((listed["revision"], listed["items"][0]["enabled"]), (2, True))


@scenario
async def test_reception_inputs_are_closed_strict_and_catchall_selection_is_scoped(path):
    async with running(path) as app:
        client = await signed_in(app)
        own, domain, mailbox = await seeded(client, "a")
        foreign, other_domain, other_mailbox = await seeded(client, "b")
        for value in (1, "true", None):
            status, _, _ = await client.call(
                "POST", f"{own}/mailboxes/{mailbox}/reception", change(2, "bad", receive_no_mail=value)
            )
            check.assertEqual(status, 422)
        body = change(2, "block", receive_no_mail=True)
        status, _, _ = await client.call(
            "POST", f"{own}/mailboxes/{mailbox}/reception", body | {"_delivery_shrinks": True}
        )
        check.assertEqual(status, 422)
        status, result, _ = await client.call("POST", f"{own}/mailboxes/{mailbox}/reception", body)
        check.assertEqual(status, 200, result)
        status, replay, _ = await client.call("POST", f"{own}/mailboxes/{mailbox}/reception", body)
        check.assertEqual((status, replay), (200, result))
        _, listed, _ = await client.call("GET", f"{own}/mailboxes")
        check.assertTrue(listed["items"][0]["receive_no_mail"])
        check.assertEqual(listed["items"][0]["reception"]["reason"], "no_password")
        for url, target, revision in (
            (f"{own}/domains/{domain}/catchall", other_mailbox, 3),
            (f"{own}/domains/{other_domain}/catchall", mailbox, 3),
            (f"{foreign}/domains/{domain}/catchall", mailbox, 2),
        ):
            status, answer, _ = await client.call("POST", url, change(revision, "foreign", mailbox_id=target))
            check.assertEqual((status, answer["code"]), (404, "not_found"))


@scenario
async def test_refusals_are_distinct_and_replay_answers_once(path):
    async with running(path) as app:
        client = await signed_in(app)
        tenant, domain, _ = await seeded(client)
        domains = f"{tenant}/domains"
        _, first, _ = await client.call("POST", domains, change(0, "d", name="a.example.test"))
        check.assertEqual((first["resource_id"], first["revision"]), (domain, 1))
        check.assertEqual(first["operation"]["state"], "pending")
        mailbox = change(2, "m2", domain_id=domain, local_part="user", quota_bytes=0)
        for url, body, status, code, field in [
            (domains, change(0, "d", name="other.example.test"), 409, "idempotency_conflict", None),
            (domains, change(1, "k1", name="b.example.test"), 409, "stale_revision", None),
            (domains, change(2, "k2", name="A.Example.Test."), 409, "duplicate_name", "name"),
            (f"{tenant}/mailboxes", mailbox, 409, "duplicate_name", "local_part"),
            (domains, change(2, "k3", name="nodot"), 422, "invalid", "name"),
            (domains, change(2, "k4", name="stra\u00dfe.example"), 422, "invalid", "name"),
            (f"{tenant}/mailboxes", {**mailbox, "local_part": "a..b"}, 422, "invalid", "local_part"),
            (f"{tenant}/mailboxes", {**mailbox, "quota_bytes": -1}, 422, "invalid", "quota_bytes"),
            (BASE, {"name": "Tenant a", "idempotency_key": "other"}, 409, "duplicate_name", "name"),
            (BASE, {"name": "Changed", "idempotency_key": "t-a"}, 409, "idempotency_conflict", None),
        ]:
            got, answer, _ = await client.call("POST", url, body)
            check.assertEqual((got, answer["code"], answer["field"]), (status, code, field), body)
        _, idn, _ = await client.call("POST", domains, change(2, "idn", name="B\u00fccher.example"))
        _, listed, _ = await client.call("GET", f"{domains}?limit=1")
        check.assertEqual((listed["items"][0]["name"], listed["next"]), ("a.example.test", "a.example.test"))
        _, rest, _ = await client.call("GET", domains, raw=b"")
        check.assertEqual([item["name"] for item in rest["items"]][1], "xn--bcher-kva.example")
        check.assertEqual(rest["items"][0]["missing_role_addresses"], ["postmaster", "abuse"])
        _, state, _ = await client.call("GET", f"{tenant}/operations/{idn['operation']['operation_id']}")
        check.assertEqual(state, idn["operation"])


def test_capacity_refusal_is_distinct(tmp_path, monkeypatch):
    async def exercise():
        async with running(tmp_path) as app:
            client = await signed_in(app)
            tenant, _, _ = await seeded(client)
            monkeypatch.setattr("app.broker.projections.MAX_TOTAL_TARGETS", 0)
            status, answer, _ = await client.call("POST", f"{tenant}/domains", change(2, "k", name="c.example.test"))
            check.assertEqual((status, answer["code"]), (409, "capacity_limit"))

    asyncio.run(exercise())


def test_password_is_hashed_replayable_and_appears_nowhere(tmp_path, caplog):
    async def exercise():
        caplog.set_level(logging.DEBUG)
        async with running(tmp_path) as app:
            client = await signed_in(app)
            tenant, _, mailbox = await seeded(client)
            url = f"{tenant}/mailboxes/{mailbox}/password"
            status, answer, _ = await client.call("POST", url, change(2, "p", password=TOO_OBVIOUS))
            check.assertEqual((status, answer["field"]), (422, "password"))
            before = rows(tmp_path, "SELECT password_hash FROM mailboxes")
            operations = rows(tmp_path, "SELECT count(*) FROM operations")
            revisions = rows(tmp_path, "SELECT revision FROM tenants")
            jobs = rows(tmp_path, "SELECT count(*) FROM outbox_jobs")
            status, answer, _ = await client.call("POST", url, change(2, "nul", password=MAILBOX_PASSWORD + "\0"))
            check.assertEqual((status, answer["field"]), (422, "password"))
            check.assertEqual(rows(tmp_path, "SELECT password_hash FROM mailboxes"), before)
            check.assertEqual(rows(tmp_path, "SELECT count(*) FROM operations"), operations)
            check.assertEqual(rows(tmp_path, "SELECT revision FROM tenants"), revisions)
            check.assertEqual(rows(tmp_path, "SELECT count(*) FROM outbox_jobs"), jobs)
            body = change(2, "p", password=MAILBOX_PASSWORD)
            status, first, _ = await client.call("POST", url, body)
            check.assertEqual(status, 200, first)
            status, again, _ = await client.call("POST", url, body)
            check.assertEqual((status, again), (200, first))
            status, answer, _ = await client.call("POST", url, {**body, "password": PASSWORD})
            check.assertEqual((status, answer["code"]), (409, "idempotency_conflict"))
            database = tmp_path
            stored = rows(database, "SELECT password_hash FROM mailboxes")[0][0]
            check.assertTrue(stored.startswith("{ARGON2ID}$argon2id$v=19$m=65536,t=3,p=1$"))
            requests = json.dumps([tuple(row) for row in rows(database, "SELECT request_json FROM operations")])
            _, listed, _ = await client.call("GET", f"{tenant}/mailboxes")
            for text in (requests, json.dumps([first, listed]), caplog.text):
                check.assertNotIn(MAILBOX_PASSWORD, text)
                check.assertNotIn(stored, text)
            status, _, _ = await client.call("POST", url, change(3, "p2", password=PASSWORD))
            check.assertEqual(status, 200)
            status, answer, _ = await client.call("POST", url, body)
            check.assertEqual((status, answer["code"]), (409, "password_replaced"))

    asyncio.run(exercise())


@scenario
async def test_canonical_password_binds_before_hash_and_keeps_safe_replay(path):
    async with running(path) as app:
        client = await signed_in(app)
        tenant, domain, mailbox = await seeded(client)
        _, second, _ = await client.call("POST", f"{tenant}/domains", change(2, "second", name="b.example.test"))
        base = f"/api/v1/domains/{domain}"
        url = f"{base}/mailboxes/{mailbox}/password"
        body = change(3, "canonical-password", password=MAILBOX_PASSWORD)
        queries = [
            "SELECT * FROM mailboxes ORDER BY id",
            "SELECT * FROM tenants ORDER BY id",
            "SELECT * FROM operations ORDER BY id",
            "SELECT * FROM outbox_jobs ORDER BY id",
            "SELECT * FROM audit WHERE result = 'accepted' ORDER BY seq",
        ]
        before = [rows(path, query) for query in queries]
        with mock.patch.object(app.state.passwords, "hash", wraps=app.state.passwords.hash) as hashed:
            wrong = f"/api/v1/domains/{second['resource_id']}/mailboxes/{mailbox}/password"
            status, refused, _ = await client.call("POST", wrong, body)
            check.assertEqual((status, refused["code"]), (404, "not_found"))
            hashed.assert_not_called()
            check.assertEqual([rows(path, query) for query in queries], before)
            check.assertEqual((await Client(app).call("POST", url, body))[0], 401)
            check.assertEqual((await client.call("POST", url, body, headers={"x-csrf-token": None}))[0], 403)
            for field, value in (
                ("tenant_id", "forged"),
                ("domain_id", domain),
                ("_domain_binding", {}),
                ("password", 123),
                ("expected_revision", True),
            ):
                check.assertEqual((await client.call("POST", url, body | {field: value}))[0], 422)
            hashed.assert_not_called()
            status, made, _ = await client.call("POST", url, body)
            check.assertEqual(status, 200, made)
            check.assertEqual((await client.call("POST", url, body))[:2], (200, made))
            check.assertEqual(hashed.call_count, 1)
        operation = made["operation"]["operation_id"]
        check.assertEqual((await client.call("GET", f"{base}/operations/{operation}"))[:2], (200, made["operation"]))
        other_operation = f"/api/v1/domains/{second['resource_id']}/operations/{operation}"
        check.assertEqual((await client.call("GET", other_operation))[0], 404)
        stored = rows(path, "SELECT password_hash FROM mailboxes")[0][0]
        request = json.loads(rows(path, "SELECT request_json FROM operations WHERE revision = 4")[0][0])
        check.assertEqual(
            request["_domain_binding"], {"domain_id": domain, "resource_kind": "mailbox", "resource_id": mailbox}
        )
        check.assertEqual(request["password_fingerprint"], hashlib.sha256(stored.encode()).hexdigest())
        for text in (json.dumps(request), json.dumps(made)):
            check.assertNotIn(MAILBOX_PASSWORD, text)
            check.assertNotIn(stored, text)
        conflict = await client.call("POST", url, body | {"password": PASSWORD})
        check.assertEqual(conflict[1]["code"], "idempotency_conflict")
        app.state.store.connection.execute(
            "UPDATE mailboxes SET domain_id = ? WHERE id = ?", (second["resource_id"], mailbox)
        )
        check.assertEqual((await client.call("POST", url, body))[:2], (200, made))
        check.assertEqual((await client.call("POST", url, change(4, "new", password=PASSWORD)))[0], 404)
        app.state.store.connection.execute("UPDATE mailboxes SET password_hash = NULL WHERE id = ?", (mailbox,))
        check.assertEqual((await client.call("POST", url, body))[1]["code"], "password_replaced")


@pytest.mark.parametrize("same", [True, False])
def test_canonical_password_concurrent_retry_commits_once(tmp_path, same):
    async def exercise():
        async with running(tmp_path) as app:
            client = await signed_in(app)
            _, domain, mailbox = await seeded(client)
            url = f"/api/v1/domains/{domain}/mailboxes/{mailbox}/password"
            body = change(2, "parallel", password=MAILBOX_PASSWORD)
            second = body if same else body | {"password": PASSWORD}
            answers = await asyncio.gather(client.call("POST", url, body), client.call("POST", url, second))
            check.assertEqual(sorted(answer[0] for answer in answers), [200, 200] if same else [200, 409])
            if same:
                check.assertEqual(answers[0][1], answers[1][1])
            else:
                check.assertIn("idempotency_conflict", [answer[1].get("code") for answer in answers])
            check.assertEqual(rows(tmp_path, "SELECT count(*) FROM operations WHERE revision = 3"), [(1,)])

    asyncio.run(exercise())


@scenario
async def test_canonical_password_freezes_caller_input_before_the_first_await(path):
    async with running(path) as app:
        client = await signed_in(app)
        _, domain, mailbox = await seeded(client)
        management = app.state.management.acting(SYSTEM, all_tenants=True)
        body = change(2, "frozen-password", password=MAILBOX_PASSWORD)
        password_change = management.store.password_change

        def checked(*args, **kwargs):
            body["password"] = PASSWORD
            return password_change(*args, **kwargs)

        with (
            mock.patch.object(management.store, "password_change", side_effect=checked),
            mock.patch.object(app.state.passwords, "hash", wraps=app.state.passwords.hash) as hashed,
        ):
            made = await management.set_domain_mailbox_password(domain, mailbox, body)
        hashed.assert_called_once_with(MAILBOX_PASSWORD)
        check.assertEqual(made["revision"], 3)
        check.assertEqual(body["password"], PASSWORD)
        stored = rows(path, "SELECT password_hash FROM mailboxes")[0][0]
        check.assertTrue(await app.state.passwords.verify(stored.removeprefix("{ARGON2ID}"), MAILBOX_PASSWORD))


@scenario
async def test_canonical_password_replay_reads_write_authority_verifier_and_reply_in_one_snapshot(path):
    async with running(path) as app:
        client = await signed_in(app)
        _, domain, mailbox = await seeded(client)
        body = change(2, "serialized-password", password=MAILBOX_PASSWORD)
        management = app.state.management.acting(SYSTEM, all_tenants=True)
        made = await management.set_domain_mailbox_password(domain, mailbox, body)
        database, statements = app.state.store.connection, []
        verify = app.state.passwords.verify

        async def verified(*args):
            matched = await verify(*args)
            database.set_trace_callback(statements.append)
            return matched

        try:
            with mock.patch.object(app.state.passwords, "verify", side_effect=verified):
                replay = await management.set_domain_mailbox_password(domain, mailbox, body)
        finally:
            database.set_trace_callback(None)
        check.assertEqual(replay, made)
        check.assertEqual([sql for sql in statements if sql in ("BEGIN", "COMMIT")], ["BEGIN", "COMMIT"])
        check.assertEqual((statements[0], statements[-1]), ("BEGIN", "COMMIT"))
        check.assertTrue(any("m.password_hash" in sql for sql in statements))
        check.assertTrue(any("status, last_error, outcome FROM outbox_jobs" in sql for sql in statements))


def test_mailbox_password_accepts_printable_unicode(tmp_path):
    async def exercise():
        async with running(tmp_path) as app:
            client = await signed_in(app)
            tenant, _, mailbox = await seeded(client)
            password = MAILBOX_PASSWORD + "\u00e9"
            status, answer, _ = await client.call(
                "POST", f"{tenant}/mailboxes/{mailbox}/password", change(2, "unicode", password=password)
            )
            check.assertEqual(status, 200, answer)
            verifier = rows(tmp_path, "SELECT password_hash FROM mailboxes")[0][0].removeprefix("{ARGON2ID}")
            check.assertTrue(await app.state.passwords.verify(verifier, password))

    asyncio.run(exercise())


@pytest.mark.parametrize("error", ["dovecot:staging_failed", "kumomta:unconfirmed"])
def test_effect_follows_the_transfer_and_hides_the_engine(tmp_path, error):
    async def exercise():
        async with running(tmp_path) as app:
            client = await signed_in(app)
            tenant, _, _ = await seeded(client)
            store = app.state.store.acting(SYSTEM)
            job = store.lease_job(now=app.state.now, lease_seconds=30)
            store.defer_job(job.job_id, job.lease_token, error, now=app.state.now)
            _, listed, _ = await client.call("GET", f"{tenant}/mailboxes")
            reason = error.partition(":")[2]
            state = "unconfirmed" if reason == "unconfirmed" else "failed"
            check.assertEqual(listed["items"][0]["effect"], {"state": state, "reason": reason})
            while job := store.lease_job(now=app.state.now + 4000, lease_seconds=30):
                store.complete_job(job.job_id, job.lease_token, now=app.state.now + 4000)
            _, listed, _ = await client.call("GET", f"{tenant}/mailboxes")
            check.assertEqual(listed["items"][0]["effect"], {"state": "not_effective", "reason": "no_password"})

    asyncio.run(exercise())


def test_role_address_warning_follows_delivery(tmp_path):
    async def exercise():
        async with running(tmp_path) as app:
            client = await signed_in(app)
            tenant, domain, user = await seeded(client)
            _, created, _ = await client.call(
                "POST",
                f"{tenant}/mailboxes",
                change(2, "pm", domain_id=domain, local_part="postmaster", quota_bytes=0),
            )
            postmaster = created["resource_id"]
            tenant_id = tenant.rpartition("/")[2]
            alias = AliasCommand(tenant_id, "abuse-alias", domain, "abuse", ("user@a.example.test",), 3, "al")
            app.state.store.acting(SYSTEM).add_alias(alias)

            async def delivered():
                _, domains, _ = await client.call("GET", f"{tenant}/domains")
                _, mailboxes, _ = await client.call("GET", f"{tenant}/mailboxes")
                roles = {item["id"]: item["role_addresses"] for item in mailboxes["items"]}
                return domains["items"][0]["missing_role_addresses"], roles[postmaster], roles[user]

            # Both mailboxes exist but have no password, so neither address is delivered.
            check.assertEqual(await delivered(), (["postmaster", "abuse"], [], []))
            for revision, mailbox in ((4, postmaster), (5, user)):
                body = change(revision, f"pw{revision}", password=MAILBOX_PASSWORD)
                status, answer, _ = await client.call("POST", f"{tenant}/mailboxes/{mailbox}/password", body)
                check.assertEqual(status, 200, answer)
            check.assertEqual(await delivered(), ([], ["postmaster@a.example.test"], ["abuse@a.example.test"]))
            url = f"{tenant}/mailboxes/{postmaster}/enabled"
            status, answer, _ = await client.call("POST", url, change(6, "off", enabled=False))
            check.assertEqual((status, answer["code"]), (409, "mandatory_address_dependency"), answer)
            check.assertEqual(await delivered(), ([], ["postmaster@a.example.test"], ["abuse@a.example.test"]))

    asyncio.run(exercise())


@pytest.mark.parametrize("same", [True, False])
def test_parallel_password_changes_with_one_key_commit_once(tmp_path, same):
    async def exercise():
        async with running(tmp_path) as app:
            client = await signed_in(app)
            tenant, _, mailbox = await seeded(client)
            url = f"{tenant}/mailboxes/{mailbox}/password"
            first = change(2, "p", password=MAILBOX_PASSWORD)
            second = first if same else {**first, "password": PASSWORD}
            answers = await asyncio.gather(client.call("POST", url, first), client.call("POST", url, second))
            statuses = sorted(status for status, _, _ in answers)
            if same:
                check.assertEqual(statuses, [200, 200], answers)
                check.assertEqual(answers[0][1], answers[1][1])
            else:
                check.assertEqual(statuses, [200, 409], answers)
                codes = [answer.get("code") for _, answer, _ in answers]
                check.assertIn("idempotency_conflict", codes)
            recorded = rows(tmp_path, "SELECT count(*) FROM operations WHERE idempotency_key = 'p'")
            check.assertEqual(recorded[0][0], 1)

    asyncio.run(exercise())


@scenario
async def test_another_tenants_operation_is_not_found(path):
    async with running(path) as app:
        client = await signed_in(app)
        first, _, _ = await seeded(client, "a")
        second, _, _ = await seeded(client, "b")
        _, made, _ = await client.call("POST", f"{first}/domains", change(2, "own", name="own.example.test"))
        operation = made["operation"]["operation_id"]
        status, _, _ = await client.call("GET", f"{first}/operations/{operation}")
        check.assertEqual(status, 200)
        status, answer, _ = await client.call("GET", f"{second}/operations/{operation}")
        check.assertEqual((status, answer["code"]), (404, "not_found"))


def test_role_delivery_is_unknown_when_it_cannot_be_rendered(tmp_path, monkeypatch):
    async def exercise():
        async with running(tmp_path) as app:
            client = await signed_in(app)
            tenant, domain, user = await seeded(client)
            body = change(2, "pw", password=MAILBOX_PASSWORD)
            status, answer, _ = await client.call("POST", f"{tenant}/mailboxes/{user}/password", body)
            check.assertEqual(status, 200, answer)
            tenant_id = tenant.rpartition("/")[2]
            alias = AliasCommand(tenant_id, "abuse-alias", domain, "abuse", ("user@a.example.test",), 3, "al")
            app.state.store.acting(SYSTEM).add_alias(alias)
            monkeypatch.setattr("app.broker.projections.MAX_TOTAL_TARGETS", 0)
            status, domains, _ = await client.call("GET", f"{tenant}/domains")
            check.assertEqual((status, domains["items"][0]["missing_role_addresses"]), (200, None))
            status, mailboxes, _ = await client.call("GET", f"{tenant}/mailboxes")
            check.assertEqual((status, mailboxes["items"][0]["role_addresses"]), (200, None))

    asyncio.run(exercise())


async def post(client, url, revision, key, **fields):
    status, answer, _ = await client.call("POST", url, change(revision, key, **fields))
    return status, answer


class Tenant:
    """REST calls of one tenant that track its revision."""

    def __init__(self, client, path):
        self.client, self.path, self.keys = client, path, 0

    async def call(self, url, **fields):
        _, listed, _ = await self.client.call("GET", f"{self.path}/aliases")
        self.keys += 1
        return await post(self.client, f"{self.path}/{url}", listed["revision"], f"k{self.keys}", **fields)

    async def ok(self, url, **fields):
        status, answer = await self.call(url, **fields)
        check.assertIn(status, (200, 201), answer)
        return answer.get("resource_id")

    async def mailbox(self, domain, local_part):
        fields = {"domain_id": domain, "local_part": local_part, "quota_bytes": 0}
        mailbox = await self.ok("mailboxes", **fields)
        await self.ok(f"mailboxes/{mailbox}/password", password=MAILBOX_PASSWORD)
        return mailbox

    async def alias(self, domain, local_part, *targets):
        return await self.ok("aliases", domain_id=domain, local_part=local_part, targets=list(targets))


async def new_tenant(client, tag="a"):
    _, tenant, _ = await client.call("POST", BASE, {"name": f"Tenant {tag}", "idempotency_key": f"t-{tag}"})
    return Tenant(client, f"{BASE}/{tenant['id']}")


def test_new_domain_is_enabled_only_once_both_role_addresses_deliver(tmp_path):
    async def exercise():
        async with running(tmp_path) as app:
            tenant = await new_tenant(await signed_in(app))
            domain = await tenant.ok("domains", name="a.example.test")
            enable = f"domains/{domain}/enabled"
            status, answer = await tenant.call(enable, enabled=True)
            check.assertEqual((status, answer["code"]), (409, "mandatory_address_dependency"))
            check.assertIn("abuse@a.example.test, postmaster@a.example.test", answer["detail"])
            await tenant.mailbox(domain, "user")
            await tenant.alias(domain, "postmaster", "user@a.example.test")
            status, _ = await tenant.call(enable, enabled=True)
            check.assertEqual(status, 409)
            _, listed, _ = await tenant.client.call("GET", f"{tenant.path}/domains")
            check.assertEqual(
                (listed["items"][0]["enabled"], listed["items"][0]["missing_role_addresses"]), (False, ["abuse"])
            )
            await tenant.alias(domain, "abuse", "postmaster@a.example.test")
            await tenant.ok(enable, enabled=True)
            await tenant.ok(enable, enabled=False)

    asyncio.run(exercise())


def test_role_address_that_is_an_unusable_mailbox_is_named(tmp_path):
    async def exercise():
        async with running(tmp_path) as app:
            tenant = await new_tenant(await signed_in(app))
            domain = await tenant.ok("domains", name="a.example.test")
            await tenant.ok("mailboxes", domain_id=domain, local_part="postmaster", quota_bytes=0)
            _, listed, _ = await tenant.client.call("GET", f"{tenant.path}/domains")
            item = listed["items"][0]
            check.assertEqual(item["role_mailboxes"], ["postmaster"])
            check.assertEqual(item["missing_role_addresses"], ["postmaster", "abuse"])

    asyncio.run(exercise())


def test_no_command_takes_a_role_address_its_delivery(tmp_path):
    async def exercise():
        async with running(tmp_path) as app:
            tenant = await new_tenant(await signed_in(app))
            first = await tenant.ok("domains", name="a.example.test")
            second = await tenant.ok("domains", name="b.example.test")
            # Delivery of a.example.test runs over two aliases into a mailbox of b.example.test.
            for local_part in ("postmaster", "abuse"):
                await tenant.mailbox(second, local_part)
            box = await tenant.mailbox(second, "box")
            await tenant.ok(f"domains/{second}/enabled", enabled=True)
            team = await tenant.alias(second, "team", "box@b.example.test")
            postmaster = await tenant.alias(first, "postmaster", "team@b.example.test")
            await tenant.alias(first, "abuse", "team@b.example.test")
            await tenant.alias(first, "other", "box@b.example.test")
            await tenant.ok(f"domains/{first}/enabled", enabled=True)
            before = rows(tmp_path, "SELECT count(*) FROM operations")[0][0]
            _, unused = await tenant.call("domains", name="c.example.test")
            spare = unused["resource_id"]
            await tenant.alias(spare, "empty", "other@a.example.test")
            for url, fields in [
                (f"mailboxes/{box}/enabled", {"enabled": False}),
                (f"domains/{second}/enabled", {"enabled": False}),
                (f"aliases/{team}/delete", {}),
                (f"aliases/{postmaster}/delete", {}),
                (f"aliases/{team}/targets", {"targets": ["empty@c.example.test"]}),
                (f"aliases/{postmaster}/targets", {"targets": ["empty@c.example.test"]}),
            ]:
                status, answer = await tenant.call(url, **fields)
                check.assertEqual((status, answer["code"]), (409, "mandatory_address_dependency"), url)
                check.assertIn("@a.example.test", answer["detail"], url)
            check.assertEqual(rows(tmp_path, "SELECT count(*) FROM operations")[0][0], before + 2)
            check.assertEqual(rows(tmp_path, "SELECT count(*) FROM alias_targets")[0][0], 5)
            # A retarget that keeps delivery, an unrelated delete and the domain's own disable stay possible.
            await tenant.ok(f"aliases/{postmaster}/targets", targets=["box@b.example.test"])
            await tenant.ok(f"domains/{first}/enabled", enabled=False)
            await tenant.ok(f"mailboxes/{box}/enabled", enabled=False)

    asyncio.run(exercise())


def test_changes_that_only_together_break_a_role_address_commit_once(tmp_path):
    async def exercise():
        async with running(tmp_path) as app:
            tenant = await new_tenant(await signed_in(app))
            domain = await tenant.ok("domains", name="a.example.test")
            boxes = [await tenant.mailbox(domain, name) for name in ("one", "two")]
            targets = ["one@a.example.test", "two@a.example.test"]
            for local_part in ("postmaster", "abuse"):
                await tenant.alias(domain, local_part, *targets)
            await tenant.ok(f"domains/{domain}/enabled", enabled=True)
            _, listed, _ = await tenant.client.call("GET", f"{tenant.path}/aliases")
            revision = listed["revision"]
            urls = [f"{tenant.path}/mailboxes/{box}/enabled" for box in boxes]
            answers = await asyncio.gather(
                *(post(tenant.client, url, revision, f"p{n}", enabled=False) for n, url in enumerate(urls))
            )
            check.assertEqual(sorted(status for status, _ in answers), [200, 409], answers)
            lost = [status for status, _ in answers].index(409)
            check.assertEqual(answers[lost][1]["code"], "stale_revision")
            status, answer = await tenant.call(f"mailboxes/{boxes[lost]}/enabled", enabled=False)
            check.assertEqual((status, answer["code"]), (409, "mandatory_address_dependency"))

    asyncio.run(exercise())


def test_alias_targets_keep_the_chain_rules_and_a_delete_frees_the_address(tmp_path):
    async def exercise():
        async with running(tmp_path) as app:
            tenant = await new_tenant(await signed_in(app))
            domain = await tenant.ok("domains", name="a.example.test")
            await tenant.mailbox(domain, "user")
            aliases, target = [], "user@a.example.test"
            for level in range(8):
                aliases.append(await tenant.alias(domain, f"a{level}", target))
                target = f"a{level}@a.example.test"
            await tenant.alias(domain, "side", "user@a.example.test")
            for alias, targets, words in [
                (aliases[0], ["side@a.example.test"], "8 levels"),
                (aliases[0], ["a3@a.example.test"], "lead back"),
                (aliases[0], ["a0@a.example.test"], "lead back"),
                (aliases[0], ["x@example.net"], "not supported"),
                (aliases[0], ["@a.example.test"], "not supported"),
                (aliases[0], ["user+tag@a.example.test"], "not supported"),
                (aliases[0], ["nobody"], "not supported"),
                (aliases[0], [" "], "1 to 100"),
            ]:
                status, answer = await tenant.call(f"aliases/{alias}/targets", targets=targets)
                check.assertEqual((status, answer["code"], answer["field"]), (422, "invalid", "targets"), answer)
                check.assertIn(words, answer["detail"])
            status, answer = await tenant.call(
                "aliases", domain_id=domain, local_part="*", targets=["user@a.example.test"]
            )
            check.assertEqual((status, answer["field"]), (422, "local_part"))
            status, answer = await tenant.call(f"aliases/{aliases[0]}/delete")
            check.assertEqual((status, answer["code"]), (409, "alias_in_use"))
            check.assertIn("a1@a.example.test", answer["detail"])
            top = f"aliases/{aliases[7]}/delete"
            _, listed, _ = await tenant.client.call("GET", f"{tenant.path}/aliases")
            status, first = await post(tenant.client, f"{tenant.path}/{top}", listed["revision"], "gone")
            status, again = await post(tenant.client, f"{tenant.path}/{top}", listed["revision"], "gone")
            check.assertEqual((status, again), (200, first))
            store = app.state.store.acting(SYSTEM)
            while job := store.lease_job(now=app.state.now, lease_seconds=30):
                store.complete_job(job.job_id, job.lease_token, now=app.state.now)
            url = f"{tenant.path}/operations/{first['operation']['operation_id']}"
            _, state, _ = await tenant.client.call("GET", url)
            check.assertEqual((state["state"], state["reason"]), ("applied", None))
            reused = await tenant.alias(domain, "a7", "user@a.example.test")
            check.assertNotEqual(reused, aliases[7])
            # The delete replayed after its address was taken again answers as before and deletes nothing.
            status, late = await post(tenant.client, f"{tenant.path}/{top}", listed["revision"], "gone")
            check.assertEqual((status, late["resource_id"], late["revision"]), (200, aliases[7], first["revision"]))
            check.assertEqual(late["operation"]["operation_id"], first["operation"]["operation_id"])
            _, kept, _ = await tenant.client.call("GET", f"{tenant.path}/aliases")
            check.assertIn((reused, ["user@a.example.test"]), [(row["id"], row["targets"]) for row in kept["items"]])
            _, page, _ = await tenant.client.call("GET", f"{tenant.path}/aliases?limit=1")
            check.assertEqual((page["items"][0]["address"], page["next"]), ("a0@a.example.test",) * 2)
            check.assertEqual(page["items"][0]["used_by"], ["a1@a.example.test"])

    asyncio.run(exercise())


def test_another_tenants_aliases_and_targets_do_not_exist(tmp_path):
    async def exercise():
        async with running(tmp_path) as app:
            client = await signed_in(app)
            first, second = await new_tenant(client, "a"), await new_tenant(client, "b")
            domain = await first.ok("domains", name="a.example.test")
            await first.mailbox(domain, "user")
            alias = await first.alias(domain, "team", "user@a.example.test")
            foreign = await second.ok("domains", name="b.example.test")
            await second.mailbox(foreign, "own")
            own = await second.alias(foreign, "mine", "own@b.example.test")
            for url, fields in [
                (f"aliases/{alias}/delete", {}),
                (f"aliases/{alias}/targets", {"targets": ["own@b.example.test"]}),
                ("aliases", {"domain_id": domain, "local_part": "x", "targets": ["own@b.example.test"]}),
            ]:
                status, answer = await second.call(url, **fields)
                check.assertEqual((status, answer["code"]), (404, "not_found"), url)
            details = []
            for target in ("user@a.example.test", "nobody@b.example.test"):
                status, answer = await second.call(f"aliases/{own}/targets", targets=[target])
                details.append((status, answer["detail"].replace(target, "?")))
            check.assertEqual(details[0], details[1])
            _, listed, _ = await client.call("GET", f"{second.path}/aliases")
            check.assertEqual([item["address"] for item in listed["items"]], ["mine@b.example.test"])

    asyncio.run(exercise())


class DkimBroker(FakeBroker):
    """The broker's key contract: replay by request key, whole domains per observation, named refusals."""

    def __init__(self):
        super().__init__()
        self.keys, self.journal, self.damaged, self.observations = {}, {}, set(), []
        self.refusal = None
        self.lose_dkim = self.dkim_down = False
        # (status, whether the change happened) of a broker that died during the next change.
        self.crash = None

    @staticmethod
    def _refused(reason, status=Status.REJECTED):
        return BrokerReply(status, None, None, reason.code, "never", reason.message)

    def _answer(self, key, request, apply):
        if self.dkim_down:
            raise BrokerUnavailableError
        if self.refusal:
            return self._refused(*self.refusal)
        if key in self.journal and self.journal[key][0] != request:
            return self._refused(Reason.KEY_WAS_USED_WITH_OTHER_PARAMETERS)
        if key not in self.journal and self.crash:
            (status, happened), self.crash = self.crash, None
            if happened:
                apply()
            message = "the operation was interrupted; observe before retrying"
            self.journal[key] = (request, BrokerReply(status, None, None, Code.OUTCOME_UNKNOWN, "never", message))
            raise BrokerUnavailableError
        if key not in self.journal:
            reply = apply()
            if reply.status != Status.SUCCEEDED:
                return reply
            self.journal[key] = (request, reply)
        if self.lose_dkim:
            self.lose_dkim = False
            raise BrokerUnavailableError
        return self.journal[key][1]

    def generate_dkim(self, domain, selector, request_key):
        def apply():
            if (domain, selector) in self.keys:
                return self._refused(Reason.SELECTOR_ALREADY_EXISTS)
            public = base64.b64encode(secrets.token_bytes(294)).decode()
            entry = {"domain": domain, "selector": selector, "key_type": "rsa", "public_key": public}
            self.keys[domain, selector] = entry | {"state": "active", "retired_at": None}
            return BrokerReply(Status.SUCCEEDED, None, entry, None)

        return self._answer(request_key, ("generate", domain, selector), apply)

    def retire_dkim(self, domain, selector, request_key):
        def apply():
            if (domain, selector) not in self.keys:
                return self._refused(Reason.NO_SUCH_KEY)
            self.keys[domain, selector].update(state="retired", retired_at="2026-01-02T03:04:05Z")
            result = {"domain": domain, "selector": selector, "state": "retired"}
            return BrokerReply(Status.SUCCEEDED, None, result | {"retired_at": "2026-01-02T03:04:05Z"}, None)

        return self._answer(request_key, ("retire", domain, selector), apply)

    def observe_dkim(self, after=None):
        self.observations.append(after)
        if self.dkim_down:
            raise BrokerUnavailableError
        keys, unreadable, last = [], [], None
        for name in sorted({domain for domain, _ in self.keys} | self.damaged):
            if after is not None and name <= after:
                continue
            found = [value for (domain, _), value in sorted(self.keys.items()) if domain == name]
            found = [] if name in self.damaged else found
            room = len(unreadable) * MAX_SELECTORS_PER_DOMAIN + (len(found) or MAX_SELECTORS_PER_DOMAIN)
            if len(keys) + room > PAGE_KEYS:
                return BrokerReply(Status.SUCCEEDED, None, {"keys": keys, "unreadable": unreadable, "next": last}, None)
            keys += found
            unreadable += [name] if name in self.damaged else []
            last = name
        return BrokerReply(Status.SUCCEEDED, None, {"keys": keys, "unreadable": unreadable, "next": None}, None)


async def keyed(client, tenant, name, revision):
    """A further domain of the tenant; returns its DKIM route."""
    status, domain, _ = await client.call(
        "POST", f"{tenant}/domains", change(revision, name.replace(".", "-"), name=name)
    )
    check.assertEqual(status, 201, domain)
    return f"{tenant}/domains/{domain['resource_id']}/dkim"


@scenario
async def test_canonical_dkim_binds_shared_owner_domains_and_filters_public_observations(path):
    broker = DkimBroker()
    async with running(path, broker) as app:
        client = await signed_in(app)
        tenant, domain, _ = await seeded(client)
        _, sibling, _ = await client.call("POST", f"{tenant}/domains", change(2, "sibling", name="b.example.test"))
        urls = [f"/api/v1/domains/{source}/dkim" for source in (domain, sibling["resource_id"])]
        body = {"selector": " Same ", "idempotency_key": "same"}
        for url, name in zip(urls, ("a.example.test", "b.example.test"), strict=True):
            status, made, _ = await client.call("POST", url, body)
            check.assertEqual((status, made["record"]["name"]), (201, f"same._domainkey.{name}"))
            check.assertEqual((await client.call("POST", url, body))[:2], (201, made))
        broker.keys["b.example.test", "same"]["private_key"] = "foreign-secret"
        broker.keys["a.example.test", "same"]["private_key"] = "own-secret"
        _, listed, _ = await client.call("GET", urls[0])
        check.assertEqual((listed["domain"], listed["signing"]), ("a.example.test", "not_active"))
        check.assertEqual(listed["allowed_actions"], ["Create key"])
        check.assertEqual([item["record"]["name"] for item in listed["keys"]], ["same._domainkey.a.example.test"])
        check.assertEqual(listed["keys"][0]["allowed_actions"], ["Retire key"])
        for forbidden in ("b.example.test", "private_key", "own-secret", "foreign-secret", "tenant_id"):
            check.assertNotIn(forbidden, json.dumps(listed))
        status, retired, _ = await client.call("POST", urls[0] + "/same/retire", {"idempotency_key": "retire"})
        check.assertEqual((status, retired["state"]), (200, "retired"))
        check.assertEqual((await client.call("POST", urls[0], body))[1]["state"], "retired")
        check.assertEqual((await client.call("GET", urls[0]))[1]["keys"][0]["allowed_actions"], [])
        check.assertEqual(broker.keys["b.example.test", "same"]["state"], "active")


@scenario
async def test_canonical_dkim_activation_requires_own_existing_key_and_records_a_transfer(path):
    broker = DkimBroker()
    async with running(path, broker) as app:
        client = await signed_in(app)
        _, domain, _ = await seeded(client)
        url = f"/api/v1/domains/{domain}/dkim"
        key = {"selector": "sel1", "idempotency_key": "key1"}
        check.assertEqual((await client.call("POST", url, key))[0], 201)
        _, observed, _ = await client.call("GET", url)
        request = change(observed["revision"], "sign1", selector="sel1")
        check.assertEqual((await client.call("POST", url + "/signing", request | {"selector": "missing"}))[0], 409)
        check.assertEqual(
            (await client.call("POST", url + "/signing", request, headers={"x-csrf-token": None}))[0], 403
        )
        status, result, _ = await client.call("POST", url + "/signing", request)
        check.assertEqual(status, 200, result)
        check.assertEqual((await client.call("POST", url + "/signing", request))[:2], (200, result))
        with mock.patch.object(broker, "observe_dkim", side_effect=BrokerUnavailableError) as observe_keys:
            check.assertEqual((await client.call("POST", url + "/signing", request))[:2], (200, result))
            conflict = await client.call("POST", url + "/signing", request | {"selector": "missing"})
            check.assertEqual(conflict[0], 409)
            observe_keys.assert_not_called()
        stopped = await client.call("POST", url + "/signing", change(result["revision"], "stop1", selector=None))
        check.assertEqual(stopped[0], 200)
        broker.keys["a.example.test", "sel1"].update(state="retired", retired_at="2026-01-02T03:04:05Z")
        check.assertEqual((await client.call("POST", url + "/signing", request))[:2], (200, result))
        del broker.keys["a.example.test", "sel1"]
        check.assertEqual((await client.call("POST", url + "/signing", request))[:2], (200, result))
        _, observed, _ = await client.call("GET", url)
        check.assertEqual((observed["active_selector"], observed["signing"]), (None, "not_active"))
        check.assertEqual(
            rows(
                path,
                "SELECT count(*) FROM operations WHERE json_extract(request_json, '$.kind') = 'domain.set_signing'",
            ),
            [(2,)],
        )


@scenario
async def test_signing_idempotency_keys_are_scoped_to_the_source_domain(path):
    broker = DkimBroker()
    async with running(path, broker) as app:
        client = await signed_in(app)
        tenant, domain, _ = await seeded(client)
        _, sibling, _ = await client.call("POST", f"{tenant}/domains", change(2, "sibling", name="b.example.test"))
        for index, source in enumerate((domain, sibling["resource_id"]), 3):
            url = f"/api/v1/domains/{source}/dkim"
            check.assertEqual(
                (await client.call("POST", url, {"selector": "sel1", "idempotency_key": "same-key"}))[0], 201
            )
            response = await client.call("POST", url + "/signing", change(index, "same-signing", selector="sel1"))
            check.assertEqual(response[0], 200, response)


@scenario
async def test_canonical_dkim_strict_dtos_csrf_refusals_and_uncertain_audit(path):
    broker = DkimBroker()
    async with running(path, broker) as app:
        client = await signed_in(app)
        _, domain, _ = await seeded(client)
        url = f"/api/v1/domains/{domain}/dkim"
        body = {"selector": "one", "idempotency_key": "one"}
        with mock.patch.object(broker, "generate_dkim", wraps=broker.generate_dkim) as generated:
            check.assertEqual((await client.call("POST", url, body, headers={"x-csrf-token": None}))[0], 403)
            for field, value in (
                ("tenant_id", "forged"),
                ("domain_id", domain),
                ("_domain_binding", {}),
                ("selector", 1),
                ("selector", "a_b"),
                ("idempotency_key", True),
                ("idempotency_key", "invalid!"),
                ("expected_revision", 2),
            ):
                check.assertEqual((await client.call("POST", url, body | {field: value}))[0], 422)
            generated.assert_not_called()
        broker.refusal = (Reason.KEY_IS_REFERENCED_BY_THE_ACTIVE_GENERATION, Status.REJECTED)
        check.assertEqual(
            (await client.call("POST", url + "/one/retire", {"idempotency_key": "r"}))[1]["code"], "dkim_key_referenced"
        )
        broker.refusal = None
        broker.lose_dkim = True
        check.assertEqual((await client.call("POST", url, body))[1]["code"], "dkim_uncertain")
        check.assertEqual(
            rows(path, "SELECT result FROM audit WHERE kind = 'dkim.create' AND pool = 'change'"), [("started",)]
        )
        check.assertEqual((await client.call("POST", url, body))[0], 201)
        check.assertEqual(len(broker.keys), 1)
        with mock.patch.object(broker, "retire_dkim", wraps=broker.retire_dkim) as retired:
            for fields in ({"selector": "one"}, {"domain_id": domain}, {"idempotency_key": 1}):
                response = await client.call("POST", url + "/one/retire", {"idempotency_key": "r"} | fields)
                check.assertEqual(response[0], 422)
            retired.assert_not_called()


@scenario
async def test_canonical_dkim_reconciles_recorded_failures_and_rejects_foreign_write_answers(path):
    broker = DkimBroker()
    async with running(path, broker) as app:
        client = await signed_in(app)
        _, domain, _ = await seeded(client)
        url = f"/api/v1/domains/{domain}/dkim"
        for state, happened in ((Status.FAILED, True), (Status.UNCERTAIN, False)):
            selector = state.value
            body = {"selector": selector, "idempotency_key": selector}
            broker.crash = state, happened
            check.assertEqual((await client.call("POST", url, body))[1]["code"], "dkim_uncertain")
            response = await client.call("POST", url, body)
            check.assertEqual(
                (response[0], response[1].get("state") if happened else response[1]["code"]),
                (201, "active") if happened else (409, "dkim_not_made"),
            )
        foreign = {"domain": "foreign.example.test", "selector": "foreign", "public_key": "foreign-public"}
        reply = BrokerReply(Status.SUCCEEDED, None, foreign | {"retired_at": "2026-01-02T03:04:05Z"}, None)
        with (
            mock.patch.object(broker, "generate_dkim", return_value=reply),
            mock.patch.object(broker, "observe_dkim") as seen,
        ):
            response = await client.call("POST", url, {"selector": "foreign", "idempotency_key": "foreign"})
            check.assertEqual((response[0], response[1]["code"]), (503, "dkim_uncertain"))
            seen.assert_not_called()
            check.assertNotIn("foreign-public", json.dumps(response[1]))
        with mock.patch.object(broker, "retire_dkim", return_value=reply):
            check.assertEqual(
                (await client.call("POST", url + "/failed/retire", {"idempotency_key": "r"}))[1]["code"],
                "dkim_uncertain",
            )


def _names(count):
    """Valid names over the whole alphabet, with long labels and names at both length limits."""
    fixed = ["mail.site-0", ".".join(["a" * 63] * 3 + ["b" * 60 + "0"]), "0.0", "a.b0", "a-0.b", "a." + "b" * 63]
    for seed in range(4 * count):
        source = iter(hashlib.shake_256(str(seed).encode()).digest(400))
        labels = [
            "".join("-0a1z9"[next(source) % 6] for _ in range((1, 2, 3, 62, 63)[next(source) % 5]))
            for _ in range(2 + next(source) % 4)
        ]
        if is_domain(name := ".".join(labels)):
            fixed.append(name)
    return fixed[:count]


def test_the_observation_cursor_is_the_next_valid_name_below_the_domain():
    for name in _names(1500):
        start = dkim.before(name)
        check.assertTrue(start is not None and is_domain(start) and start < name, (name, start))
        for end in range(max(len(name) - 4, 0), len(name) + 1):
            for tail in ("", "-a", ".zz", "0", "9", "z", "zz", "z.z", "-z"):
                for other in (name[:end] + tail, name[: max(end - 1, 0)] + tail):
                    if is_domain(other) and other < name:
                        check.assertLessEqual(other, start, name)


@scenario
async def test_dkim_keys_of_other_tenants_are_neither_shown_counted_nor_changed(path):
    broker = DkimBroker()
    async with running(path, broker) as app:
        client = await signed_in(app)
        first, _, _ = await seeded(client, "a")
        second, domain_b, _ = await seeded(client, "b")
        _, listed, _ = await client.call("GET", f"{first}/domains")
        mine = f"{first}/domains/{listed['items'][0]['id']}/dkim"
        theirs = [await keyed(client, second, f"a.example.{end}", 2 + n) for n, end in enumerate(("tess", "testa"))]
        for n, url in enumerate(theirs):
            for i in range(4):
                status, _, _ = await client.call("POST", url, {"selector": f"s{i}", "idempotency_key": f"k{n}-{i}"})
                check.assertEqual(status, 201)
        status, shown, _ = await client.call("GET", mine)
        check.assertEqual((status, shown["keys"]), (200, []))
        status, made, _ = await client.call("POST", mine, {"selector": "s0", "idempotency_key": "mine"})
        check.assertEqual(status, 201, made)
        broker.observations.clear()
        _, shown, _ = await client.call("GET", mine)
        check.assertEqual([key["record"]["name"] for key in shown["keys"]], ["s0._domainkey.a.example.test"])
        check.assertEqual(len(broker.observations), 1)
        foreign = f"{first}/domains/{domain_b}/dkim"
        before = dict(broker.keys)
        for method, url, body in (
            ("GET", foreign, None),
            ("POST", foreign, {"idempotency_key": "f1"}),
            ("POST", f"{foreign}/s0/retire", {"idempotency_key": "f2"}),
            ("GET", f"{first}/domains/unknown/dkim", None),
        ):
            status, answer, _ = await client.call(method, url, body)
            check.assertEqual((status, answer["code"]), (404, "not_found"), url)
        check.assertEqual((broker.keys, len(broker.observations)), (before, 1))


def test_dkim_record_holds_the_public_key_in_both_forms():
    public = base64.b64encode(secrets.token_bytes(550)).decode()
    record = dkim.dkim_record("example.test", "s1", public)
    check.assertEqual(record["name"], "s1._domainkey.example.test")
    strings = re.findall(r'"([^"]*)"', record["quoted"])
    check.assertTrue(len(strings) > 1 and max(map(len, strings)) == len(strings[0]) == STRING_LIMIT)
    for value in (record["value"], "".join(strings)):
        tags = dict(tag.split("=", 1) for tag in value.split("; "))
        check.assertEqual((tags["v"], tags["k"]), ("DKIM1", "rsa"))
        check.assertEqual(base64.b64decode(tags["p"], validate=True), base64.b64decode(public))


@scenario
async def test_dkim_attempts_repeat_safely_and_refusals_are_distinct(path):
    broker = DkimBroker()
    async with running(path, broker) as app:
        client = await signed_in(app)
        tenant, _, _ = await seeded(client)
        url = await keyed(client, tenant, "k.example.test", 2)
        broker.lose_dkim = True
        status, answer, _ = await client.call("POST", url, {"idempotency_key": "one"})
        check.assertEqual((status, answer["code"]), (503, "dkim_uncertain"))
        status, made, _ = await client.call("POST", url, {"idempotency_key": "one"})
        check.assertEqual((status, made["selector"]), (201, dkim.proposed_selector("one")))
        check.assertEqual(len(broker.keys), 1)
        retire = f"{url}/{made['selector']}/retire"
        broker.lose_dkim = True
        status, answer, _ = await client.call("POST", retire, {"idempotency_key": "r"})
        check.assertEqual((status, answer["code"]), (503, "dkim_uncertain"))
        status, gone, _ = await client.call("POST", retire, {"idempotency_key": "r"})
        check.assertEqual((status, gone["state"]), (200, "retired"))
        _, shown, _ = await client.call("GET", url)
        check.assertEqual(shown["keys"][0]["retired_at"], gone["retired_at"])
        status, answer, _ = await client.call("POST", url, {"selector": "other", "idempotency_key": "one"})
        check.assertEqual((status, answer["code"]), (409, "idempotency_conflict"))
        status, answer, _ = await client.call("POST", url, {"selector": "a_b", "idempotency_key": "bad"})
        check.assertEqual((status, answer["field"]), (422, "selector"))
        status, answer, _ = await client.call("POST", f"{url}/none/retire", {"idempotency_key": "n"})
        check.assertEqual((status, answer["code"]), (404, "not_found"))
        for reason, state, status, code in (
            (Reason.SELECTOR_ALREADY_EXISTS, Status.REJECTED, 409, "dkim_selector_exists"),
            (Reason.DOMAIN_HAS_THE_MAXIMUM_NUMBER_OF_SELECTORS, Status.REJECTED, 409, "dkim_domain_full"),
            (Reason.INSTALLATION_HAS_THE_MAXIMUM_NUMBER_OF_KEYS, Status.REJECTED, 409, "dkim_installation_full"),
            (Reason.KEY_IS_REFERENCED_BY_THE_ACTIVE_GENERATION, Status.REJECTED, 409, "dkim_key_referenced"),
            (Reason.ACTIVE_GENERATION_CANNOT_BE_VERIFIED, Status.REJECTED, 409, "dkim_unverifiable"),
            (Reason.KEY_DIRECTORY_IS_UNSAFE, Status.FAILED, 409, "dkim_store_damaged"),
            (Reason.DKIM_KEY_GENERATION_FAILED, Status.FAILED, 409, "dkim_generation_failed"),
            (Reason.OUTCOME_WAS_NOT_RECORDED, Status.UNCERTAIN, 409, "dkim_not_made"),
            (Reason.OPERATION_COULD_NOT_BE_RECORDED, Status.FAILED, 409, "dkim_not_made"),
        ):
            broker.refusal = (reason, state)
            got, answer, _ = await client.call("POST", url, {"idempotency_key": "x"})
            check.assertEqual((got, answer["code"]), (status, code), reason)
        broker.refusal = None
        broker.damaged.add("k.example.test")
        status, answer, _ = await client.call("GET", url)
        check.assertEqual((status, answer["code"]), (409, "dkim_damaged"))
        broker.dkim_down = True
        status, answer, _ = await client.call("GET", url)
        check.assertEqual((status, answer["code"]), (503, "dkim_unavailable"))


@pytest.mark.parametrize("status", [Status.FAILED, Status.UNCERTAIN])
def test_a_recorded_failure_is_resolved_by_observing_the_key(tmp_path, status):
    async def steps():
        broker = DkimBroker()
        async with running(tmp_path, broker) as app:
            client = await signed_in(app)
            tenant, _, _ = await seeded(client)
            url = await keyed(client, tenant, "k.example.test", 2)
            for selector, happened in (("made", True), ("lost", False)):
                body = {"selector": selector, "idempotency_key": selector}
                broker.crash = (status, happened)
                got, answer, _ = await client.call("POST", url, body)
                check.assertEqual((got, answer["code"]), (503, "dkim_uncertain"))
                got, answer, _ = await client.call("POST", url, body)
                expected = (201, "active") if happened else (409, "dkim_not_made")
                check.assertEqual((got, answer["state" if happened else "code"]), expected)
            for key, happened in (("r1", False), ("r2", True)):
                broker.crash = (status, happened)
                await client.call("POST", f"{url}/made/retire", {"idempotency_key": key})
                got, answer, _ = await client.call("POST", f"{url}/made/retire", {"idempotency_key": key})
                expected = (200, "retired") if happened else (409, "dkim_not_made")
                check.assertEqual((got, answer["state" if happened else "code"]), expected)
            # The repeat of the first creation must not call the key active any more.
            got, answer, _ = await client.call("POST", url, {"selector": "made", "idempotency_key": "made"})
            check.assertEqual((got, answer["state"]), (201, "retired"))

    asyncio.run(steps())


def test_a_replayed_creation_states_the_present_state(tmp_path):
    async def steps():
        broker = DkimBroker()
        async with running(tmp_path, broker) as app:
            client = await signed_in(app)
            tenant, _, _ = await seeded(client)
            url = await keyed(client, tenant, "k.example.test", 2)
            body = {"selector": "s", "idempotency_key": "one"}
            await client.call("POST", url, body)
            await client.call("POST", f"{url}/s/retire", {"idempotency_key": "r"})
            got, answer, _ = await client.call("POST", url, body)
            check.assertEqual((got, answer["state"]), (201, "retired"))
            broker.damaged.add("k.example.test")
            broker.refusal = (Reason.KEY_DIRECTORY_IS_UNSAFE, Status.FAILED)
            got, answer, _ = await client.call("POST", url, body)
            check.assertEqual((got, answer["code"]), (409, "dkim_damaged"))
            check.assertIn("Nothing was changed", answer["detail"])

    asyncio.run(steps())


def test_a_password_replay_without_a_stored_verifier_is_refused(tmp_path):
    async def steps():
        async with running(tmp_path) as app:
            client = await signed_in(app)
            tenant, _, mailbox = await seeded(client)
            url = f"{tenant}/mailboxes/{mailbox}/password"
            body = {"password": MAILBOX_PASSWORD, "expected_revision": 2, "idempotency_key": "pw"}
            check.assertEqual((await client.call("POST", url, body))[0], 200)
            app.state.store.connection.execute("UPDATE mailboxes SET password_hash = NULL")
            got, answer, _ = await client.call("POST", url, body)
            check.assertEqual((got, answer["code"]), (409, "password_replaced"))

    asyncio.run(steps())


@scenario
async def test_a_session_lifetime_shortens_open_sessions_and_never_revives_one(path):
    async with running(path) as app:
        client = await signed_in(app)
        url, post = "/api/v1/settings", "/api/v1/settings/session-lifetime"

        def ends() -> int:
            query = "SELECT expires_at - created_at FROM sessions WHERE revoked_at IS NULL ORDER BY rowid DESC"
            return app.state.store.connection.execute(query).fetchone()[0]

        check.assertEqual(ends(), 12 * 3600)
        for value in (0, 8, "1", True):
            status, _, _ = await client.call("POST", post, change(0, "bad", session_days=value))
            check.assertEqual(status, 422, value)
        status, saved, _ = await client.call("POST", post, change(0, "l1", session_days=7))
        check.assertEqual((status, saved["session"]["days"], ends()), (200, 7, 12 * 3600))
        await client.login()
        check.assertEqual(ends(), 7 * 86400)
        status, _, _ = await client.call("POST", post, change(1, "l2", session_days=None))
        check.assertEqual((status, ends()), (200, 12 * 3600))
        status, _, _ = await client.call("POST", post, change(2, "l3", session_days=1))
        check.assertEqual((status, ends()), (200, 12 * 3600))
        _, current, _ = await client.call("GET", url)
        check.assertEqual(current["session"]["days"], 1)
        kinds = app.state.store.connection.execute(
            "SELECT count(*) FROM audit WHERE kind = 'settings.session_lifetime' AND result = 'accepted'"
        ).fetchone()
        check.assertEqual(kinds[0], 3)


@scenario
async def test_mail_size_is_one_installation_setting_with_its_own_revision(path):
    async with running(path) as app:
        client = await signed_in(app)
        url, post = "/api/v1/settings", "/api/v1/settings/mail-size"
        status, _, _ = await Client(app).call("GET", url)
        check.assertEqual(status, 401)
        status, _, _ = await client.call("POST", post, change(0, "s0", attachment_mb=5), headers={"x-csrf-token": None})
        check.assertEqual(status, 403)
        _, initial, _ = await client.call("GET", url)
        check.assertEqual(
            (initial["revision"], initial["mail_size"]["message_bytes"], initial["mail_size"]["attachment_mb"]),
            (0, 25 * 1024 * 1024, 17),
        )
        for value in (0, initial["mail_size"]["max_mb"] + 1):
            status, answer, _ = await client.call("POST", post, change(0, "bad", attachment_mb=value))
            check.assertEqual((status, answer["field"]), (422, "attachment_mb"))
        for _ in range(2):
            status, saved, _ = await client.call("POST", post, change(0, "s1", attachment_mb=10))
            check.assertEqual((status, saved["revision"], saved["mail_size"]["attachment_mb"]), (200, 1, 10))
        check.assertEqual(saved["mail_size"]["effect"]["state"], "pending")
        for body, code in [
            (change(0, "s2", attachment_mb=11), "stale_revision"),
            (change(1, "s1", attachment_mb=11), "idempotency_conflict"),
        ]:
            status, answer, _ = await client.call("POST", post, body)
            check.assertEqual((status, answer["code"]), (409, code))
        check.assertEqual(app.state.store.connection.execute("SELECT count(*) FROM operations").fetchone()[0], 1)


def test_the_mail_size_ceiling_comes_from_the_file_written_at_start(tmp_path):
    path = tmp_path / "max-message-bytes"
    for content, expected in [(None, 25), ("garbage", 25), ("31457280\n", 30), (str(2**40), 50)]:
        if content is not None:
            path.write_text(content)
        check.assertEqual(mailsize.ceiling(path), expected * mailsize.MIB, content)
    for megabytes in (1, 17, 35):
        check.assertEqual(mailsize.attachment_mb(mailsize.message_bytes(megabytes)), megabytes)


@scenario
async def test_a_stored_size_above_the_ceiling_reports_what_applies(path):
    async with running(path) as app:
        app.state.worker.stop()
        app.state.store.acting(SYSTEM).set_mail_size(MailSizeCommand(mailsize.message_bytes(30), 0, "size"))
        with mock.patch.object(mailsize, "ceiling", return_value=mailsize.DEFAULT_MESSAGE_BYTES):
            size = app.state.management.settings()["mail_size"]
        check.assertEqual((size["attachment_mb"], size["applied_attachment_mb"]), (30, 17))
        check.assertEqual(size["applied_bytes"], mailsize.DEFAULT_MESSAGE_BYTES)


@scenario
async def test_only_settings_changes_go_without_a_tenant(path):
    async with running(path) as app:
        app.state.worker.stop()
        store = app.state.store.acting(SYSTEM)
        store.create_tenant("one", "One")
        store.set_mail_size(MailSizeCommand(mailsize.message_bytes(5), 0, "size"))
        operation = store.connection.execute("SELECT id FROM operations").fetchone()[0]
        tenantless = """INSERT INTO operations(id, tenant_id, idempotency_key, request_json, revision, result_json,
            sequence) VALUES ('x', NULL, 'k', '{"kind":"domain.create"}', 9, '{}', 9)"""
        crossing = "INSERT INTO outbox_jobs(id, tenant_id, operation_id) VALUES ('y', 'one', ?)"
        for statement, values in [(tenantless, ()), (crossing, (operation,))]:
            with pytest.raises(sqlite3.IntegrityError), store.transaction() as connection:
                connection.execute(statement, values)


SETUP = "/api/v1/setup"
IDENTITY = {
    "host_name": "mail.jfm-fixture.de",
    "mail_domain": "jfm-fixture.de",
    "password": MAILBOX_PASSWORD,
    "responsible": "Fixture Person",
    "abuse_target": "",
}


async def drafted(client):
    status, body, _ = await client.call("POST", f"{SETUP}/identity", {**IDENTITY, "expected_version": 0})
    check.assertEqual((status, body), (200, {"version": 1}))
    tls = {"tls_mode": "acme-http-01", "directory": "letsencrypt-staging", "contact": "admin@jfm-fixture.de"}
    status, body, _ = await client.call("POST", f"{SETUP}/tls", {**tls, "accept_terms": True, "expected_version": 1})
    check.assertEqual((status, body), (200, {"version": 2}))


async def failed_confirm(app, version):
    try:
        setup = app.state.setup.acting(app.state.management.acting(SYSTEM, all_tenants=True))
        await setup.confirm(app.state.broker, version)
    except RuntimeError as error:
        return str(error)
    return None


def test_setup_completes_once_after_lost_answers_and_keeps_no_password(tmp_path):
    async def exercise():
        async with running(tmp_path) as app:
            client = await signed_in(app)
            await drafted(client)
            broker = app.state.broker
            install_setup = broker.install_setup

            def checked_install(params, key):
                parse_request(
                    json.dumps(
                        {
                            "protocol": 1,
                            "request_id": key,
                            "operation": "setup.install",
                            "deadline_ms": 10000,
                            "idempotency_key": key,
                            "params": params,
                        }
                    ).encode()
                )
                return install_setup(params, key)

            broker.install_setup = checked_install
            broker.lose_install = True
            status, body, _ = await client.call("POST", f"{SETUP}/confirm", {"expected_version": 2})
            check.assertEqual((status, body["code"]), (503, "setup_uncertain"))
            check.assertEqual(rows(tmp_path, "SELECT count(*) FROM domains"), [(0,)])
            # Interrupted between two objects: the next confirm creates only the rest.
            with mock.patch.object(app.state.management, "create_alias", side_effect=RuntimeError("stop")):
                status = await failed_confirm(app, 2)
                check.assertEqual(status, "stop")
            for _ in range(2):
                status, body, _ = await client.call("POST", f"{SETUP}/confirm", {"expected_version": 2})
                check.assertEqual((status, body), (200, {"revision": 1}))
            check.assertEqual(broker.revision, 1)
            check.assertEqual(rows(tmp_path, "SELECT name, enabled FROM domains"), [("jfm-fixture.de", 1)])
            check.assertEqual(rows(tmp_path, "SELECT local_part FROM mailboxes"), [("postmaster",)])
            check.assertEqual(rows(tmp_path, "SELECT target FROM alias_targets"), [("postmaster@jfm-fixture.de",)])
            verifier = rows(tmp_path, "SELECT password_hash FROM mailboxes")[0][0]
            check.assertTrue(await app.state.passwords.verify(verifier.removeprefix("{ARGON2ID}"), MAILBOX_PASSWORD))
            check.assertNotIn(MAILBOX_PASSWORD, "".join(app.state.store.connection.iterdump()))

    asyncio.run(exercise())


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("host_name", "jfm-fixture.de"),
        ("mail_domain", "fixture.lan"),
        ("password", "short"),
        ("password", MAILBOX_PASSWORD + "\0"),
        ("abuse_target", "a@b.de"),
    ],
)
def test_setup_identity_refusals_name_the_field_and_store_nothing(tmp_path, field, value):
    async def exercise():
        async with running(tmp_path) as app:
            client = await signed_in(app)
            content = {**IDENTITY, field: value, "expected_version": 0}
            status, body, _ = await client.call("POST", f"{SETUP}/identity", content)
            check.assertEqual((status, body["field"]), (422, field))
            check.assertIsNone(app.state.store.setup_draft())

    asyncio.run(exercise())


def test_certificate_is_never_shown_healthy_without_a_current_observation():
    now = datetime(2027, 1, 1, tzinfo=UTC).timestamp()
    found = {"revision": 1, "certificate_state": "published"}

    def state(days):
        expires = datetime.fromtimestamp(now + days * 86400, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        return certificate_of(found | {"certificate_not_after": expires}, now)["state"]

    check.assertEqual([state(days) for days in (30, 20, 6, -1)], ["success", "warning", "danger", "danger"])
    check.assertEqual(certificate_of(None, now)["state"], "warning")
    check.assertEqual(certificate_of(found, now)["state"], "warning")


def test_host_name_suggestion_accepts_only_a_public_regular_file(tmp_path):
    name = tmp_path / "hostname"
    name.write_text("Mail.jfm-fixture.de\n")
    check.assertEqual(suggested_host_name(name), "mail.jfm-fixture.de")
    (tmp_path / "link").symlink_to(name)
    check.assertEqual(suggested_host_name(tmp_path / "link"), "")
    name.write_text("container.local\n")
    check.assertEqual(suggested_host_name(name), "")


DOMAIN_B = "jfm-second.de"


async def confirm(client, version):
    status, body, _ = await client.call("POST", f"{SETUP}/confirm", {"expected_version": version})
    return status, body


async def identity(client, version, **changes):
    content = {**IDENTITY, **changes, "expected_version": version}
    status, body, _ = await client.call("POST", f"{SETUP}/identity", content)
    return status, body


async def wizard(app, client):
    app.state.claim_observer.invalidate()
    status, _, body = await fetch(app, "/wizard", cookie=client.cookie)
    check.assertEqual(status, 200)
    return str(body)


def setup_scenario(exercise):
    def run(tmp_path):
        async def inner():
            async with running(tmp_path) as app:
                client = await signed_in(app)
                await drafted(client)
                await exercise(app, client, tmp_path)

        asyncio.run(inner())

    run.__name__ = exercise.__name__
    return run


@setup_scenario
async def test_setup_manual_certificate_upload_is_private_bounded_and_replayable(app, client, path):
    staging = path / "certificate-staging"
    staging.mkdir(mode=0o700)
    app.state.setup.staging = staging
    tls = {"tls_mode": "manual", "directory": "", "contact": "", "accept_terms": False, "expected_version": 2}
    check.assertEqual((await client.call("POST", f"{SETUP}/tls", tls))[0], 200)
    pair = {
        "chain": "-----BEGIN CERTIFICATE-----\nAQ==\n-----END CERTIFICATE-----\n",
        "key": "-----BEGIN PRIVATE KEY-----\nAQ==\n-----END PRIVATE KEY-----\n",
    }
    content = pair | {"expected_version": 3, "expected_revision": 1}
    url = f"{SETUP}/certificate"
    calls = []

    def exchange(operation, params, key):
        parse_request(
            json.dumps(
                {
                    "protocol": 1,
                    "request_id": "fixture",
                    "operation": operation,
                    "deadline_ms": 10000,
                    "idempotency_key": key,
                    "params": params,
                }
            ).encode()
        )
        check.assertEqual(operation, Operation.CERTIFICATE_PUBLISH)
        check.assertEqual(params["targets"], ["kumomta", "dovecot"])
        check.assertEqual(params["expected_revision"], 1)
        directory = staging / params["certificate"]["artifact_id"]
        check.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)
        check.assertEqual(
            sorted(p.name for p in directory.iterdir()), ["fullchain.pem", "manifest.json", "privkey.pem"]
        )
        manifest = (directory / "manifest.json").read_bytes()
        check.assertEqual(params["certificate"]["digest"], "sha256:" + hashlib.sha256(manifest).hexdigest())
        for entry in json.loads(manifest)["files"]:
            file = directory / entry["path"]
            data = file.read_bytes()
            check.assertEqual(stat.S_IMODE(file.stat().st_mode), 0o600)
            check.assertEqual(
                (entry["size"], entry["digest"]), (len(data), "sha256:" + hashlib.sha256(data).hexdigest())
            )
        calls.append((params, key))
        if len(calls) == 1:
            raise BrokerUnavailableError
        return BrokerReply(Status.SUCCEEDED, None, {"revision": 1, "state": "published", "observed": False}, None)

    app.state.broker.exchange = exchange
    check.assertEqual((await client.call("POST", url, content))[0], 409)
    check.assertEqual(calls, [])
    check.assertEqual((await confirm(client, 3))[0], 200)
    check.assertEqual((await Client(app).call("POST", url, content))[0], 401)
    check.assertEqual((await client.call("POST", url, content, headers={"x-csrf-token": None}))[0], 403)
    for field, value in (("targets", ["web"]), ("artifact_id", "../bad"), ("key", 3), ("chain", "a" * 4097)):
        check.assertEqual((await client.call("POST", url, content | {field: value}))[0], 422)
    for field, value in (("chain", "non-ASCII\u00fc"), ("key", "a\0b")):
        status, body, _ = await client.call("POST", url, content | {field: value})
        check.assertEqual((status, body["field"]), (422, field))
    check.assertEqual(calls, [])
    status, body, _ = await client.call("POST", url, content)
    check.assertEqual((status, body["code"]), (503, "setup_uncertain"))
    check.assertEqual(list(staging.iterdir()), [])
    status, body, _ = await client.call("POST", url, content)
    check.assertEqual((status, body), (200, {"revision": 1}))
    check.assertEqual(calls[0], calls[1])
    check.assertEqual(list(staging.iterdir()), [])
    check.assertNotIn(pair["key"], "".join(app.state.store.connection.iterdump()))
    check.assertNotIn(pair["key"], await wizard(app, client))
    staging.chmod(staging.stat().st_mode | stat.S_IWGRP)
    check.assertEqual((await client.call("POST", url, content))[0], 409)
    check.assertEqual(len(calls), 2)


@setup_scenario
async def test_manual_certificate_can_be_renewed_after_setup_is_sealed(app, client, path):
    staging = path / "renewal-staging"
    staging.mkdir(mode=0o700)
    app.state.setup.staging = staging
    tls = {"tls_mode": "manual", "directory": "", "contact": "", "accept_terms": False, "expected_version": 2}
    check.assertEqual((await client.call("POST", f"{SETUP}/tls", tls))[0], 200)
    check.assertEqual((await confirm(client, 3))[0], 200)
    original = app.state.broker.ownership

    def sealed_setup():
        reply = original()
        return BrokerReply(reply.status, None, reply.result | {"setup": "sealed"}, None)

    app.state.broker.ownership = sealed_setup
    app.state.broker.exchange = lambda *_: BrokerReply(
        Status.SUCCEEDED, None, {"revision": 1, "state": "published"}, None
    )
    content = {
        "chain": "synthetic PEM chain",
        "key": "synthetic PEM key",
        "expected_version": 3,
        "expected_revision": 1,
    }
    check.assertEqual((await client.call("POST", f"{SETUP}/certificate", content))[:2], (200, {"revision": 1}))
    page = await wizard(app, client)
    check.assertIn("Renew certificate", page)
    check.assertIn("Upload certificate", page)
    check.assertNotIn("Finish setup and start mail", page)
    check.assertEqual(list(staging.iterdir()), [])


@setup_scenario
async def test_setup_certificate_cleanup_preserves_uncertainty_and_removes_other_secrets(app, client, path):
    staging = path / "certificate-staging"
    staging.mkdir(mode=0o700)
    app.state.setup.staging = staging
    tls = {"tls_mode": "manual", "directory": "", "contact": "", "accept_terms": False, "expected_version": 2}
    check.assertEqual((await client.call("POST", f"{SETUP}/tls", tls))[0], 200)
    check.assertEqual((await confirm(client, 3))[0], 200)
    content = {"chain": "fixture-chain", "key": "fixture-key", "expected_version": 3, "expected_revision": 1}
    unlink = os.unlink
    cleaned = []

    def fail_first(path, *, dir_fd=None):
        cleaned.append(path)
        if path.endswith("fullchain.pem"):
            raise OSError
        return unlink(path, dir_fd=dir_fd)

    with (
        mock.patch.object(app.state.broker, "exchange", side_effect=BrokerUnavailableError, create=True),
        mock.patch("app.manager.setup.os.unlink", side_effect=fail_first),
    ):
        status, failed, _ = await client.call("POST", f"{SETUP}/certificate", content)
    check.assertEqual((status, failed["code"]), (503, "setup_uncertain"))
    check.assertTrue(any(name.endswith("privkey.pem") for name in cleaned))
    for retained in staging.iterdir():
        check.assertFalse((retained / "privkey.pem").exists())
        (retained / "fullchain.pem").unlink()
        retained.rmdir()


@setup_scenario
async def test_setup_seal_checks_completed_identity_and_observes_the_same_revision(app, client, _path):
    url, content = f"{SETUP}/seal", {"expected_version": 2, "expected_revision": 1}
    calls = []
    ownership = app.state.broker.ownership
    sealed = False

    def observe_seal():
        reply = ownership()
        return BrokerReply(reply.status, None, reply.result | {"setup": "sealed" if sealed else "open"}, None)

    def exchange(operation, params, key):
        nonlocal sealed
        check.assertEqual((operation, params), (Operation.SETUP_SEAL, {"expected_revision": 1}))
        calls.append(key)
        if len(calls) == 1:
            return BrokerReply(Status.REJECTED, None, None, Code.VALIDATION_FAILED, "after_observe", "not ready")
        sealed = True
        return BrokerReply(Status.SUCCEEDED, None, {"setup": "sealed"}, None)

    app.state.broker.exchange = exchange
    app.state.broker.ownership = observe_seal
    check.assertEqual((await client.call("POST", url, content))[0], 409)
    check.assertEqual(calls, [])
    check.assertEqual((await confirm(client, 2))[0], 200)
    check.assertEqual((await client.call("POST", url, content | {"expected_revision": 2}))[0], 409)
    check.assertEqual((await client.call("POST", url, content | {"expected_revision": True}))[0], 422)
    check.assertEqual((await Client(app).call("POST", url, content))[0], 401)
    check.assertEqual((await client.call("POST", url, content, headers={"x-csrf-token": None}))[0], 403)
    check.assertEqual((await client.call("POST", url, content))[0], 409)
    for _ in range(2):
        check.assertEqual((await client.call("POST", url, content))[:2], (200, {"revision": 1, "setup": "sealed"}))
    check.assertEqual(len(set(calls)), 1)
    page = await wizard(app, client)
    check.assertIn("Setup finished", page)
    check.assertNotIn('data-form="setup-certificate"', page)
    check.assertNotIn('data-form="setup-seal"', page)


@setup_scenario
async def test_interrupted_setup_is_offered_for_completion_until_the_domain_is_enabled(app, client, path):
    with mock.patch.object(app.state.management, "set_domain_enabled", side_effect=RuntimeError("stop")):
        check.assertEqual(await failed_confirm(app, 2), "stop")
    check.assertIn("Complete the setup", await wizard(app, client))
    check.assertEqual((await confirm(client, 2))[0], 200)
    check.assertNotIn("Complete the setup", await wizard(app, client))
    check.assertEqual(rows(path, "SELECT password_hash FROM setup_draft"), [(None,)])
    tls = {"tls_mode": "manual", "directory": "", "contact": "", "accept_terms": False, "expected_version": 2}
    check.assertEqual((await client.call("POST", f"{SETUP}/tls", tls))[0], 200)
    page = await wizard(app, client)
    check.assertIn("Review and apply the changed values", page)
    check.assertNotIn("Complete the setup", page)
    # A full installation is named after the install, and the setup can be completed later.
    full = ManagementError("capacity_limit")
    with mock.patch.object(app.state.management, "set_domain_enabled", side_effect=full):
        app.state.store.connection.execute("UPDATE domains SET enabled = 0")
        status, body = await confirm(client, 3)
    check.assertEqual((status, body["code"]), (409, "setup_capacity"))
    check.assertIn("Complete the setup", await wizard(app, client))
    check.assertEqual((await confirm(client, 3))[0], 200)


@setup_scenario
async def test_abuse_target_of_another_tenant_is_refused_before_the_install(_app, client, _path):
    await seeded(client)
    status, body = await identity(client, 2, abuse_target=TOO_OBVIOUS)
    check.assertEqual((status, body["field"]), (422, "abuse_target"))


@setup_scenario
async def test_corrected_abuse_target_changes_the_alias_of_the_setup(app, client, path):
    check.assertEqual((await confirm(client, 2))[0], 200)
    tenant_id = rows(path, "SELECT tenant_id FROM domains")[0][0]
    domain_id = rows(path, "SELECT id FROM domains")[0][0]
    management = app.state.management.acting(SYSTEM, all_tenants=True)
    revision = management.tenant(tenant_id)["revision"]
    made = management.create_mailbox(tenant_id, domain_id, "team", 0, (revision, "a" * 32))
    await management.set_mailbox_password(tenant_id, made["resource_id"], MAILBOX_PASSWORD, revision + 1, "b" * 32)
    team = f"team@{IDENTITY['mail_domain']}"
    check.assertEqual((await identity(client, 2, abuse_target=team, password=""))[0], 200)
    check.assertEqual((await confirm(client, 3))[0], 200)
    check.assertEqual(rows(path, "SELECT target FROM alias_targets"), [(team,)])


@setup_scenario
async def test_foreign_postmaster_alias_and_abuse_alias_are_refused_at_the_identity_step(app, client, path):
    check.assertEqual((await confirm(client, 2))[0], 200)
    tenant_id = rows(path, "SELECT tenant_id FROM domains")[0][0]
    management = app.state.management.acting(SYSTEM, all_tenants=True)
    revision = management.tenant(tenant_id)["revision"]
    management.create_domain(tenant_id, DOMAIN_B, revision, "c" * 32)
    second = app.state.store.acting(SYSTEM).domain_owner(DOMAIN_B)["id"]
    target = [f"postmaster@{IDENTITY['mail_domain']}"]
    management.create_alias(tenant_id, second, "postmaster", target, (revision + 1, "d" * 32))
    status, body = await identity(client, 2, mail_domain=DOMAIN_B)
    check.assertEqual((status, body["field"]), (422, "mail_domain"))
    check.assertIn("Delete", body["detail"])


@setup_scenario
async def test_taken_tenant_name_with_other_domains_is_refused_before_the_install(app, client, _path):
    management = app.state.management.acting(SYSTEM, all_tenants=True)
    tenant = await management.create_tenant(IDENTITY["mail_domain"], "e" * 32)
    management.create_domain(tenant["id"], DOMAIN_B, 0, "f" * 32)
    status, body = await confirm(client, 2)
    check.assertEqual((status, body["code"]), (422, "invalid"))
    check.assertEqual(app.state.broker.revision, 0)


@setup_scenario
async def test_corrected_mail_domain_keeps_the_tenant_and_disables_the_earlier_domain(app, client, path):
    check.assertEqual((await confirm(client, 2))[0], 200)
    status, body = await identity(client, 2, mail_domain=DOMAIN_B, password="")
    check.assertEqual((status, body["field"]), (422, "password"))
    check.assertEqual((await identity(client, 2, mail_domain=DOMAIN_B))[0], 200)
    check.assertEqual((await confirm(client, 3))[0], 200)
    check.assertEqual(rows(path, "SELECT count(*) FROM tenants"), [(1,)])
    found = rows(path, "SELECT name, enabled FROM domains ORDER BY name")
    check.assertEqual(found, [(IDENTITY["mail_domain"], 0), (DOMAIN_B, 1)])
    page = await wizard(app, client)
    check.assertIn(IDENTITY["mail_domain"] + "</a>", page)
    # Enabled again by the administrator, it survives a later certificate-only correction.
    tenant_id = rows(path, "SELECT id FROM tenants")[0][0]
    earlier = app.state.store.acting(SYSTEM).domain_owner(IDENTITY["mail_domain"])["id"]
    management = app.state.management.acting(SYSTEM, all_tenants=True)
    management.set_domain_enabled(tenant_id, earlier, True, management.tenant(tenant_id)["revision"], "9" * 32)
    tls = {"tls_mode": "manual", "directory": "", "contact": "", "accept_terms": False, "expected_version": 3}
    check.assertEqual((await client.call("POST", f"{SETUP}/tls", tls))[0], 200)
    check.assertEqual((await confirm(client, 4))[0], 200)
    check.assertEqual(rows(path, "SELECT count(*) FROM domains WHERE enabled = 1"), [(2,)])


@setup_scenario
async def test_newer_installation_is_named_and_never_replaced_silently(app, client, _path):
    broker = app.state.broker
    broker.lose_install = True
    check.assertEqual((await confirm(client, 2))[0], 503)
    broker.revision, broker.identity = 2, {**broker.identity, "host_name": "other.jfm-fixture.de"}
    status, body = await confirm(client, 2)
    check.assertEqual((status, body["code"]), (409, "stale_revision"))
    check.assertIn("other.jfm-fixture.de", body["detail"])
    check.assertEqual(broker.revision, 2)


@setup_scenario
async def test_lost_draft_is_announced_and_a_hung_broker_does_not_hold_the_page(app, client, _path):
    broker = app.state.broker
    broker.revision, broker.identity = (
        1,
        {name: IDENTITY[name] for name in ("host_name", "mail_domain")} | {"tls_mode": "manual"},
    )
    app.state.store.connection.execute("DELETE FROM setup_draft")
    check.assertIn("entered again", await wizard(app, client))
    check.assertEqual((await identity(client, 0))[0], 200)
    check.assertIn("/wizard?step=tls", await wizard(app, client))
    app.state.store.connection.execute("DELETE FROM setup_draft")
    release = threading.Event()
    with mock.patch.object(broker, "ownership", side_effect=lambda: release.wait(30)):
        started = time.monotonic()
        await wizard(app, client)
        release.set()
    check.assertLess(time.monotonic() - started, 5)


@scenario
async def test_canonical_send_limits_refuse_untrusted_fields_and_shared_owner_sibling(path):
    async with running(path) as app:
        client = await signed_in(app)
        own, domain, mailbox = await seeded(client, "a")
        foreign, _, _ = await seeded(client, "b")
        _, sibling, _ = await client.call("POST", f"{own}/domains", change(2, "sibling", name="sibling.example.test"))
        base = f"/api/v1/domains/{domain}"
        url = f"{base}/mailboxes/{mailbox}/send-limits"
        check.assertEqual((await Client(app).call("POST", url, change(3, "unsigned", per_hour=1, per_day=1)))[0], 401)
        status, _, _ = await client.call(
            "POST", url, change(3, "csrf", per_hour=1, per_day=1), headers={"x-csrf-token": None}
        )
        check.assertEqual(status, 403)
        for field in ("tenant_id", "domain_id", "_domain_binding"):
            body = change(3, "forged", per_hour=1, per_day=1) | {field: "forged"}
            check.assertEqual((await client.call("POST", url, body))[0], 422)
        for body in (change(3, "missing", per_hour=None), change(3, "missing", per_day=None)):
            check.assertEqual((await client.call("POST", url, body))[0], 422)
        for value in (0, 100_001, "5", True, 1.5):
            status, _, _ = await client.call("POST", url, change(3, "bad", per_hour=value, per_day=None))
            check.assertEqual(status, 422, value)
        status, answer, _ = await client.call(
            "POST", f"{foreign}/mailboxes/{mailbox}/send-limits", change(2, "x", per_hour=1, per_day=1)
        )
        check.assertEqual((status, answer["code"]), (404, "not_found"))
        queries = [
            "SELECT * FROM mailboxes ORDER BY id",
            "SELECT * FROM tenants ORDER BY id",
            "SELECT * FROM operations ORDER BY id",
            "SELECT * FROM outbox_jobs ORDER BY id",
            "SELECT * FROM audit WHERE result = 'accepted' ORDER BY seq",
        ]
        before = [rows(path, query) for query in queries]
        wrong = f"/api/v1/domains/{sibling['resource_id']}/mailboxes/{mailbox}/send-limits"
        check.assertEqual((await client.call("POST", wrong, change(3, "foreign", per_hour=1, per_day=1)))[0], 404)
        check.assertEqual([rows(path, query) for query in queries], before)


@scenario
async def test_send_limits_are_validated_audited_and_projected_with_a_fresh_counter_name(path):
    async with running(path) as app:
        client = await signed_in(app)
        own, domain, mailbox = await seeded(client, "a")
        await client.call("POST", f"{own}/domains", change(2, "sibling", name="sibling.example.test"))
        base = f"/api/v1/domains/{domain}"
        url = f"{base}/mailboxes/{mailbox}/send-limits"
        store, limits = app.state.store, []
        # A new number names a new counter; the same number, explicit or default, keeps the name.
        for revision, hour, day in ((3, 50, None), (4, 50, 500), (5, None, 500), (6, 50, 500)):
            body = change(revision, f"l{revision}", per_hour=hour, per_day=day)
            status, result, _ = await client.call("POST", url, body)
            check.assertEqual(status, 200, result)
            check.assertEqual((await client.call("POST", url, body))[:2], (200, result))
            operation = result["operation"]["operation_id"]
            check.assertEqual(
                (await client.call("GET", f"{base}/operations/{operation}"))[:2], (200, result["operation"])
            )
            found = store.connection.execute(
                "SELECT send_hour_since, send_day_since FROM mailboxes WHERE id = ?", (mailbox,)
            ).fetchone()
            limits.append(tuple(found))
        check.assertEqual(limits, [(4, 0), (4, 0), (6, 0), (7, 0)])
        check.assertEqual((await client.call("POST", url, body | {"per_hour": 1}))[0], 409)
        _, listed, _ = await client.call("GET", f"{own}/mailboxes")
        check.assertEqual(listed["items"][0]["send_limits"], {"per_hour": 50, "per_day": 500})
        changes = [
            row[0]
            for row in store.connection.execute(
                "SELECT change FROM audit WHERE kind = 'mailbox.set_send_limits' AND result = 'accepted' ORDER BY seq"
            )
        ]
        check.assertEqual(changes[0], "per hour default -> 50, per day default -> default")
        state = store.acting(SYSTEM).state()
        kumo = json.loads(render("kumomta", state).data)
        # A mailbox without a password signs in nowhere, so it needs no row yet.
        check.assertEqual(kumo["send_limits"], [])
        address = listed["items"][0]["address"]
        signed = replace(state, mailboxes=(("t" * 8, mailbox, address, "{ARGON2ID}" + "a" * 40, 0),), occupied=None)
        signed = replace(signed, namespace_domains=None, domains=(("t" * 8, "d", address.partition("@")[2]),))
        kumo = json.loads(render("kumomta", signed).data)
        expected = {"mailbox": address, "hour": 50, "hour_since": 7, "day": 500, "day_since": 0}
        check.assertEqual(kumo["send_limits"], [expected])
        with closing(sqlite3.connect(":memory:")) as database:
            database.deserialize(builder.build("kumomta", kumo))
            row = database.execute("SELECT * FROM send_limits").fetchone()
            check.assertEqual(row, (address, 50, 7, 500, 0))
        legacy = f"{own}/mailboxes/{mailbox}/send-limits"
        kept = change(7, "legacy", per_hour=50, per_day=500)
        status, result, _ = await client.call("POST", legacy, kept)
        check.assertEqual(status, 200, result)
        check.assertEqual((await client.call("POST", legacy, kept))[:2], (200, result))
