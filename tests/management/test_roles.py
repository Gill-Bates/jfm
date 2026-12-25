#!/usr/bin/env python3
#
# tests/management/test_roles.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Roles, tenant scope, user management and the audit log."""

import asyncio
import re
import secrets
import sqlite3
from dataclasses import replace
from http import HTTPStatus
from unittest import mock

import pytest
from fastapi.routing import iter_route_contexts

from app.broker.errors import Code, Reason
from app.broker.protocol import Status
from app.manager import audit, dkim
from app.manager.access import SYSTEM, Actor, Declaration, Need, RefusalError, Role, allows
from app.manager.broker import BrokerReply
from app.manager.management import ManagementError
from app.manager.store import (
    AliasTargetsCommand,
    DomainCommand,
    EnabledCommand,
    MailboxSendLimitsCommand,
    NotFoundError,
)
from tests.management.test_auth import OTHER, PASSWORD, Client, check, rows, running, scenario
from tests.management.test_gui import fetch
from tests.management.test_management_api import (
    BASE,
    MAILBOX_PASSWORD,
    DkimBroker,
    change,
    new_tenant,
    seeded,
    signed_in,
)

USERS = "/api/v1/users"
NEW = secrets.token_urlsafe(24)


async def added(admin, name, role, tenants=None):
    """A user who has set the own password, signed in."""
    body = {
        "name": name,
        "password": OTHER,
        "role": role,
        "all_tenants": tenants is None,
        "tenant_ids": tenants or [],
        "current_password": PASSWORD,
    }
    status, created, _ = await admin.call("POST", USERS, body)
    check.assertEqual(status, 201, created)
    client = Client(admin.app)
    check.assertEqual((await client.login(name, OTHER))[0], 200)
    status, _, _ = await client.call("POST", "/api/v1/auth/password", {"current_password": OTHER, "new_password": NEW})
    check.assertEqual(status, 200)
    return client, created["id"]


async def listed(admin, user_id):
    _, found, _ = await admin.call("GET", USERS)
    return next(user for user in found["items"] if user["id"] == user_id)


def tenant_of(path):
    return path.rpartition("/")[2]


@scenario
async def test_every_route_declares_a_permission(path):
    async with running(path) as app:
        undeclared = [
            route.path
            for route in iter_route_contexts(app.router.routes)
            if not isinstance(getattr(route.endpoint, "access", None), Declaration)
        ]
        # Added by the test helper to prove the refusal below.
        check.assertEqual(undeclared, ["/api/v1/added-later"])
        # A route that changes something needs more than reading; signing in and claiming start without a session.
        weak = {
            route.path
            for route in iter_route_contexts(app.router.routes)
            if route.methods - {"GET", "HEAD"}
            and (declared := getattr(route.endpoint, "access", None))
            and declared.need in (Need.PUBLIC, Need.READ)
        }
        check.assertEqual(weak, {"/api/v1/auth/login", "/api/v1/auth/claim"})
        admin = await signed_in(app)
        check.assertEqual((await admin.call("POST", "/api/v1/added-later"))[0], 404)


@scenario
async def test_roles_and_tenant_scope(path):
    async with running(path) as app:
        admin = await signed_in(app)
        own, domain, own_mailbox = await seeded(admin, "a")
        foreign, other_domain, other_mailbox = await seeded(admin, "b")
        operator, _ = await added(admin, "operator", "operator", [tenant_of(own)])
        reader, _ = await added(admin, "reader", "reader", [tenant_of(own)])
        limited, _ = await added(admin, "limited", "administrator", [tenant_of(own)])

        for client in (operator, reader, limited):
            _, tenants, _ = await client.call("GET", BASE)
            check.assertEqual([item["id"] for item in tenants["items"]], [tenant_of(own)])
            check.assertEqual((await client.call("GET", f"{own}/mailboxes"))[0], 200)
            unknown = await client.call("GET", f"{BASE}/{'0' * 32}/mailboxes")
            hidden = await client.call("GET", f"{foreign}/mailboxes")
            check.assertEqual(hidden[:2], unknown[:2])
            check.assertEqual(hidden[0], 404)
            for method, route in (("GET", USERS), ("GET", "/api/v1/settings"), ("POST", BASE)):
                body = {"name": "x", "idempotency_key": "x"} if route == BASE and method == "POST" else None
                check.assertEqual((await client.call(method, route, body))[0], 403, route)

        body = change(2, "o", domain_id=domain, local_part="info", quota_bytes=0)
        check.assertEqual((await reader.call("POST", f"{own}/mailboxes", body))[0], 403)
        check.assertEqual((await operator.call("POST", f"{own}/mailboxes", body))[0], 201)
        reception = change(3, "receive", receive_no_mail=True)
        check.assertEqual((await reader.call("POST", f"{own}/mailboxes/{own_mailbox}/reception", reception))[0], 403)
        check.assertEqual((await operator.call("POST", f"{own}/mailboxes/{own_mailbox}/reception", reception))[0], 200)
        clear = change(4, "clear", mailbox_id=None)
        check.assertEqual((await reader.call("POST", f"{own}/domains/{domain}/catchall", clear))[0], 403)
        check.assertEqual((await limited.call("POST", f"{own}/domains/{domain}/catchall", clear))[0], 200)
        # A foreign object under the own tenant and a foreign tenant answer like unknown ones.
        for route in (
            f"{own}/mailboxes/{other_mailbox}/enabled",
            f"{foreign}/mailboxes/{other_mailbox}/enabled",
            f"{foreign}/domains/{other_domain}/enabled",
        ):
            status, answer, _ = await operator.call("POST", route, change(5, f"k{len(route)}", enabled=False))
            check.assertEqual((status, answer["code"]), (404, "not_found"), route)
        check.assertEqual((await operator.call("GET", "/api/v1/audit"))[0], 403)
        _, seen, _ = await limited.call("GET", "/api/v1/audit")
        check.assertEqual({item["tenant_id"] for item in seen["items"]}, {tenant_of(own)})
        check.assertIn(
            ("mailbox.create", "info@a.example.test", "operator"),
            [(item["kind"], item["object"], item["actor"]) for item in seen["items"]],
        )
        _, metadata, _ = await reader.call("GET", f"{own}/mailboxes")
        check.assertTrue(all(item["allowed_actions"] == [] for item in metadata["items"]))
        connection = app.state.store.connection
        connection.execute(
            "DELETE FROM admin_tenants WHERE tenant_id = ? AND admin_id IN"
            " (SELECT id FROM admins WHERE name = 'operator')",
            (tenant_of(own),),
        )
        status, answer, _ = await operator.call("POST", f"{own}/mailboxes/{own_mailbox}/reception", reception)
        check.assertEqual((status, answer["code"]), (404, "not_found"))


@scenario
async def test_user_changes_end_sessions_and_keep_one_administrator(path):
    async with running(path) as app:
        admin = await signed_in(app)
        client, user_id = await added(admin, "second", "administrator")
        first = next(user for user in (await admin.call("GET", USERS))[1]["items"] if user["name"] == "admin")
        demote = {"role": "operator", "all_tenants": True, "current_password": PASSWORD}

        wrong = demote | {"current_password": OTHER, "revision": (await listed(admin, user_id))["revision"]}
        check.assertEqual((await admin.call("POST", f"{USERS}/{user_id}", wrong))[0], 401)
        body = demote | {"revision": (await listed(admin, user_id))["revision"]}
        check.assertEqual((await admin.call("POST", f"{USERS}/{user_id}", body))[0], 204)
        check.assertEqual((await client.call("GET", "/api/v1/auth/session"))[0], 401)
        check.assertEqual((await admin.call("POST", f"{USERS}/{user_id}", body))[1]["code"], "stale_revision")

        for suffix, extra in (
            ("", {"role": "reader", "all_tenants": True}),
            ("", {"role": "administrator", "all_tenants": False}),
            ("/enabled", {"enabled": False}),
        ):
            refused = {"current_password": PASSWORD, "revision": first["revision"], **extra}
            status, answer, _ = await admin.call("POST", f"{USERS}/{first['id']}{suffix}", refused)
            check.assertEqual((status, answer["code"]), (409, "last_administrator"), extra)

        own = {"current_password": PASSWORD, "revision": first["revision"]}
        check.assertEqual((await admin.call("POST", f"{USERS}/{first['id']}/delete", own))[0], 422)
        check.assertEqual((await client.login("second", NEW))[0], 200)
        disable = {
            "enabled": False,
            "current_password": PASSWORD,
            "revision": (await listed(admin, user_id))["revision"],
        }
        check.assertEqual((await admin.call("POST", f"{USERS}/{user_id}/enabled", disable))[0], 204)
        check.assertEqual((await client.call("GET", "/api/v1/auth/session"))[0], 401)
        check.assertEqual((await client.login("second", NEW))[0], 401)


@scenario
async def test_a_first_password_has_to_be_changed(path):
    async with running(path) as app:
        admin = await signed_in(app)
        body = {
            "name": "fresh",
            "password": OTHER,
            "role": "administrator",
            "all_tenants": True,
            "current_password": PASSWORD,
        }
        check.assertEqual((await admin.call("POST", USERS, body))[0], 201)
        client = Client(app)
        await client.login("fresh", OTHER)
        check.assertEqual((await client.call("GET", BASE))[0], 403)
        same = {"current_password": OTHER, "new_password": OTHER}
        check.assertEqual((await client.call("POST", "/api/v1/auth/password", same))[0], 422)
        changed = {"current_password": OTHER, "new_password": NEW}
        check.assertEqual((await client.call("POST", "/api/v1/auth/password", changed))[0], 200)
        check.assertEqual((await client.call("GET", BASE))[0], 200)


@scenario
async def test_the_change_is_authorised_in_its_own_transaction(path):
    async with running(path) as app:
        admin = await signed_in(app)
        own, _, _ = await seeded(admin)
        _, user_id = await added(admin, "operator", "operator", [tenant_of(own)])
        live = "SELECT id FROM sessions WHERE admin_id = ? AND revoked_at IS NULL"
        session = app.state.store.connection.execute(live, (user_id,)).fetchone()[0]
        actor = Actor("operator", "", user_id, session, app.state.clock)
        store = app.state.store.acting(actor)
        command = DomainCommand(tenant_of(own), "d" * 32, "late.example.test", 2, "late")
        for statement, status in (
            ("UPDATE admins SET role = 'reader' WHERE id = ?", 403),
            ("DELETE FROM sessions WHERE admin_id = ?", 401),
        ):
            app.state.store.connection.execute(statement, (user_id,))
            with pytest.raises(RefusalError) as refused:
                store.add_domain(command)
            check.assertEqual(refused.value.status, status)
        check.assertEqual(rows(path, "SELECT count(*) FROM domains WHERE name = 'late.example.test'"), [(0,)])


@scenario
async def test_the_audit_log_holds_no_secret_and_pools_are_bounded(path):
    async with running(path) as app:
        admin = await signed_in(app)
        stranger = Client(app, peer="198.51.100.7")
        await stranger.login(PASSWORD.lower()[:40], OTHER)
        await stranger.login("admin", OTHER)
        await admin.call("POST", "/api/v1/auth/logout")
        found = rows(path, "SELECT kind, actor, client, result, pool FROM audit ORDER BY seq")
        check.assertIn(("auth.claim", "admin", "192.0.2.10", "accepted", "change"), found)
        check.assertIn(("auth.login", "", "198.51.100.7", "refused", "sign_in"), found)
        check.assertIn(("auth.login", "admin", "198.51.100.7", "refused", "sign_in"), found)
        check.assertIn(("auth.logout", "admin", "192.0.2.10", "accepted", "session"), found)
        dump = str(rows(path, "SELECT * FROM audit"))
        for secret in (PASSWORD, OTHER, admin.csrf):
            check.assertNotIn(secret.lower(), dump.lower())

        store = app.state.store.acting(SYSTEM)
        entry = audit.Entry("auth.login", result="refused", pool="sign_in")
        with pytest.MonkeyPatch.context() as patched, store.transaction() as connection:
            patched.setitem(audit.POOLS, "sign_in", (audit.DAY, 3))
            for _ in range(5):
                audit.record(connection, replace(store.actor, clock=app.state.clock), entry)
        counts = dict(rows(path, "SELECT pool, count(*) FROM audit GROUP BY pool"))
        check.assertEqual(counts["sign_in"], 3)
        check.assertEqual(counts["change"], sum(1 for row in found if row[4] == "change"))
        check.assertEqual([row[0] for row in found if row[4] == "session"], ["auth.login", "auth.logout"])


def test_only_a_whole_installation_administrator_has_installation_rights():
    granted = [(role, scope) for role in Role for scope in (True, False) if allows(role, scope, Need.INSTALL)]
    check.assertEqual(granted, [(Role.ADMINISTRATOR, True)])


@scenario
async def test_nothing_about_a_foreign_tenant_is_told(path):
    async with running(path) as app:
        admin = await signed_in(app)
        own, domain, _ = await seeded(admin, "a")
        await seeded(admin, "b")
        operator, _ = await added(admin, "operator", "operator", [tenant_of(own)])

        status, answer, _ = await operator.call("POST", f"{own}/domains", change(2, "x", name="b.example.test"))
        check.assertEqual((status, answer["detail"]), (409, "This domain cannot be added here."))
        replies = []
        for key, target in (("y", "user@b.example.test"), ("z", "none@b.example.test")):
            body = change(2, key, domain_id=domain, local_part="info", targets=[target])
            status, answer, _ = await operator.call("POST", f"{own}/aliases", body)
            replies.append((status, answer["code"], answer["detail"].replace(target, "?")))
        check.assertEqual(replies[0], replies[1])
        with pytest.MonkeyPatch.context() as patched:
            patched.setattr("app.broker.projections.MAX_TOTAL_TARGETS", 0)
            body = change(2, "c", domain_id=domain, local_part="more", quota_bytes=0)
            status, answer, _ = await operator.call("POST", f"{own}/mailboxes", body)
        check.assertEqual((status, answer["code"]), (409, "capacity_limit"))
        check.assertNotRegex(answer["detail"], r"\d")


@scenario
async def test_the_dashboard_and_operations_keep_to_the_scope(path):
    async with running(path) as app:
        admin = await signed_in(app)
        own, _, _ = await seeded(admin)
        limited, _ = await added(admin, "limited", "administrator", [tenant_of(own)])
        size = {"attachment_mb": 20, "expected_revision": 0, "idempotency_key": "size"}
        status, _, _ = await admin.call("POST", "/api/v1/settings/mail-size", size)
        check.assertEqual(status, 200)
        setting = rows(path, "SELECT id FROM operations WHERE tenant_id IS NULL")[0][0]
        check.assertEqual((await limited.call("GET", f"{own}/operations/{setting}"))[0], 404)
        for client, shown in ((admin, True), (limited, False)):
            status, _, body = await fetch(app, "/dashboard", cookie=client.cookie)
            check.assertEqual(status, 200)
            for text in (b'id="setup-title"', b'id="certificate-title"', b'href="/wizard"'):
                check.assertEqual(text in body, shown, text)
            check.assertIn(b'id="engines-title"', body)


@scenario
async def test_a_broker_change_is_recorded_before_the_call(path):
    broker = DkimBroker()
    async with running(path, broker) as app:
        admin = await signed_in(app)
        own, domain, _ = await seeded(admin)
        keys = f"{own}/domains/{domain}/dkim"
        check.assertEqual((await admin.call("POST", keys, {"selector": "one", "idempotency_key": "one"}))[0], 201)
        broker.dkim_down = True
        await admin.call("POST", keys, {"selector": "two", "idempotency_key": "two"})
        found = rows(path, "SELECT object, result FROM audit WHERE kind = 'dkim.create' ORDER BY seq")
        check.assertEqual(
            found, [("one._domainkey.a.example.test", "accepted"), ("two._domainkey.a.example.test", "started")]
        )
        app.state.store.connection.execute(
            "CREATE TEMP TRIGGER full BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT, 'full'); END"
        )
        with mock.patch.object(broker, "generate_dkim") as called, pytest.raises(sqlite3.IntegrityError):
            await admin.call("POST", keys, {"selector": "three", "idempotency_key": "three"})
        called.assert_not_called()


@scenario
async def test_canonical_dkim_uses_current_shared_owner_grants_before_any_broker_call(path):
    broker = DkimBroker()
    async with running(path, broker) as app:
        admin = await signed_in(app)
        own, domain, _ = await seeded(admin)
        _, sibling, _ = await admin.call("POST", f"{own}/domains", change(2, "sibling", name="b.example.test"))
        foreign_owner, foreign, _ = await seeded(admin, "c")
        operator, user_id = await added(admin, "dkim-operator", "operator", [tenant_of(own)])
        reader, _ = await added(admin, "dkim-reader", "reader", [tenant_of(own)])
        outsider, _ = await added(admin, "dkim-outsider", "operator", [tenant_of(foreign_owner)])
        url = f"/api/v1/domains/{domain}/dkim"
        body = {"selector": "one", "idempotency_key": "one"}
        check.assertEqual((await reader.call("GET", url))[1]["allowed_actions"], [])
        with (
            mock.patch.object(broker, "observe_dkim", wraps=broker.observe_dkim) as observed,
            mock.patch.object(broker, "generate_dkim", wraps=broker.generate_dkim) as generated,
            mock.patch.object(broker, "retire_dkim", wraps=broker.retire_dkim) as retired,
        ):
            for suffix, fields in (("", body), ("/one/retire", {"idempotency_key": "r"})):
                check.assertEqual((await reader.call("POST", url + suffix, fields))[0], 403)
            for client, source in (
                (operator, foreign),
                (outsider, domain),
                (operator, "unknown"),
                (operator, "invalid!"),
            ):
                target = f"/api/v1/domains/{source}/dkim"
                check.assertEqual((await client.call("GET", target))[0], 404)
                check.assertEqual((await client.call("POST", target, body))[0], 404)
                check.assertEqual((await client.call("POST", target + "/one/retire", {"idempotency_key": "r"}))[0], 404)
            observed.assert_not_called()
            generated.assert_not_called()
            retired.assert_not_called()
        for source in (domain, sibling["resource_id"]):
            check.assertEqual((await operator.call("POST", f"/api/v1/domains/{source}/dkim", body))[0], 201)
        check.assertEqual({name for name, _ in broker.keys}, {"a.example.test", "b.example.test"})
        app.state.store.connection.execute("DELETE FROM admin_tenants WHERE admin_id = ?", (user_id,))
        with (
            mock.patch.object(broker, "observe_dkim") as observed,
            mock.patch.object(broker, "generate_dkim") as generated,
        ):
            check.assertEqual((await operator.call("GET", url))[0], 404)
            check.assertEqual((await operator.call("POST", url, body))[0], 404)
            observed.assert_not_called()
            generated.assert_not_called()


@scenario
async def test_canonical_dkim_rechecks_source_and_authority_at_catalogue_and_after_broker_waits(path):
    broker = DkimBroker()
    async with running(path, broker) as app:
        admin = await signed_in(app)
        own, domain, _ = await seeded(admin)
        _, user_id = await added(admin, "dkim-race", "operator", [tenant_of(own)])
        db = app.state.store.connection
        session = db.execute(
            "SELECT id FROM sessions WHERE admin_id = ? AND revoked_at IS NULL", (user_id,)
        ).fetchone()[0]
        actor = Actor("dkim-race", "", user_id, session, app.state.clock)
        management = app.state.management.acting(actor, all_tenants=False)
        catalogue = type(management).broker_change
        mutations = (
            ("DELETE FROM admin_tenants WHERE admin_id = ?", (user_id,), 404),
            ("UPDATE admins SET role = 'reader' WHERE id = ?", (user_id,), 403),
            ("UPDATE sessions SET revoked_at = ? WHERE id = ?", (app.state.now, session), 401),
            ("UPDATE domains SET name = 'changed.example.test' WHERE id = ?", (domain,), 404),
        )
        for phase in ("catalogue", "generate", "observe"):
            for index, (statement, parameters, expected) in enumerate(mutations):
                db.execute("INSERT OR IGNORE INTO admin_tenants VALUES (?, ?)", (user_id, tenant_of(own)))
                db.execute("UPDATE admins SET role = 'operator' WHERE id = ?", (user_id,))
                db.execute("UPDATE sessions SET revoked_at = NULL WHERE id = ?", (session,))
                db.execute("UPDATE domains SET name = 'a.example.test' WHERE id = ?", (domain,))
                before = rows(path, "SELECT count(*) FROM audit WHERE kind = 'dkim.create'")
                key = f"{phase}-{index}"

                def started(bound, *args, phase=phase, statement=statement, parameters=parameters, **kwargs):
                    if phase == "catalogue":
                        db.execute(statement, parameters)
                    return catalogue(bound, *args, **kwargs)

                generate, observe = broker.generate_dkim, broker.observe_dkim

                def generated(*args, generate=generate, phase=phase, statement=statement, parameters=parameters):
                    reply = generate(*args)
                    if phase == "generate":
                        db.execute(statement, parameters)
                    return reply

                def observed(*args, observe=observe, phase=phase, statement=statement, parameters=parameters):
                    reply = observe(*args)
                    if phase == "observe":
                        db.execute(statement, parameters)
                    return reply

                with (
                    mock.patch("app.manager.management.Management.broker_change", autospec=True, side_effect=started),
                    mock.patch.object(broker, "generate_dkim", side_effect=generated) as made,
                    mock.patch.object(broker, "observe_dkim", side_effect=observed) as seen,
                ):
                    exception = RefusalError if phase == "catalogue" and expected in (401, 403) else ManagementError
                    with pytest.raises(exception) as denied:
                        await asyncio.to_thread(
                            dkim.change_domain_key, management, broker, domain, (key, key), "dkim.create"
                        )
                    check.assertEqual(denied.value.status, expected if phase == "catalogue" else 503)
                    if phase == "catalogue":
                        made.assert_not_called()
                        seen.assert_not_called()
                        check.assertEqual(rows(path, "SELECT count(*) FROM audit WHERE kind = 'dkim.create'"), before)
                    else:
                        made.assert_called_once()
                        if phase == "generate":
                            seen.assert_not_called()
                        check.assertEqual(
                            rows(path, "SELECT result FROM audit WHERE kind = 'dkim.create' ORDER BY seq DESC LIMIT 1"),
                            [("started",)],
                        )
                        check.assertIn(("a.example.test", key), broker.keys)
                        check.assertNotIn(("changed.example.test", key), broker.keys)


@scenario
async def test_canonical_dkim_read_rechecks_revocation_after_observation(path):
    broker = DkimBroker()
    async with running(path, broker) as app:
        admin = await signed_in(app)
        own, domain, _ = await seeded(admin)
        reader, user_id = await added(admin, "dkim-read-race", "reader", [tenant_of(own)])
        db = app.state.store.connection
        url = f"/api/v1/domains/{domain}/dkim"
        session = db.execute(
            "SELECT id FROM sessions WHERE admin_id = ? AND revoked_at IS NULL", (user_id,)
        ).fetchone()[0]
        observe = broker.observe_dkim
        for statement, parameters, expected in (
            ("DELETE FROM admin_tenants WHERE admin_id = ?", (user_id,), 404),
            ("UPDATE sessions SET revoked_at = ? WHERE id = ?", (app.state.now, session), 401),
            ("UPDATE domains SET name = 'changed.example.test' WHERE id = ?", (domain,), 404),
        ):
            db.execute("INSERT OR IGNORE INTO admin_tenants VALUES (?, ?)", (user_id, tenant_of(own)))
            db.execute("UPDATE sessions SET revoked_at = NULL WHERE id = ?", (session,))
            db.execute("UPDATE domains SET name = 'a.example.test' WHERE id = ?", (domain,))

            def observed(*args, statement=statement, parameters=parameters):
                reply = observe(*args)
                db.execute(statement, parameters)
                return reply

            with mock.patch.object(broker, "observe_dkim", side_effect=observed):
                check.assertEqual((await reader.call("GET", url))[0], expected)


@scenario
async def test_canonical_dkim_latches_lost_authority_even_after_restoration(path):
    broker = DkimBroker()
    async with running(path, broker) as app:
        admin = await signed_in(app)
        own, domain, _ = await seeded(admin)
        _, user_id = await added(admin, "dkim-restored", "operator", [tenant_of(own)])
        db = app.state.store.connection
        session = db.execute(
            "SELECT id FROM sessions WHERE admin_id = ? AND revoked_at IS NULL", (user_id,)
        ).fetchone()[0]
        management = app.state.management.acting(
            Actor("dkim-restored", "", user_id, session, app.state.clock), all_tenants=False
        )
        source = management.dkim_source
        observe, generate = broker.observe_dkim, broker.generate_dkim
        for damaged in (False, True):
            lost = []

            def observed(*args, lost=lost):
                reply = observe(*args)
                db.execute("DELETE FROM admin_tenants WHERE admin_id = ?", (user_id,))
                lost.append(True)
                return reply

            def checked(*args, lost=lost, **kwargs):
                try:
                    return source(*args, **kwargs)
                finally:
                    if lost:
                        db.execute("INSERT OR IGNORE INTO admin_tenants VALUES (?, ?)", (user_id, tenant_of(own)))

            def generated(*args, damaged=damaged):
                if damaged:
                    return BrokerReply(
                        Status.REJECTED,
                        "unsafe-key",
                        None,
                        error_code=Code.VALIDATION_FAILED,
                        error_message=Reason.KEY_DIRECTORY_IS_UNSAFE.message,
                    )
                return generate(*args)

            with (
                mock.patch.object(management, "dkim_source", side_effect=checked),
                mock.patch.object(broker, "observe_dkim", side_effect=observed),
                mock.patch.object(broker, "generate_dkim", side_effect=generated),
                pytest.raises(ManagementError) as error,
            ):
                await asyncio.to_thread(
                    dkim.change_domain_key,
                    management,
                    broker,
                    domain,
                    (f"restored-{damaged}".lower(), f"key-{damaged}".lower()),
                    "dkim.create",
                )
            check.assertEqual((error.value.status, error.value.code), (503, "dkim_uncertain"))
            check.assertEqual(
                rows(path, "SELECT result FROM audit WHERE kind = 'dkim.create' ORDER BY seq DESC LIMIT 1"),
                [("started",)],
            )


@scenario
async def test_canonical_dkim_retirement_keeps_uncertain_audit_after_revoked_grant_or_session(path):
    broker = DkimBroker()
    async with running(path, broker) as app:
        admin = await signed_in(app)
        own, domain, _ = await seeded(admin)
        operator, user_id = await added(admin, "dkim-retire-race", "operator", [tenant_of(own)])
        url = f"/api/v1/domains/{domain}/dkim"
        body = {"selector": "one", "idempotency_key": "one"}
        check.assertEqual((await operator.call("POST", url, body))[0], 201)
        db, retire = app.state.store.connection, broker.retire_dkim
        for index, statement in enumerate(
            ("DELETE FROM admin_tenants WHERE admin_id = ?", "UPDATE sessions SET revoked_at = 1 WHERE admin_id = ?")
        ):
            db.execute("INSERT OR IGNORE INTO admin_tenants VALUES (?, ?)", (user_id, tenant_of(own)))
            db.execute("UPDATE sessions SET revoked_at = NULL WHERE admin_id = ?", (user_id,))

            def retired(*args, statement=statement):
                reply = retire(*args)
                db.execute(statement, (user_id,))
                return reply

            with mock.patch.object(broker, "retire_dkim", side_effect=retired):
                response = await operator.call("POST", url + "/one/retire", {"idempotency_key": f"retire-{index}"})
            check.assertEqual((response[0], response[1]["code"]), (503, "dkim_uncertain"))
            check.assertEqual(broker.keys["a.example.test", "one"]["state"], "retired")
            check.assertEqual(
                rows(path, "SELECT result FROM audit WHERE kind = 'dkim.retire' ORDER BY seq DESC LIMIT 1"),
                [("started",)],
            )


@scenario
async def test_an_unbound_store_refuses_changes_and_tenant_reads(path):
    async with running(path) as app:
        unbound, management = app.state.store, app.state.management
        for call in (
            lambda: unbound.create_tenant("one", "One"),
            lambda: unbound.add_domain(DomainCommand("one", "domain", "example.test", 0, "request")),
            management.list_tenants,
            lambda: management.list_mailboxes("0" * 32),
            management.cancel_public_url,
            lambda: unbound.tenants(limit=1),
            lambda: unbound.tenant("0" * 32),
            lambda: unbound.tenant_state("0" * 32),
            lambda: unbound.mailbox_page("0" * 32, limit=1),
            lambda: unbound.password_change("0" * 32, "key"),
            lambda: unbound.operation_state("0" * 32, "0" * 32),
            lambda: unbound.domain_owner("example.test"),
            unbound.open_jobs,
            unbound.state,
            lambda: unbound.lease_job(now=0, lease_seconds=30),
            unbound.pending_attempts,
            unbound.apply_problems,
        ):
            with pytest.raises(RefusalError) as refused:
                call()
            check.assertEqual(refused.value.status, 403)
        with pytest.raises(RefusalError):
            unbound.acting(Actor("someone")).state()
        replayed = "replay-key"
        await management.acting(SYSTEM, all_tenants=True).create_tenant("Kept", replayed)
        with pytest.raises(RefusalError):
            await management.create_tenant("Kept", replayed)
        check.assertEqual(rows(path, "SELECT count(*) FROM tenants"), [(1,)])


@scenario
async def test_a_refusal_names_no_object_of_another_tenant(path):
    async with running(path) as app:
        admin = await signed_in(app)
        own, _, _ = await seeded(admin, "a")
        foreign, domain, mailbox = await seeded(admin, "b")
        body = change(2, "al", domain_id=domain, local_part="info", targets=["user@b.example.test"])
        _, alias, _ = await admin.call("POST", f"{foreign}/aliases", body)
        operator, _ = await added(admin, "operator", "operator", [tenant_of(own)])
        for number, route in enumerate(
            (
                f"mailboxes/{mailbox}/enabled",
                f"domains/{domain}/enabled",
                f"aliases/{alias['resource_id']}/delete",
            )
        ):
            extra = {} if route.endswith("delete") else {"enabled": False}
            status, _, _ = await operator.call("POST", f"{own}/{route}", change(2, f"r{number}", **extra))
            check.assertEqual(status, 404, route)
        found = rows(path, "SELECT object, tenant_id FROM audit WHERE pool = 'refused' AND actor = 'operator'")
        check.assertEqual(found, [("", tenant_of(own))] * 3)


@scenario
async def test_canonical_refusals_label_only_authorized_source_domain_resources(path):
    async with running(path) as app:
        admin = await signed_in(app)
        own, domain, mailbox = await seeded(admin, "a")
        status, sibling, _ = await admin.call("POST", f"{own}/domains", change(2, "sibling", name="b.example.test"))
        check.assertEqual(status, 201)
        status, sibling_box, _ = await admin.call(
            "POST",
            f"{own}/mailboxes",
            change(3, "sibling-box", domain_id=sibling["resource_id"], local_part="user", quota_bytes=0),
        )
        check.assertEqual(status, 201)
        _, foreign, _ = await seeded(admin, "c")
        reader, user_id = await added(admin, "audit-reader", "reader", [tenant_of(own)])
        operator, _ = await added(admin, "audit-operator", "operator", [tenant_of(own)])
        queries = [
            "SELECT * FROM domains ORDER BY id",
            "SELECT * FROM mailboxes ORDER BY id",
            "SELECT * FROM tenants ORDER BY id",
            "SELECT * FROM operations ORDER BY id",
            "SELECT * FROM outbox_jobs ORDER BY id",
            "SELECT * FROM audit WHERE result = 'accepted' ORDER BY seq",
        ]
        before = [rows(path, query) for query in queries]
        base = f"/api/v1/domains/{domain}"
        owner, own_box, other_box = tenant_of(own), f"{base}/mailboxes/{mailbox}", sibling_box["resource_id"]
        for client, route, expected, kind, label, scope, extra in (
            (reader, base + "/enabled", 403, "domain.set_enabled", "a.example.test", owner, {}),
            (reader, own_box + "/enabled", 403, "mailbox.set_enabled", "user@a.example.test", owner, {}),
            (reader, f"{base}/mailboxes/{other_box}/enabled", 403, "mailbox.set_enabled", "", owner, {}),
            (operator, f"{base}/mailboxes/{other_box}/enabled", 404, "mailbox.set_enabled", "", owner, {}),
            (reader, f"/api/v1/domains/{foreign}/enabled", 403, "domain.set_enabled", "", None, {}),
            (operator, f"/api/v1/domains/{foreign}/enabled", 404, "domain.set_enabled", "", None, {}),
            (reader, f"/api/v1/domains/{user_id}/enabled", 403, "domain.set_enabled", "", None, {}),
            (operator, "/api/v1/domains/invalid!/enabled", 404, "domain.set_enabled", "", None, {}),
            (operator, own_box + "/enabled", 409, "mailbox.set_enabled", "user@a.example.test", owner, {}),
            (
                admin,
                own_box + "/enabled",
                403,
                "mailbox.set_enabled",
                "user@a.example.test",
                owner,
                {"x-csrf-token": None},
            ),
        ):
            status, _, _ = await client.call("POST", route, change(0, "refused", enabled=False), headers=extra)
            check.assertEqual(status, expected, route)
            check.assertEqual(
                rows(
                    path,
                    "SELECT kind, object, tenant_id, result FROM audit"
                    " WHERE pool = 'refused' ORDER BY seq DESC LIMIT 1",
                ),
                [(kind, label, scope, "refused")],
                route,
            )
        check.assertEqual([rows(path, query) for query in queries], before)
        status, _, _ = await admin.call(
            "POST", base + "/enabled", change(4, "strict", enabled=False, tenant_id=tenant_of(own))
        )
        check.assertEqual(status, 422)
        check.assertEqual(
            rows(path, "SELECT kind, object, tenant_id FROM audit WHERE pool = 'refused' ORDER BY seq DESC LIMIT 1"),
            [("domain.set_enabled", "a.example.test", tenant_of(own))],
        )
        session = rows(
            path,
            "SELECT id FROM sessions WHERE revoked_at IS NULL AND admin_id ="
            " (SELECT id FROM admins WHERE name = 'audit-reader')",
        )[-1][0]
        actor = Actor("audit-reader", "", user_id, session, app.state.clock)
        bound = app.state.management.acting(actor, all_tenants=False)
        connection = app.state.store.connection
        connection.execute("DELETE FROM admin_tenants WHERE admin_id = ?", (user_id,))
        connection.execute("UPDATE admins SET all_tenants = 1 WHERE id = ?", (user_id,))
        cached = app.state.management.acting(actor, all_tenants=True)
        cached.record_refusal("mailbox.set_enabled", 403, mailbox, None, domain)
        check.assertEqual(
            rows(path, "SELECT object, tenant_id FROM audit WHERE pool = 'refused' ORDER BY seq DESC LIMIT 1"),
            [("user@a.example.test", tenant_of(own))],
        )
        connection.execute("UPDATE admins SET all_tenants = 0 WHERE id = ?", (user_id,))
        cached.record_refusal("mailbox.set_enabled", 403, mailbox, None, domain)
        check.assertEqual(
            rows(path, "SELECT object, tenant_id FROM audit WHERE pool = 'refused' ORDER BY seq DESC LIMIT 1"),
            [("", None)],
        )
        for statement in (
            "DELETE FROM admin_tenants WHERE admin_id = ?",
            "UPDATE sessions SET revoked_at = 1 WHERE admin_id = ?",
            "DELETE FROM sessions WHERE admin_id = ?",
        ):
            connection.execute("INSERT OR IGNORE INTO admin_tenants VALUES (?, ?)", (user_id, tenant_of(own)))
            connection.execute("UPDATE sessions SET revoked_at = NULL WHERE admin_id = ?", (user_id,))
            bound.record_refusal("mailbox.set_enabled", 403, mailbox, None, domain)
            check.assertEqual(
                rows(path, "SELECT object, tenant_id FROM audit WHERE pool = 'refused' ORDER BY seq DESC LIMIT 1"),
                [("user@a.example.test", tenant_of(own))],
            )
            connection.execute(statement, (user_id,))
            bound.record_refusal("mailbox.set_enabled", 403, mailbox, None, domain)
            check.assertEqual(
                rows(path, "SELECT object, tenant_id FROM audit WHERE pool = 'refused' ORDER BY seq DESC LIMIT 1"),
                [("", None)],
            )
        check.assertEqual((await reader.call("POST", base + "/enabled", change(4, "expired", enabled=False)))[0], 401)


@scenario
async def test_canonical_dependency_refusals_keep_checks_but_redact_sibling_role_addresses(path):
    async with running(path) as app:
        admin = await signed_in(app)
        tenant = await new_tenant(admin)
        source = await tenant.ok("domains", name="a.example.test")
        sibling = await tenant.ok("domains", name="b.example.test")
        mailbox = await tenant.mailbox(source, "user")
        for local in ("postmaster", "abuse"):
            await tenant.alias(source, local, "user@a.example.test")
            await tenant.alias(sibling, local, "user@a.example.test")
        await tenant.ok(f"domains/{source}/enabled", enabled=True)
        await tenant.ok(f"domains/{sibling}/enabled", enabled=True)
        queries = [
            "SELECT * FROM domains ORDER BY id",
            "SELECT * FROM mailboxes ORDER BY id",
            "SELECT * FROM tenants ORDER BY id",
            "SELECT * FROM operations ORDER BY id",
            "SELECT * FROM outbox_jobs ORDER BY id",
            "SELECT * FROM audit WHERE result = 'accepted' ORDER BY seq",
        ]
        before = [rows(path, query) for query in queries]
        revision = (await admin.call("GET", f"/api/v1/domains/{source}"))[1]["revision"]
        for suffix, fields, label in (
            (f"mailboxes/{mailbox}/enabled", {"enabled": False}, "user@a.example.test"),
            (f"mailboxes/{mailbox}/reception", {"receive_no_mail": True}, "user@a.example.test"),
            ("enabled", {"enabled": False}, "a.example.test"),
        ):
            status, answer, _ = await admin.call(
                "POST", f"/api/v1/domains/{source}/{suffix}", change(revision, suffix.replace("/", "-"), **fields)
            )
            check.assertEqual((status, answer["code"]), (409, "mandatory_address_dependency"))
            check.assertNotIn("b.example.test", answer["detail"])
            check.assertEqual(
                rows(path, "SELECT object FROM audit WHERE pool = 'refused' ORDER BY seq DESC LIMIT 1"), [(label,)]
            )
        check.assertEqual([rows(path, query) for query in queries], before)
        status, answer = await tenant.call(f"mailboxes/{mailbox}/enabled", enabled=False)
        check.assertEqual((status, answer["code"]), (409, "mandatory_address_dependency"))
        check.assertIn("@b.example.test", answer["detail"])
        await tenant.ok(f"domains/{sibling}/enabled", enabled=False)
        revision = (await admin.call("GET", f"/api/v1/domains/{source}"))[1]["revision"]
        status, answer, _ = await admin.call(
            "POST",
            f"/api/v1/domains/{source}/mailboxes/{mailbox}/enabled",
            change(revision, "same-domain", enabled=False),
        )
        check.assertEqual((status, answer["code"]), (409, "mandatory_address_dependency"))
        check.assertIn("postmaster@a.example.test", answer["detail"])
        check.assertIn("abuse@a.example.test", answer["detail"])


@scenario
async def test_repeated_password_changes_displace_no_change(path):
    async with running(path) as app:
        admin = await signed_in(app)
        reader, _ = await added(admin, "reader", "reader")
        changes = "SELECT kind, actor FROM audit WHERE pool = 'change' ORDER BY seq"
        before = rows(path, changes)
        with pytest.MonkeyPatch.context() as patched:
            patched.setitem(audit.POOLS, "change", (audit.DAY, len(before)))
            body = {"current_password": NEW, "new_password": NEW}
            for _ in range(3):
                check.assertEqual((await reader.call("POST", "/api/v1/auth/password", body))[0], 200)
        check.assertEqual(rows(path, changes), before)


@scenario
async def test_a_refused_user_switch_is_recorded_with_its_direction(path):
    async with running(path) as app:
        admin = await signed_in(app)
        _, user_id = await added(admin, "second", "operator")
        for enabled in (False, True):
            body = {"enabled": enabled, "revision": 0, "current_password": PASSWORD}
            check.assertEqual((await admin.call("POST", f"{USERS}/{user_id}/enabled", body))[0], 409)
        found = rows(path, "SELECT kind FROM audit WHERE pool = 'refused' ORDER BY seq")
        check.assertEqual(found, [("user.disable",), ("user.enable",)])


@scenario
async def test_a_password_change_needs_a_session_that_still_lives(path):
    async with running(path) as app:
        admin = await signed_in(app)
        client, user_id = await added(admin, "second", "operator")
        hashing = app.state.passwords.hash

        async def revoked_meanwhile(password):
            app.state.store.connection.execute("DELETE FROM sessions WHERE admin_id = ?", (user_id,))
            return await hashing(password)

        stored = "SELECT password_hash FROM admins WHERE name = 'second'"
        before = rows(path, stored)
        with mock.patch.object(app.state.passwords, "hash", revoked_meanwhile):
            body = {"current_password": NEW, "new_password": OTHER}
            status, _, _ = await client.call("POST", "/api/v1/auth/password", body)
        check.assertEqual(status, 401)
        check.assertEqual(rows(path, stored), before)
        check.assertEqual(
            rows(path, "SELECT count(*) FROM sessions WHERE admin_id = (SELECT id FROM admins WHERE name = 'second')"),
            [(0,)],
        )


@scenario
async def test_a_refused_broker_change_leaves_the_change_pool(path):
    async with running(path) as app:
        await signed_in(app)
        management = app.state.management.acting(SYSTEM, all_tenants=True)
        changes = "SELECT kind, result FROM audit WHERE pool = 'change' ORDER BY seq"
        before = rows(path, changes)
        with pytest.MonkeyPatch.context() as patched:
            patched.setitem(audit.POOLS, "change", (audit.DAY, len(before)))
            for code in ("dkim_busy", "dkim_busy"):
                with pytest.raises(ManagementError), management.broker_change(Need.WRITE, "dkim.create", "x"):
                    raise ManagementError(code)
            # Permission lost between the entry and the call.
            with pytest.raises(RefusalError), management.broker_change(Need.WRITE, "dkim.create", "x"):
                raise RefusalError(403, "Not permitted")
        check.assertEqual(rows(path, changes), before)
        found = rows(path, "SELECT kind, result FROM audit WHERE pool = 'refused'")
        check.assertEqual(found, [("dkim.create", "refused")] * 3)


@scenario
async def test_setup_progress_needs_the_permission_until_the_broker_answered(path):
    async with running(path) as app:
        admin = await signed_in(app)
        _, user_id = await added(admin, "second", "administrator")
        version = app.state.store.acting(SYSTEM).save_setup_draft(
            {
                "host_name": "mail.example.test",
                "mail_domain": "example.test",
                "responsible": "x",
                "abuse_target": "",
                "base_revision": 0,
            },
            0,
        )
        live = "SELECT id FROM sessions WHERE admin_id = ? AND revoked_at IS NULL"
        session = app.state.store.connection.execute(live, (user_id,)).fetchone()[0]
        store = app.state.store.acting(Actor("second", "", user_id, session, app.state.clock))
        app.state.store.connection.execute("UPDATE admins SET role = 'operator' WHERE id = ?", (user_id,))
        with pytest.raises(RefusalError):
            store.note_setup(version, install_key="k" * 32, install_expected=0)
        store.note_setup(version, answered=True, installed_revision=1)
        check.assertEqual(rows(path, "SELECT install_key, installed_revision FROM setup_draft"), [(None, 1)])


@scenario
async def test_dashboard_layout_is_checked_and_stored_per_account(path):
    tile = {"id": "storage", "x": 0, "y": 0, "w": 6, "h": 4, "visible": False}
    refused = [
        [tile | {"id": "invented"}],
        [tile, tile],
        [tile | {"x": 8}],
        [tile | {"w": 1}],
        [tile | {"y": 201}],
        [tile | {"h": 41}],
        [tile | {"x": "0"}],
    ]

    async with running(path) as app:
        first = await signed_in(app)
        for widgets in refused:
            status, _, _ = await first.call("PUT", "/api/v1/dashboard/layout", {"widgets": widgets})
            check.assertEqual(status, 422, widgets)
        status, _, _ = await first.call("PUT", "/api/v1/dashboard/layout", {"widgets": [tile]})
        check.assertEqual(status, 200)
        second, _ = await added(first, "second", "reader", [])
        hidden = re.compile(rb'data-widget="storage"[^>]*\shidden')
        for client, expected in ((first, True), (second, False)):
            _, _, body = await fetch(app, "/dashboard", cookie=client.cookie)
            check.assertEqual(bool(hidden.search(body)), expected)


@scenario
async def test_direct_domain_creation_needs_live_installation_permission_before_replay(path):
    async with running(path) as app:
        admin = await signed_in(app)
        own, _, _ = await seeded(admin, "a")
        url = "/api/v1/domains"
        body = {"name": "direct.example.test", "idempotency_key": "direct"}
        check.assertEqual((await admin.call("POST", url, body))[0], 201)
        for name, role, scope in (
            ("reader", "reader", None),
            ("operator", "operator", None),
            ("chosen", "administrator", [tenant_of(own)]),
        ):
            client, _ = await added(admin, name, role, scope)
            before = rows(path, "SELECT count(*) FROM tenants")
            check.assertEqual((await client.call("POST", url, body))[0], 403)
            check.assertEqual(rows(path, "SELECT count(*) FROM tenants"), before)
        session = rows(
            path,
            "SELECT id FROM sessions WHERE revoked_at IS NULL AND admin_id ="
            " (SELECT id FROM admins WHERE name = 'admin')",
        )[-1][0]
        user_id = rows(path, "SELECT id FROM admins WHERE name = 'admin'")[0][0]
        bound = app.state.store.acting(Actor("admin", "", user_id, session, app.state.clock))
        owner = app.state.management.derived_id("domain-owner", "direct")
        resource = app.state.management.derived_id("domain", "direct")
        command = DomainCommand(owner, resource, body["name"], 0, "direct")
        app.state.store.connection.execute("UPDATE admins SET all_tenants = 0 WHERE id = ?", (user_id,))
        with pytest.raises(RefusalError) as denied:
            bound.create_domain_bound(command)
        check.assertEqual(denied.value.status, 403)


@scenario
async def test_canonical_domain_reads_use_current_grants_before_count_and_detail(path):
    async with running(path) as app:
        admin = await signed_in(app)
        own, domain, _ = await seeded(admin, "a")
        status, sibling, _ = await admin.call("POST", f"{own}/domains", change(2, "sibling", name="aa.example.test"))
        check.assertEqual(status, 201)
        _, foreign, _ = await seeded(admin, "b")
        reader, user_id = await added(admin, "catalog-reader", "reader", [tenant_of(own)])
        url = "/api/v1/domains"
        _, catalog, _ = await reader.call("GET", url)
        check.assertEqual((catalog["total"], catalog["allowed_create"]), (2, False))
        check.assertEqual([row["id"] for row in catalog["items"]], [domain, sibling["resource_id"]])
        for suffix in ("", "/mailboxes", "/aliases"):
            check.assertEqual((await reader.call("GET", f"{url}/{domain}{suffix}"))[0], 200)
            hidden = await reader.call("GET", f"{url}/{foreign}{suffix}")
            unknown = await reader.call("GET", f"{url}/unknown{suffix}")
            check.assertEqual(hidden[:2], unknown[:2])
            check.assertEqual(hidden[0], 404)
        check.assertEqual((await reader.call("GET", f"{url}?q=b.example"))[1]["total"], 0)
        session = rows(
            path,
            "SELECT id FROM sessions WHERE revoked_at IS NULL AND admin_id ="
            " (SELECT id FROM admins WHERE name = 'catalog-reader')",
        )[-1][0]
        bound = app.state.store.acting(Actor("catalog-reader", "", user_id, session, app.state.clock))
        check.assertEqual(bound.list_domain_catalog("", "", 1)["total"], 2)
        app.state.store.connection.execute("DELETE FROM admin_tenants WHERE admin_id = ?", (user_id,))
        check.assertEqual((await reader.call("GET", url))[1]["total"], 0)
        check.assertEqual(bound.list_domain_catalog("", "", 1)["total"], 0)
        for suffix in ("", "/mailboxes", "/aliases"):
            check.assertEqual((await reader.call("GET", f"{url}/{domain}{suffix}"))[0], 404)
        app.state.store.connection.execute(
            "UPDATE sessions SET revoked_at = ? WHERE admin_id = ?", (app.state.now, user_id)
        )
        check.assertEqual((await reader.call("GET", url))[0], 401)
        with pytest.raises(RefusalError) as denied:
            bound.list_domain_catalog("", "", 1)
        check.assertEqual(denied.value.status, 401)


@scenario
async def test_canonical_mutations_refuse_reader_and_recheck_revoked_grant_before_replay(path):
    async with running(path) as app:
        admin = await signed_in(app)
        own, domain, mailbox = await seeded(admin)
        reader, _ = await added(admin, "mutation-reader", "reader", [tenant_of(own)])
        operator, user_id = await added(admin, "mutation-operator", "operator", [tenant_of(own)])
        base = f"/api/v1/domains/{domain}"
        _, listed, _ = await reader.call("GET", base + "/mailboxes")
        check.assertEqual(listed["items"][0]["allowed_actions"], [])
        mutations = [
            ("enabled", {"enabled": False}),
            ("catchall", {"mailbox_id": None}),
            ("mailboxes", {"local_part": "new", "quota_bytes": 0}),
            (f"mailboxes/{mailbox}/enabled", {"enabled": False}),
            (f"mailboxes/{mailbox}/reception", {"receive_no_mail": True}),
            (f"mailboxes/{mailbox}/send-limits", {"per_hour": 10, "per_day": None}),
        ]
        for suffix, fields in mutations:
            check.assertEqual((await reader.call("POST", f"{base}/{suffix}", change(2, "reader", **fields)))[0], 403)
        check.assertEqual(
            rows(
                path,
                "SELECT kind, object, tenant_id FROM audit WHERE pool = 'refused' AND actor = 'mutation-reader'",
            ),
            [
                ("domain.set_enabled", "a.example.test", tenant_of(own)),
                ("domain.set_catchall", "a.example.test", tenant_of(own)),
                ("mailbox.create", "a.example.test", tenant_of(own)),
                ("mailbox.set_enabled", "user@a.example.test", tenant_of(own)),
                ("mailbox.set_reception", "user@a.example.test", tenant_of(own)),
                ("mailbox.set_send_limits", "user@a.example.test", tenant_of(own)),
            ],
        )
        body = change(2, "operator", enabled=False)
        check.assertEqual((await operator.call("POST", base + "/enabled", body))[0], 200)
        session = rows(
            path,
            "SELECT id FROM sessions WHERE revoked_at IS NULL AND admin_id ="
            " (SELECT id FROM admins WHERE name = 'mutation-operator')",
        )[-1][0]
        store = app.state.store.acting(Actor("mutation-operator", "", user_id, session, app.state.clock))
        key = app.state.management.derived_id("domain-operation", domain, "operator")

        command = EnabledCommand(tenant_of(own), domain, False, 2, key)
        limits = change(3, "limits", per_hour=10, per_day=None)
        limits_url = f"{base}/mailboxes/{mailbox}/send-limits"
        status, limited, _ = await operator.call("POST", limits_url, limits)
        check.assertEqual(status, 200, limited)
        limit_command = MailboxSendLimitsCommand(
            tenant_of(own), mailbox, 10, None, 3, app.state.management.derived_id("domain-operation", domain, "limits")
        )
        check.assertEqual(store.apply_in_domain(domain, limit_command, "mailbox.set_send_limits").revision, 4)
        app.state.store.connection.execute("DELETE FROM admin_tenants WHERE admin_id = ?", (user_id,))
        check.assertEqual((await operator.call("POST", base + "/enabled", body))[0], 404)
        check.assertEqual((await operator.call("POST", limits_url, limits))[0], 404)
        operation = limited["operation"]["operation_id"]
        check.assertEqual((await operator.call("GET", f"{base}/operations/{operation}"))[0], 404)
        with pytest.raises(NotFoundError):
            store.apply_in_domain(domain, command, "domain.set_enabled")
        with pytest.raises(NotFoundError):
            store.apply_in_domain(domain, limit_command, "mailbox.set_send_limits")
        with pytest.raises(NotFoundError):
            store.domain_operation(domain, operation)
        app.state.store.connection.execute("INSERT INTO admin_tenants VALUES (?, ?)", (user_id, tenant_of(own)))
        check.assertEqual((await operator.call("POST", limits_url, limits))[0], 200)
        app.state.store.connection.execute("UPDATE sessions SET revoked_at = ? WHERE id = ?", (app.state.now, session))
        check.assertEqual((await operator.call("POST", limits_url, limits))[0], 401)
        with pytest.raises(RefusalError):
            store.apply_in_domain(domain, limit_command, "mailbox.set_send_limits")


@scenario
async def test_canonical_alias_operations_need_live_role_grant_and_session_before_replay_and_read(path):
    async with running(path) as app:
        admin = await signed_in(app)
        own, domain, _ = await seeded(admin)
        base = f"/api/v1/domains/{domain}"
        reader, _ = await added(admin, "alias-reader", "reader", [tenant_of(own)])
        operator, user_id = await added(admin, "alias-operator", "operator", [tenant_of(own)])
        body = change(2, "alias", local_part="team", targets=["user@a.example.test"])
        status, created, _ = await operator.call("POST", base + "/aliases", body)
        check.assertEqual(status, 201, created)
        alias = created["resource_id"]
        op_url = f"{base}/operations/{created['operation']['operation_id']}"
        check.assertEqual((await reader.call("GET", op_url))[:2], (200, created["operation"]))
        for suffix, fields in (
            ("aliases", {"local_part": "other", "targets": ["user@a.example.test"]}),
            (f"aliases/{alias}/targets", {"targets": ["user@a.example.test"]}),
            (f"aliases/{alias}/delete", {}),
        ):
            check.assertEqual((await reader.call("POST", f"{base}/{suffix}", change(3, "reader", **fields)))[0], 403)
        _, detail, _ = await reader.call("GET", base)
        _, aliases, _ = await reader.call("GET", base + "/aliases")
        check.assertEqual(detail["allowed_actions"], [])
        check.assertEqual(aliases["items"][0]["allowed_actions"], [])
        targets = change(3, "targets", targets=["user@a.example.test"])
        target_url = f"{base}/aliases/{alias}/targets"
        status, changed, _ = await operator.call("POST", target_url, targets)
        check.assertEqual(status, 200, changed)
        operation = changed["operation"]["operation_id"]
        op_url = f"{base}/operations/{operation}"
        db = app.state.store.connection
        session = db.execute(
            "SELECT id FROM sessions WHERE admin_id = ? AND revoked_at IS NULL", (user_id,)
        ).fetchone()[0]
        actor = Actor("alias-operator", "", user_id, session, app.state.clock)
        store = app.state.store.acting(actor)
        command = AliasTargetsCommand(
            tenant_of(own),
            alias,
            ("user@a.example.test",),
            3,
            app.state.management.derived_id("domain-operation", domain, "targets"),
        )
        for mutation, parameters, expected, exception in (
            ("UPDATE admins SET role = 'reader' WHERE id = ?", (user_id,), 403, RefusalError),
            ("DELETE FROM admin_tenants WHERE admin_id = ?", (user_id,), 404, NotFoundError),
            ("UPDATE sessions SET revoked_at = ? WHERE id = ?", (app.state.now, session), 401, RefusalError),
            ("UPDATE sessions SET expires_at = ? WHERE id = ?", (app.state.now, session), 401, RefusalError),
        ):
            db.execute("UPDATE admins SET role = 'operator' WHERE id = ?", (user_id,))
            db.execute("INSERT OR IGNORE INTO admin_tenants VALUES (?, ?)", (user_id, tenant_of(own)))
            db.execute(
                "UPDATE sessions SET revoked_at = NULL, expires_at = ?, last_seen = ? WHERE id = ?",
                (app.state.now + 1000, app.state.now, session),
            )
            check.assertEqual((await operator.call("POST", target_url, targets))[:2], (200, changed))
            check.assertEqual((await operator.call("GET", op_url))[0], 200)
            check.assertEqual(store.domain_operation(domain, operation)["state"], "pending")
            db.execute(mutation, parameters)
            before = rows(path, "SELECT * FROM operations ORDER BY id")
            check.assertEqual((await operator.call("POST", target_url, targets))[0], expected)
            with pytest.raises(exception):
                store.apply_in_domain(domain, command, "alias.set_targets")
            if expected == HTTPStatus.FORBIDDEN:
                check.assertEqual((await operator.call("GET", op_url))[0], 200)
                check.assertEqual(store.domain_operation(domain, operation)["state"], "pending")
            else:
                check.assertEqual((await operator.call("GET", op_url))[0], expected)
                with pytest.raises(exception):
                    store.domain_operation(domain, operation)
            check.assertEqual(rows(path, "SELECT * FROM operations ORDER BY id"), before)


@scenario
async def test_canonical_password_rechecks_grant_session_and_resource_across_expensive_work(path):
    async with running(path) as app:
        admin = await signed_in(app)
        own, domain, mailbox = await seeded(admin)
        _, second, _ = await admin.call("POST", f"{own}/domains", change(2, "second", name="b.example.test"))
        operator, user_id = await added(admin, "password-operator", "operator", [tenant_of(own)])
        reader, _ = await added(admin, "password-reader", "reader", [tenant_of(own)])
        base = f"/api/v1/domains/{domain}"
        url = f"{base}/mailboxes/{mailbox}/password"
        body = change(3, "password", password=MAILBOX_PASSWORD)
        check.assertEqual((await reader.call("POST", url, body))[0], 403)
        check.assertEqual((await reader.call("GET", base + "/mailboxes"))[1]["items"][0]["allowed_actions"], [])
        db = app.state.store.connection
        session = db.execute(
            "SELECT id FROM sessions WHERE admin_id = ? AND revoked_at IS NULL", (user_id,)
        ).fetchone()[0]
        queries = [
            "SELECT password_hash FROM mailboxes ORDER BY id",
            "SELECT revision FROM tenants ORDER BY id",
            "SELECT * FROM operations ORDER BY id",
            "SELECT * FROM outbox_jobs ORDER BY id",
            "SELECT * FROM audit WHERE result = 'accepted' ORDER BY seq",
        ]
        mutations = [
            ("DELETE FROM admin_tenants WHERE admin_id = ?", (user_id,), 404),
            ("UPDATE sessions SET revoked_at = ? WHERE id = ?", (app.state.now, session), 401),
            ("UPDATE mailboxes SET domain_id = ? WHERE id = ?", (second["resource_id"], mailbox), 404),
        ]
        verifier = "$argon2id$v=19$m=65536,t=3,p=1$c2FsdHNhbHQ$aGFzaGhhc2g"
        apply = type(app.state.store).apply_in_domain
        for phase in ("hash", "commit"):
            for statement, parameters, expected in mutations:
                db.execute("INSERT OR IGNORE INTO admin_tenants VALUES (?, ?)", (user_id, tenant_of(own)))
                db.execute("UPDATE sessions SET revoked_at = NULL WHERE id = ?", (session,))
                db.execute("UPDATE mailboxes SET domain_id = ? WHERE id = ?", (domain, mailbox))
                before = [rows(path, query) for query in queries]

                async def hashed(_password, phase=phase, statement=statement, parameters=parameters):
                    if phase == "hash":
                        db.execute(statement, parameters)
                    return verifier

                def committed(store, *args, phase=phase, statement=statement, parameters=parameters):
                    if phase == "commit":
                        db.execute(statement, parameters)
                    return apply(store, *args)

                with (
                    mock.patch.object(app.state.passwords, "hash", side_effect=hashed),
                    mock.patch(
                        "app.manager.store.ManagementStore.apply_in_domain", autospec=True, side_effect=committed
                    ),
                ):
                    check.assertEqual((await operator.call("POST", url, body))[0], expected)
                check.assertEqual([rows(path, query) for query in queries], before)
        db.execute("INSERT OR IGNORE INTO admin_tenants VALUES (?, ?)", (user_id, tenant_of(own)))
        db.execute("UPDATE sessions SET revoked_at = NULL WHERE id = ?", (session,))
        db.execute("UPDATE mailboxes SET domain_id = ? WHERE id = ?", (domain, mailbox))
        status, made, _ = await operator.call("POST", url, body)
        check.assertEqual(status, 200, made)
        verify = app.state.passwords.verify
        for statement, parameters, expected in mutations[:2]:
            db.execute("INSERT OR IGNORE INTO admin_tenants VALUES (?, ?)", (user_id, tenant_of(own)))
            db.execute("UPDATE sessions SET revoked_at = NULL WHERE id = ?", (session,))
            before = [rows(path, query) for query in queries]

            async def verified(*args, statement=statement, parameters=parameters):
                matched = await verify(*args)
                db.execute(statement, parameters)
                return matched

            with mock.patch.object(app.state.passwords, "verify", side_effect=verified):
                check.assertEqual((await operator.call("POST", url, body))[0], expected)
            check.assertEqual([rows(path, query) for query in queries], before)


@scenario
async def test_canonical_alias_dependency_errors_redact_sibling_labels_without_weakening_graph_checks(path):
    async with running(path) as app:
        admin = await signed_in(app)
        tenant = await new_tenant(admin)
        first = await tenant.ok("domains", name="a.example.test")
        second = await tenant.ok("domains", name="b.example.test")
        await tenant.mailbox(first, "user")
        await tenant.mailbox(second, "user")
        team = await tenant.alias(first, "team", "user@a.example.test")
        own = await tenant.alias(first, "own", "team@a.example.test")
        await tenant.alias(second, "foreign-referrer", "team@a.example.test")
        base = f"/api/v1/domains/{first}"
        _, page, _ = await admin.call("GET", base + "/aliases")
        check.assertEqual(next(row for row in page["items"] if row["id"] == team)["used_by"], ["own@a.example.test"])
        queries = [
            "SELECT * FROM aliases ORDER BY id",
            "SELECT * FROM alias_targets ORDER BY alias_id, target",
            "SELECT * FROM operations ORDER BY id",
            "SELECT * FROM outbox_jobs ORDER BY id",
            "SELECT * FROM tenants ORDER BY id",
            "SELECT * FROM audit WHERE result = 'accepted' ORDER BY seq",
        ]
        before = [rows(path, query) for query in queries]
        status, refused, _ = await admin.call(
            "POST", f"{base}/aliases/{team}/delete", change(page["revision"], "in-use")
        )
        check.assertEqual((status, refused["code"]), (409, "alias_in_use"))
        check.assertNotIn("foreign-referrer", refused["detail"])
        check.assertNotIn("@b.example.test", refused["detail"])
        check.assertEqual([rows(path, query) for query in queries], before)
        # The complete owner graph still protects enabled sibling-domain role delivery.
        for role in ("postmaster", "abuse"):
            await tenant.alias(first, role, "user@a.example.test")
        await tenant.ok(f"domains/{first}/enabled", enabled=True)
        for role in ("postmaster", "abuse"):
            await tenant.alias(second, role, "team@a.example.test")
        await tenant.ok(f"domains/{second}/enabled", enabled=True)
        third = await tenant.ok("domains", name="c.example.test")
        await tenant.mailbox(third, "user")
        _, page, _ = await admin.call("GET", base + "/aliases")
        before = [rows(path, query) for query in queries]
        for action, fields in (("targets", {"targets": ["user@c.example.test"]}), ("delete", {})):
            status, refused, _ = await admin.call(
                "POST", f"{base}/aliases/{team}/{action}", change(page["revision"], action, **fields)
            )
            check.assertEqual((status, refused["code"]), (409, "mandatory_address_dependency"))
            check.assertNotIn("@b.example.test", refused["detail"])
            check.assertEqual([rows(path, query) for query in queries], before)
        status, refused, _ = await admin.call(
            "POST",
            f"{base}/aliases/{own}/targets",
            change(page["revision"], "unknown-target", targets=["hidden@b.example.test"]),
        )
        check.assertEqual((status, refused["code"]), (422, "invalid"))
        check.assertNotIn("hidden@b.example.test", refused["detail"])
