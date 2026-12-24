#!/usr/bin/env python3
#
# tests/broker/test_setup.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Setup state, installed identity and seal through the broker socket, including crashes and damage."""

import json
import os
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from unittest import TestCase

import pytest

from app.broker import setup as broker_setup
from app.broker.certificates import Certificates
from app.broker.ownership import Ownership, initialize
from app.broker.protocol import CORE_ENGINES, parse_request
from app.broker.services import Services
from app.broker.setup import PublishedCertificate, Setup, public_name

check = TestCase()

# An unassigned top-level domain: synthetic, unresolvable and no reserved name the broker refuses.
HOST = "mail.fixture.jfmfixture"
DOMAIN = "fixture.jfmfixture"


def request(revision: int = 0, **changes: object) -> dict:
    return {"host_name": HOST, "mail_domain": DOMAIN, "tls_mode": "manual", "expected_revision": revision} | changes


def acme(directory: str = "letsencrypt", contact: str = f"postmaster@{DOMAIN}") -> dict:
    return {"tls_mode": "acme-http-01", "acme": {"directory": directory, "contact": contact, "terms_agreed": True}}


def bootstrap(broker, tmp_path, *, claimed: bool = True):
    """The first bootstrap writes the broker directory that the running broker then uses."""
    volume = tmp_path / "volume"
    initialize(volume)
    state_dir = volume / "broker"
    broker.restart(state_dir=state_dir)
    if claimed:
        token = (state_dir / "ownership" / "issued-token").read_text()
        check.assertEqual(broker.call("claim.consume", {"token": token})["status"], "succeeded")
    return state_dir / "setup"


@pytest.fixture
def directory(broker, tmp_path):
    return bootstrap(broker, tmp_path)


def outcome(reply: dict) -> tuple[str, str | None]:
    return reply["status"], reply.get("error", {}).get("code")


def observe(broker) -> dict:
    return broker.call("setup.observe", {})["result"]


def listeners_may_open(broker) -> bool:
    state_dir = broker.config.state_dir
    return Setup(
        state_dir, Ownership(state_dir / "ownership"), Services(broker.config), Certificates(broker.config)
    ).listeners_may_open()


def snapshot(directory) -> dict:
    return {path.name: path.read_bytes() for path in directory.iterdir()}


def make_ready(monkeypatch, **changes: object) -> None:
    """Simulate the certificate and engine slices, which do not exist yet."""
    certificate = replace(PublishedCertificate(1, HOST, staging=False), **changes)
    monkeypatch.setattr(Setup, "published_certificate", lambda _: certificate)
    monkeypatch.setattr(Setup, "applied_revision", lambda _: 1)
    monkeypatch.setattr(Services, "observe_engines", lambda _: dict.fromkeys(CORE_ENGINES, "running"))


def test_a_fresh_volume_is_open_and_observed_honestly(broker, directory):
    check.assertEqual(
        observe(broker),
        {
            "claim": "claimed",
            "available": True,
            "setup": "open",
            "setup_available": True,
            "revision": None,
            "ready_revision": None,
            "marker": None,
            "host_name": None,
            "mail_domain": None,
            "tls_mode": None,
            "certificate_state": None,
            "certificate_error": None,
            "next_attempt_at": None,
            "certificate_not_after": None,
        },
    )
    check.assertEqual((directory / "state.json").stat().st_mode & 0o777, 0o600)
    check.assertEqual(directory.stat().st_mode & 0o777, 0o700)


def test_an_older_volume_without_a_state_counts_as_sealed_and_is_not_repaired(broker):
    # The fixture state directory was never bootstrapped with a setup state.
    result = observe(broker)
    check.assertEqual((result["setup"], result["setup_available"]), ("sealed", False))
    check.assertEqual(outcome(broker.call("setup.install", request())), ("rejected", "setup_sealed"))
    check.assertEqual(outcome(broker.call("setup.seal", {"expected_revision": 0})), ("rejected", "validation_failed"))
    check.assertFalse((broker.config.state_dir / "setup").exists())
    check.assertFalse(listeners_may_open(broker))


def test_install_needs_the_claim_and_the_same_key_runs_after_it(broker, tmp_path):
    directory = bootstrap(broker, tmp_path, claimed=False)
    before = snapshot(directory)
    check.assertEqual(outcome(broker.call("setup.install", request(), "k")), ("rejected", "claim_refused"))
    check.assertEqual(snapshot(directory), before)
    token = (directory.parent / "ownership" / "issued-token").read_text()
    broker.call("claim.consume", {"token": token})
    check.assertEqual(broker.call("setup.install", request(), "k")["result"], {"revision": 1})


@pytest.mark.parametrize(
    "changes",
    [
        {"host_name": DOMAIN},
        {"host_name": "mail.example.test"},
        {"host_name": "mail.example.com"},
        {"host_name": "mail.host.home.arpa"},
        {"host_name": "mail.office.lan"},
        {"host_name": "10.0.0.1"},
        {"host_name": "mx.office.mail"},
        {"mail_domain": "example.org"},
        {"mail_domain": "office.internal"},
        acme(contact="admin@example.net"),
        acme(contact=f"a..b@{DOMAIN}"),
    ],
)
def test_install_refuses_names_that_are_not_public(broker, directory, changes):
    before = snapshot(directory)
    reply = broker.call("setup.install", request(**changes))
    check.assertEqual(outcome(reply), ("rejected", "validation_failed"))
    check.assertEqual(snapshot(directory), before)


def test_a_name_that_only_ends_like_a_suffix_is_public():
    check.assertTrue(public_name("mail.contest.jfmfixture", 3))
    check.assertTrue(public_name("myexample.com"))


def test_install_switches_revisions_keeps_the_previous_one_and_replays(broker, directory):
    first = broker.call("setup.install", request(), "one")
    check.assertEqual(first["result"], {"revision": 1})
    check.assertEqual(outcome(broker.call("setup.install", request())), ("rejected", "generation_conflict"))
    second = request(1, **acme())
    check.assertEqual(broker.call("setup.install", second)["result"], {"revision": 2})
    identities = json.loads((directory / "identity.json").read_text())
    check.assertEqual((identities["current"]["revision"], identities["previous"]["revision"]), (2, 1))
    result = observe(broker)
    check.assertEqual((result["revision"], result["marker"], result["tls_mode"]), (2, 2, "acme-http-01"))
    broker.restart()
    replay = broker.call("setup.install", request(), "one")
    check.assertEqual((replay["result"], replay["operation_id"]), ({"revision": 1}, first["operation_id"]))
    check.assertEqual(outcome(broker.call("setup.install", second, "one")), ("rejected", "idempotency_conflict"))


@pytest.mark.usefixtures("directory")
def test_concurrent_installs_leave_one_revision(broker):
    with ThreadPoolExecutor(4) as pool:
        replies = list(pool.map(lambda _: broker.call("setup.install", request()), range(4)))
    check.assertEqual(sorted(reply["status"] for reply in replies), ["rejected"] * 3 + ["succeeded"])
    check.assertEqual((observe(broker)["revision"], observe(broker)["marker"]), (1, 1))


class Killed(BaseException):
    """Escapes every handler of the broker, like a kill before the outcome is recorded."""


@pytest.mark.usefixtures("directory")
@pytest.mark.parametrize("survives", ["nothing", "identity", "identity and marker"])
def test_an_install_cut_short_is_completed_or_runs_again(broker, monkeypatch, survives):
    write = broker_setup.write_atomic
    stop_at = {"nothing": "identity.json", "identity": "marker.json", "identity and marker": None}[survives]

    def interrupted(path, data):
        if path.name == stop_at:
            raise Killed
        write(path, data)
        if stop_at is None and path.name == "marker.json":
            raise Killed

    monkeypatch.setattr(broker_setup, "write_atomic", interrupted)
    dispatcher = broker.server.dispatcher
    body = {"protocol": 1, "request_id": "r1", "operation": "setup.install", "params": request()}
    body |= {"deadline_ms": 15000, "idempotency_key": "cut"}
    with pytest.raises(Killed):
        dispatcher.handle(os.getuid(), parse_request(json.dumps(body).encode()))
    monkeypatch.undo()
    broker.restart()
    installed = None if survives == "nothing" else 1
    check.assertEqual((observe(broker)["revision"], observe(broker)["marker"]), (installed, installed))
    check.assertEqual(broker.call("setup.install", request(), "cut")["result"], {"revision": 1})
    check.assertEqual((observe(broker)["revision"], observe(broker)["marker"]), (1, 1))


@pytest.mark.usefixtures("directory")
def test_a_failed_marker_write_is_completed_by_the_same_key(broker, monkeypatch):
    write = broker_setup.write_atomic

    def full_disk(path, data):
        if path.name == "marker.json":
            raise OSError
        write(path, data)

    monkeypatch.setattr(broker_setup, "write_atomic", full_disk)
    check.assertEqual(broker.call("setup.install", request(), "k")["status"], "uncertain")
    monkeypatch.undo()
    check.assertEqual(broker.call("setup.install", request(), "k")["result"], {"revision": 1})
    check.assertEqual(observe(broker)["marker"], 1)


def test_today_every_seal_of_an_open_setup_is_refused(broker, directory):
    broker.call("setup.install", request())
    before = snapshot(directory)
    reply = broker.call("setup.seal", {"expected_revision": 1})
    check.assertEqual(outcome(reply), ("rejected", "validation_failed"))
    broker.restart(manager_uid=os.getuid() + 7, admin_uid=os.getuid())
    check.assertEqual(outcome(broker.call("setup.seal", {"expected_revision": 1})), ("rejected", "validation_failed"))
    check.assertEqual(snapshot(directory), before)


@pytest.mark.parametrize(
    "shortfall", ["staging certificate", "staging directory", "host", "revision", "engine", "marker"]
)
def test_seal_refuses_each_missing_readiness_condition(broker, directory, monkeypatch, shortfall):
    broker.call("setup.install", request(**acme("letsencrypt-staging") if shortfall == "staging directory" else {}))
    changes = {
        "staging certificate": {"staging": True},
        "host": {"host_name": f"other.{DOMAIN}"},
        "revision": {"revision": 2},
    }
    make_ready(monkeypatch, **changes.get(shortfall, {}))
    if shortfall == "engine":
        monkeypatch.setattr(Services, "observe_engines", lambda _: dict.fromkeys(CORE_ENGINES, "starting"))
    if shortfall == "marker":
        (directory / "marker.json").unlink()
    check.assertEqual(outcome(broker.call("setup.seal", {"expected_revision": 1})), ("rejected", "validation_failed"))
    check.assertEqual(json.loads((directory / "state.json").read_text()), {"state": "open"})


@pytest.mark.usefixtures("directory")
def test_a_ready_setup_seals_once_and_stays_sealed(broker, monkeypatch):
    installed = broker.call("setup.install", request(), "install")
    check.assertEqual(
        outcome(broker.call("setup.seal", {"expected_revision": 1}, "s")), ("rejected", "validation_failed")
    )
    make_ready(monkeypatch)
    check.assertEqual(outcome(broker.call("setup.seal", {"expected_revision": 0})), ("rejected", "generation_conflict"))
    check.assertFalse(listeners_may_open(broker))
    check.assertEqual(broker.call("setup.seal", {"expected_revision": 1}, "s")["result"], {"setup": "sealed"})
    monkeypatch.undo()
    broker.restart()
    check.assertTrue(listeners_may_open(broker))
    check.assertEqual(broker.call("setup.seal", {"expected_revision": 9})["result"], {"setup": "sealed"})
    check.assertEqual(broker.call("setup.seal", {"expected_revision": 1}, "s")["status"], "succeeded")
    check.assertEqual(broker.call("setup.install", request(), "install")["operation_id"], installed["operation_id"])
    check.assertEqual(outcome(broker.call("setup.install", request(1))), ("rejected", "setup_sealed"))


def test_seal_writes_nothing_when_the_state_is_lost_after_its_check(broker, directory, monkeypatch):
    broker.call("setup.install", request())
    (directory / "state.json").write_bytes(b'{"state":"sealed"}')
    checked = Setup.check

    def check_then_damage(self, operation, params):
        checked(self, operation, params)
        (directory / "state.json").write_bytes(b"garbage")

    monkeypatch.setattr(Setup, "check", check_then_damage)
    reply = broker.call("setup.seal", {"expected_revision": 1})
    check.assertEqual(outcome(reply), ("rejected", "validation_failed"))
    check.assertEqual((directory / "state.json").read_bytes(), b"garbage")
    check.assertFalse(listeners_may_open(broker))


@pytest.mark.parametrize("loss", ["marker without identity", "marker above the identity"])
def test_a_marker_the_identity_does_not_cover_is_unverifiable(broker, directory, loss):
    broker.call("setup.install", request())
    if loss == "marker without identity":
        (directory / "identity.json").unlink()
        expected = 0
    else:
        (directory / "marker.json").write_bytes(b'{"revision":3}')
        expected = 1
    before = snapshot(directory)
    broker.restart()
    check.assertFalse(observe(broker)["setup_available"])
    reply = broker.call("setup.install", request(expected))
    check.assertEqual(outcome(reply), ("rejected", "validation_failed"))
    check.assertEqual(snapshot(directory), before)
    state_dir = broker.config.state_dir
    recovering = Setup(
        state_dir, Ownership(state_dir / "ownership"), Services(broker.config), Certificates(broker.config)
    )
    check.assertIsNone(recovering.recover("setup.install", request()))


@pytest.mark.parametrize("name", ["state.json", "identity.json", "marker.json"])
@pytest.mark.parametrize("damage", ["garbage", "unknown", "writable", "symlink", "hardlink"])
def test_damaged_files_fail_closed_and_stay_as_found(broker, directory, name, damage):
    broker.call("setup.install", request())
    path = directory / name
    if damage == "garbage":
        path.write_bytes(b"{")
    elif damage == "unknown":
        path.write_bytes(b'{"state":"reopened"}')
    elif damage == "writable":
        path.chmod(0o666)
    elif damage == "symlink":
        path.rename(directory / "moved")
        path.symlink_to("moved")
    else:
        os.link(path, directory / "second")
    before = path.read_bytes()
    broker.restart()
    result = observe(broker)
    check.assertFalse(result["setup_available"])
    check.assertEqual(result["setup"], "sealed" if name == "state.json" else "open")
    check.assertFalse(listeners_may_open(broker))
    check.assertEqual(path.read_bytes(), before)
    reply = broker.call("setup.seal", {"expected_revision": 1})
    check.assertEqual(outcome(reply), ("rejected", "validation_failed"))


@pytest.mark.usefixtures("directory")
def test_only_the_manager_installs_and_nobody_else_seals(broker):
    uid = os.getuid()
    broker.restart(manager_uid=uid + 7, cert_uid=uid)
    check.assertEqual(outcome(broker.call("setup.install", request())), ("rejected", "forbidden_caller"))
    check.assertEqual(outcome(broker.call("setup.seal", {"expected_revision": 0})), ("rejected", "forbidden_caller"))
    check.assertEqual(broker.call("setup.observe", {})["status"], "succeeded")
    broker.restart(cert_uid=uid + 8)
    check.assertEqual(outcome(broker.call("setup.observe", {})), ("rejected", "forbidden_caller"))
