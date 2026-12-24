#!/usr/bin/env python3
#
# tests/certificates/test_worker.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""State decisions of the certificate worker: when it orders, publishes and what it reports."""

import unittest

import pytest
from acme import messages

from app.certificates import issuer as issuing
from app.certificates import worker as deciding
from app.certificates.broker import BrokerUnavailableError, Reply
from app.certificates.issuer import IssueError
from app.certificates.store import Store

check = unittest.TestCase()
DAY = 86400
HOST = "mail.example.test"


class FakeBroker:
    def __init__(self, directory="letsencrypt"):
        self.setup = {
            "tls_mode": "acme-http-01",
            "setup_available": True,
            "revision": 1,
            "host_name": HOST,
            "certificate_state": None,
            "certificate_not_after": None,
            "acme": {"directory": directory, "contact": "a@example.test", "terms_agreed": True},
        }
        self.reports = []
        self.published = []
        self.retries = []
        self.lost_reports = 0
        self.during_order = None
        self.replies = []

    def call(self, operation, params, _key=None):
        if operation == "setup.observe":
            return Reply("succeeded", self.setup)
        if self.lost_reports:
            self.lost_reports -= 1
            raise BrokerUnavailableError
        self.reports.append(params)
        return Reply("succeeded", {})

    def publish(self, chain, key, revision, retry=0):
        self.published.append((chain, key, revision))
        self.retries.append(retry)
        reply = self.replies.pop(0) if self.replies else Reply("succeeded", {})
        if reply is None:
            raise BrokerUnavailableError
        return reply


class FakeIssuer:
    def __init__(self, clock):
        self.clock = clock
        self.orders = 0
        self.failure = None
        self.ari = None

    def issue(self, *_order):
        self.orders += 1
        if self.failure:
            raise self.failure
        return f"chain{self.orders}".encode(), f"key{self.orders}".encode()

    def renewal_info(self, *_certificate):
        return self.ari, self.clock[0] + 6 * 3600


class FakeResponder:
    listening = False

    def open(self):
        self.listening = True

    def close(self):
        self.listening = False


class Setup:
    def __init__(self, tmp_path, monkeypatch, directory="letsencrypt"):
        self.clock = [1_000_000.0]
        self.broker = FakeBroker(directory)
        self.issuer = FakeIssuer(self.clock)
        self.responder = FakeResponder()
        self.store = Store(tmp_path)
        monkeypatch.setattr(deciding, "validity", lambda _: (self.clock[0], self.clock[0] + 90 * DAY))
        self.worker = self.restart()

    def restart(self):
        timing = deciding.Timing(clock=lambda: self.clock[0], spread=lambda: 0.0)
        return deciding.Worker(self.broker, self.store, self.issuer, self.responder, timing)

    def step(self, after=0.0):
        self.clock[0] += after
        self.worker.step()


@pytest.fixture
def case(tmp_path, monkeypatch):
    return Setup(tmp_path, monkeypatch)


@pytest.mark.parametrize("change", [{"tls_mode": "manual", "acme": None}, {"tls_mode": None, "acme": None}])
def test_idle_without_an_acme_installation(case, change):
    case.broker.setup.update(change)
    case.step()
    check.assertEqual((case.issuer.orders, case.responder.listening, case.broker.reports), (0, False, []))


def test_issues_publishes_once_and_keeps_the_files_private(case, tmp_path):
    case.step()
    case.step(60)
    check.assertEqual((case.issuer.orders, case.broker.published), (1, [(b"chain1", b"key1", 1)]))
    check.assertTrue(case.responder.listening)
    check.assertEqual({path.stat().st_mode & 0o777 for path in tmp_path.iterdir()}, {0o600})


def test_staging_reports_the_test_order_and_never_publishes(tmp_path, monkeypatch):
    case = Setup(tmp_path, monkeypatch, "letsencrypt-staging")
    case.step()
    case.step(30 * DAY)
    check.assertEqual((case.issuer.orders, case.broker.published), (1, []))
    check.assertEqual(case.broker.reports[-1], {"revision": 1, "state": "staging_issued"})


def test_backoff_survives_a_restart_and_a_new_revision_tries_at_once(case):
    case.issuer.failure = IssueError("port80_unreachable")
    case.step()
    case.worker = case.restart()
    case.step(200)
    check.assertEqual(case.issuer.orders, 1)
    report = case.broker.reports[-1]
    check.assertEqual((report["state"], report["error"]), ("failed", "port80_unreachable"))
    check.assertIn("next_attempt_at", report)
    case.broker.setup["revision"] = 2
    case.step()
    check.assertEqual(case.issuer.orders, 2)


def test_a_killed_order_counts_as_an_attempt(case):
    case.issuer.failure = SystemExit()
    with pytest.raises(SystemExit):
        case.step()
    case.issuer.failure = None
    case.worker = case.restart()
    case.step(60)
    check.assertEqual(case.issuer.orders, 1)
    case.step(300)
    check.assertEqual(case.issuer.orders, 2)


@pytest.mark.parametrize("retry_after", [None, 7200])
def test_a_rate_limit_holds_across_revisions(case, retry_after):
    case.issuer.failure = IssueError("rate_limited", case.clock[0] + retry_after if retry_after else None)
    case.step()
    case.broker.setup["revision"] = 2
    case.step((retry_after or 3600) - 1)
    check.assertEqual(case.issuer.orders, 1)
    case.step(2 if retry_after else 400)
    check.assertEqual(case.issuer.orders, 2)


@pytest.mark.parametrize("reply", [None, Reply("failed", {}, "internal_error", "same_key")])
def test_a_waiting_certificate_is_published_again_without_a_new_order(case, reply):
    case.broker.replies = [reply]
    case.step()
    case.worker = case.restart()
    case.step(1000)
    check.assertEqual((case.issuer.orders, len(case.broker.published)), (1, 2))
    check.assertEqual(case.broker.published[0], case.broker.published[1])


def test_a_lasting_broker_refusal_discards_the_pair_and_backs_off(case):
    case.broker.replies = [Reply("rejected", {}, "validation_failed", "never")]
    case.step()
    case.step(60)
    check.assertEqual((case.issuer.orders, case.broker.reports[-1]["error"]), (1, "invalid_pair"))
    case.step(47 * 3600)
    check.assertEqual(case.issuer.orders, 1)
    case.step(6 * 3600)
    check.assertEqual(case.issuer.orders, 2)


def test_renewal_at_a_third_of_the_remaining_lifetime(case):
    case.step()
    case.step(56 * DAY)
    check.assertEqual(case.issuer.orders, 1)
    case.step(5 * DAY)
    check.assertEqual(case.issuer.orders, 2)


def test_renewal_follows_ari(case):
    case.step()
    case.issuer.ari = case.clock[0] + 10 * DAY
    case.step(DAY)
    check.assertEqual(case.issuer.orders, 1)
    case.step(10 * DAY)
    check.assertEqual(case.issuer.orders, 2)


def test_a_published_certificate_without_local_copy_is_not_ordered_again(case):
    case.broker.setup.update(certificate_state="published", certificate_not_after="2099-01-01T00:00:00Z")
    case.step()
    check.assertEqual(case.issuer.orders, 0)


def test_a_damaged_state_file_stops_ordering(case):
    case.store.write("state.json", b"{")
    with pytest.raises(RuntimeError):
        case.step()
    check.assertEqual(case.issuer.orders, 0)


@pytest.mark.parametrize(
    ("typ", "error"),
    [
        ("rateLimited", "rate_limited"),
        ("dns", "dns_mismatch"),
        ("connection", "port80_unreachable"),
        ("unauthorized", "ca_refused"),
        ("serverInternal", "internal_error"),
    ],
)
def test_ca_errors_map_to_the_fixed_values(typ, error):
    check.assertEqual(issuing.report_error(messages.Error.with_code(typ)), error)


def test_shipped_directories_are_fixed():
    check.assertEqual(set(issuing.DIRECTORIES), {"letsencrypt", "letsencrypt-staging"})
    check.assertTrue(all(url.endswith(".api.letsencrypt.org/directory") for url in issuing.DIRECTORIES.values()))


class Killed(BaseException):
    pass


def test_a_renewed_pair_saved_before_a_kill_is_published(case, monkeypatch):
    case.step()
    delete = case.store.delete

    def die(_name):
        monkeypatch.setattr(case.store, "delete", delete)
        raise Killed

    monkeypatch.setattr(case.store, "delete", lambda name: delete(name) if name != "order.json" else die(name))
    with pytest.raises(Killed):
        case.step(61 * DAY)
    case.worker = case.restart()
    case.step(10)
    check.assertEqual((case.issuer.orders, case.broker.published[-1][0]), (2, b"chain2"))


def test_a_rejected_artifact_is_published_again_under_a_new_key(case):
    case.broker.replies = [Reply("rejected", {}, "artifact_rejected", "never")]
    case.step()
    case.step(60)
    check.assertEqual((case.issuer.orders, case.broker.retries), (1, [0, 1]))
    check.assertEqual(case.broker.reports[-1]["state"], "published")


def test_a_lost_report_is_sent_again(tmp_path, monkeypatch):
    case = Setup(tmp_path, monkeypatch, "letsencrypt-staging")
    case.broker.lost_reports = 2
    case.step()
    case.worker = case.restart()
    case.step(60)
    check.assertEqual(case.broker.reports, [{"revision": 1, "state": "staging_issued"}])


def test_a_host_name_changed_during_the_order_is_not_published(case):
    order = case.issuer.issue

    def renamed(*arguments):
        case.broker.setup = case.broker.setup | {"revision": 2, "host_name": "other.example.test"}
        return order(*arguments)

    case.issuer.issue = renamed
    case.step()
    check.assertEqual(case.broker.published, [])


def test_a_full_staging_directory_backs_off_and_is_reported(case, monkeypatch):
    def full(*_):
        raise OSError

    monkeypatch.setattr(case.broker, "publish", full)
    case.step()
    check.assertEqual(case.broker.reports[-1]["error"], "internal_error")


def test_renewal_info_failures_back_off_and_reset(case):
    case.step()
    answer = case.issuer.renewal_info

    def broken(*_):
        raise IssueError("internal_error")

    case.issuer.renewal_info = broken
    waits = []
    for _ in range(3):
        case.step(DAY)
        waits.append(case.store.load("state.json")["ari_again"] - case.clock[0])
    check.assertTrue(waits[0] < waits[1] < waits[2], waits)
    case.issuer.renewal_info = answer
    case.step(DAY)
    check.assertNotIn("ari_failures", case.store.load("state.json"))


def test_rate_limits_without_retry_after_grow_and_reset(case):
    case.issuer.failure = IssueError("rate_limited")
    waits = []
    for _ in range(3):
        case.step(2 * DAY)
        waits.append(case.store.load("state.json")["next_attempt"] - case.clock[0])
    check.assertTrue(waits[0] < waits[1] < waits[2], waits)
    case.issuer.failure = None
    case.step(2 * DAY)
    check.assertNotIn("letsencrypt", case.store.load("state.json")["rate_failures"])


def test_a_failing_step_backs_off_and_returns_to_the_poll(monkeypatch):
    outcomes = [OSError, OSError, OSError, None, Killed]
    waits = []

    class Stepper:
        def step(self):
            outcome = outcomes.pop(0)
            if outcome:
                raise outcome

    monkeypatch.setattr(deciding.time, "sleep", waits.append)
    with pytest.raises(Killed):
        deciding.run(Stepper(), poll=10.0)
    check.assertTrue(waits[0] < waits[1] < waits[2], waits)
    check.assertEqual(waits[3], 10.0)


def test_a_superseded_report_is_never_sent_after_the_newer_one(case):
    case.broker.lost_reports = 1
    case.step()
    case.step(3600)
    check.assertEqual([report["state"] for report in case.broker.reports], ["published"])
