#!/usr/bin/env python3
#
# tests/certificates/test_worker.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""State decisions of the certificate worker: when it orders, publishes and what it reports."""

import hashlib
import os
import unittest
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from gillbates_acme_client import AcmeError, Certificate, Reason, RenewalInfo

from app.certificates import worker as deciding
from app.certificates.broker import BrokerUnavailableError, Reply
from app.certificates.store import AcmeStore, Store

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
        self.report_keys = []
        self.published = []
        self.retries = []
        self.lost_reports = 0
        self.during_order = None
        self.replies = []

    def call(self, operation, params, _key=None):
        if operation == "setup.observe":
            return Reply("succeeded", self.setup)
        self.report_keys.append(_key)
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


class FakeClients:
    """Stands for the client factory and for every client it returns."""

    def __init__(self, clock):
        self.clock = clock
        self.orders = 0
        self.failure = None
        self.ari = None

    def __call__(self, *_options, **_flags):
        return self

    def issue(self, names, save, **_options):
        self.orders += 1
        if self.failure:
            raise self.failure
        chain, key = f"chain{self.orders}".encode(), f"key{self.orders}".encode()
        save(Certificate(tuple(names), chain, key, self.clock[0], self.clock[0] + 90 * DAY))

    def renewal_info(self, _chain):
        return RenewalInfo(self.ari, self.clock[0] + 6 * 3600)


class FakeResponder:
    listening = False

    def open(self):
        self.listening = True

    def close(self):
        self.listening = False


class Setup:
    def __init__(self, tmp_path, directory="letsencrypt"):
        self.clock = [1_000_000.0]
        self.broker = FakeBroker(directory)
        self.issuer = FakeClients(self.clock)
        self.responder = FakeResponder()
        self.store = Store(tmp_path)
        self.worker = self.restart()

    def restart(self):
        timing = deciding.Timing(clock=lambda: self.clock[0], spread=lambda: 0.0)
        return deciding.Worker(self.broker, self.store, self.issuer, self.responder, timing)

    def step(self, after=0.0):
        self.clock[0] += after
        self.worker.step()


@pytest.fixture
def case(tmp_path):
    return Setup(tmp_path)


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


def test_staging_reports_the_test_order_and_never_publishes(tmp_path):
    case = Setup(tmp_path, "letsencrypt-staging")
    case.step()
    case.step(30 * DAY)
    check.assertEqual((case.issuer.orders, case.broker.published), (1, []))
    check.assertEqual(case.broker.reports[-1], {"revision": 1, "state": "staging_issued"})


def test_backoff_survives_a_restart_and_a_new_revision_tries_at_once(case):
    case.issuer.failure = AcmeError(Reason.CONNECTION)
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
    case.issuer.failure = AcmeError(Reason.RATE_LIMITED, case.clock[0] + retry_after if retry_after else None)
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
    ("reason", "error"),
    [
        (Reason.RATE_LIMITED, "rate_limited"),
        (Reason.DNS, "dns_mismatch"),
        (Reason.CONNECTION, "port80_unreachable"),
        (Reason.UNAUTHORIZED, "ca_refused"),
        (Reason.CAA, "ca_refused"),
        (Reason.REFUSED, "ca_refused"),
        (Reason.SERVER, "internal_error"),
        (Reason.ACCOUNT_KEY, "internal_error"),
    ],
)
def test_ca_errors_map_to_the_fixed_values(case, reason, error):
    case.issuer.failure = AcmeError(reason)
    case.step()
    check.assertEqual(case.broker.reports[-1]["error"], error)


def test_shipped_directories_are_fixed():
    check.assertEqual(set(deciding.DIRECTORIES), {"letsencrypt", "letsencrypt-staging"})
    check.assertTrue(all(url.endswith(".api.letsencrypt.org/directory") for url in deciding.DIRECTORIES.values()))


class Killed(BaseException):
    pass


def test_a_renewed_pair_saved_before_a_kill_is_published(case):
    case.step()
    issue = case.issuer.issue

    def killed_after_saving(*arguments, **options):
        issue(*arguments, **options)
        raise Killed

    case.issuer.issue = killed_after_saving
    with pytest.raises(Killed):
        case.step(61 * DAY)
    case.issuer.issue = issue
    case.worker = case.restart()
    case.step(10)
    check.assertEqual((case.issuer.orders, case.broker.published[-1][0]), (2, b"chain2"))


def test_a_rejected_artifact_is_published_again_under_a_new_key(case):
    case.broker.replies = [Reply("rejected", {}, "artifact_rejected", "never")]
    case.step()
    case.step(60)
    check.assertEqual((case.issuer.orders, case.broker.retries), (1, [0, 1]))
    check.assertEqual(case.broker.reports[-1]["state"], "published")


def test_a_lost_report_is_sent_again(tmp_path):
    case = Setup(tmp_path, "letsencrypt-staging")
    case.broker.lost_reports = 2
    case.step()
    case.worker = case.restart()
    case.step(60)
    check.assertEqual(case.broker.reports, [{"revision": 1, "state": "staging_issued"}])
    check.assertEqual(case.broker.report_keys[1], case.broker.report_keys[2])
    check.assertNotEqual(case.broker.report_keys[0], case.broker.report_keys[1])
    check.assertNotIn("report_key", case.store.load("state.json"))


def test_a_host_name_changed_during_the_order_is_not_published(case):
    order = case.issuer.issue

    def renamed(*arguments, **options):
        case.broker.setup = case.broker.setup | {"revision": 2, "host_name": "other.example.test"}
        order(*arguments, **options)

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
        raise AcmeError(Reason.SERVER)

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
    case.issuer.failure = AcmeError(Reason.RATE_LIMITED)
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


def test_the_files_of_the_previous_worker_are_continued(tmp_path):
    store = Store(tmp_path)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    store.write("account-letsencrypt.pem", pem)
    store.write("order.json", b'{"directory": "letsencrypt"}')
    issued = {"directory": "letsencrypt", "host_name": HOST, "chain": "chain", "key": "key"}
    store.save("issued.json", issued | {"not_before": 1_000_000.0, "not_after": 1_000_000.0 + 90 * DAY})
    store.save("state.json", {"revision": 1, "published": hashlib.sha256(b"chain").hexdigest()})
    case = Setup(tmp_path)
    case.step()
    check.assertEqual((case.issuer.orders, case.broker.published), (0, []))
    check.assertIsNone(store.read("order.json"))
    # The client takes this RSA key as its account; it creates one only when the store has none.
    check.assertEqual(AcmeStore(store, "letsencrypt").load_account_key(deciding.LETSENCRYPT), pem)


def test_order_records_are_separate_per_name_set_and_private(tmp_path):
    store = AcmeStore(Store(tmp_path), "letsencrypt")
    for names in (("a.example.test",), ("b.example.test",)):
        store.save_order("https://ca.example.test", names, names[0].encode())
    store.delete_order("https://ca.example.test", ("b.example.test",))
    check.assertEqual(store.load_order("https://ca.example.test", ("a.example.test",)), b"a.example.test")
    check.assertIsNone(store.load_order("https://ca.example.test", ("b.example.test",)))
    check.assertEqual([path.stat().st_mode & 0o777 for path in tmp_path.iterdir()], [0o600])


@pytest.mark.parametrize("failure", ["fsync", "replace"])
def test_a_failed_atomic_write_removes_the_temporary_key_and_preserves_the_original(tmp_path, monkeypatch, failure):
    store = Store(tmp_path)
    store.write("account.pem", b"original")

    def fail(*_args):
        raise OSError

    monkeypatch.setattr(os if failure == "fsync" else Path, failure, fail)
    with pytest.raises(OSError):
        store.write("account.pem", b"replacement")
    check.assertEqual(store.read("account.pem"), b"original")
    check.assertEqual([path.name for path in tmp_path.iterdir()], ["account.pem"])


@pytest.mark.parametrize("primary", [OSError("write failed"), SystemExit(), None])
def test_cleanup_failure_preserves_write_errors_and_shutdown(tmp_path, monkeypatch, caplog, primary):
    store = Store(tmp_path)
    unlink = Path.unlink
    initial = True
    cleanup_error = OSError("cleanup failed")

    def cleanup(path, **options):
        nonlocal initial
        if not initial:
            raise cleanup_error
        initial = False
        return unlink(path, **options)

    def fsync(_descriptor):
        if primary is not None:
            raise primary

    monkeypatch.setattr(Path, "unlink", cleanup)
    monkeypatch.setattr(os, "fsync", fsync)
    expected = primary if primary is not None else cleanup_error
    with pytest.raises(type(expected)) as caught:
        store.write("account.pem", b"private material")
    check.assertIs(caught.value, expected)
    check.assertEqual("event=certificate_temporary_file_not_removed" in caplog.text, primary is not None)
    check.assertNotIn("private material", caplog.text)


def test_an_obsolete_order_cleanup_failure_is_retried_without_preventing_startup(tmp_path, monkeypatch):
    store = Store(tmp_path)
    store.write("order.json", b"obsolete")
    delete = Store.delete

    def fail(_store, _name):
        raise OSError

    with monkeypatch.context() as patch:
        patch.setattr(Store, "delete", fail)
        case = Setup(tmp_path)
        with pytest.raises(OSError):
            case.step()
        check.assertEqual(case.issuer.orders, 0)
    monkeypatch.setattr(Store, "delete", delete)
    case.step()
    check.assertIsNone(store.read("order.json"))
    check.assertEqual(case.issuer.orders, 1)


def test_abandoned_order_keys_expire_but_recent_orders_and_accounts_stay(case, tmp_path):
    retention = 7 * DAY
    for name, age in (
        ("order-old.json", retention + 1),
        ("order-active.json", retention),
        ("account.pem", retention + 1),
    ):
        case.store.write(name, b"synthetic key")
        modified = case.clock[0] - age
        os.utime(tmp_path / name, (modified, modified))
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "kept").write_bytes(b"kept")
    modified = case.clock[0] - retention - 1
    os.utime(outside / "kept", (modified, modified))
    (tmp_path / "order-link.json").symlink_to(outside / "kept")
    case.broker.setup["tls_mode"] = "manual"
    case.step()
    check.assertIsNone(case.store.read("order-old.json"))
    check.assertEqual(case.store.read("order-active.json"), b"synthetic key")
    check.assertEqual(case.store.read("account.pem"), b"synthetic key")
    check.assertTrue((tmp_path / "order-link.json").is_symlink())
    check.assertEqual((outside / "kept").read_bytes(), b"kept")


def test_order_retention_scan_failure_is_visible_and_recovers(case, tmp_path, monkeypatch):
    case.broker.setup["tls_mode"] = "manual"
    case.step()
    case.store.write("order-old.json", b"synthetic key")
    modified = case.clock[0] - 7 * DAY - 1
    os.utime(tmp_path / "order-old.json", (modified, modified))

    def fail(_root):
        raise PermissionError

    with monkeypatch.context() as patch:
        patch.setattr(os, "scandir", fail)
        with pytest.raises(PermissionError):
            case.step()
    check.assertEqual(case.store.read("order-old.json"), b"synthetic key")
    case.step()
    check.assertIsNone(case.store.read("order-old.json"))
