#!/usr/bin/env python3
#
# tests/broker/test_certificates.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Certificate checks, storage, publication, reports and the manual pair, with certificates of a test CA."""

import asyncio
import errno
import json
import os
import time
import uuid
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest import TestCase, mock

import pytest
from conftest import sha
from test_setup import DOMAIN, HOST, acme, bootstrap, observe, outcome, request

from app.broker import certificates, fsutil
from app.broker.ownership import Ownership
from app.broker.process import run
from app.broker.protocol import parse_request
from app.broker.services import Services
from app.broker.setup import Setup

check = TestCase()

DAY = 86400
EC = ("-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256")
CA_CONFIG = """
[ca]
default_ca = test
[test]
database = {root}/index
new_certs_dir = {root}
default_md = sha256
policy = any
unique_subject = no
rand_serial = yes
[any]
commonName = supplied
"""


def openssl(*arguments: str) -> None:
    status, _ = asyncio.run(run(("/usr/bin/openssl", *arguments), b"", time.monotonic() + 30))
    check.assertEqual(status, 0, arguments)


def stamp(days: float) -> str:
    return (datetime.now(UTC) + timedelta(days=days)).strftime("%Y%m%d%H%M%SZ")


class Authority:
    """A root and one intermediate; `issue` returns the chain file without the root, and the key."""

    def __init__(self, root: Path) -> None:
        self.root = root
        root.mkdir()
        (root / "index").touch()
        (root / "ca.cnf").write_text(CA_CONFIG.format(root=root))
        self.ca_key, self.ca = self.certificate("root", "Test Root", "critical,CA:TRUE", None)
        self.key, self.intermediate = self.certificate("intermediate", "Test Intermediate", "critical,CA:TRUE", "root")

    def certificate(
        self, name: str, subject: str, constraints: str, issuer: str | None, **options: object
    ) -> tuple[Path, Path]:
        """`options`: names, start and end in days from now, and the genpkey algorithm."""
        names, algorithm = options.get("names"), options.get("algorithm", EC)
        start, end = options.get("start", -1), options.get("end", 90)
        key, request_, certificate, extensions = (
            self.root / f"{name}{suffix}" for suffix in (".key", ".csr", ".pem", ".ext")
        )
        openssl("genpkey", "-quiet", *algorithm, "-out", str(key))
        openssl("req", "-new", "-key", str(key), "-subj", f"/CN={subject}", "-out", str(request_))
        lines = [f"basicConstraints={constraints}"] + ([f"subjectAltName={names}"] if names else [])
        extensions.write_text("\n".join(lines) + "\n")
        signer = ["-selfsign", "-keyfile", str(key)]
        if issuer:
            signer = ["-cert", str(self.root / f"{issuer}.pem"), "-keyfile", str(self.root / f"{issuer}.key")]
        openssl(
            "ca", "-batch", "-notext", "-config", str(self.root / "ca.cnf"), *signer, "-in", str(request_),
            "-extfile", str(extensions), "-startdate", stamp(start), "-enddate", stamp(end), "-out", str(certificate),
        )  # fmt: skip
        return key, certificate

    def issue(self, names: str = f"DNS:{HOST}", **options: object) -> tuple[bytes, bytes]:
        key, leaf = self.certificate(uuid.uuid4().hex, HOST, "CA:FALSE", "intermediate", names=names, **options)
        return leaf.read_bytes() + self.intermediate.read_bytes(), key.read_bytes()


@pytest.fixture(scope="module")
def authority(tmp_path_factory):
    return Authority(tmp_path_factory.mktemp("pki") / "trusted")


def install(broker, tmp_path, authority, **changes: object):
    """A claimed installation; the test UID then becomes the certificate worker."""
    bootstrap(broker, tmp_path)
    broker.restart(trust_store=authority.ca)
    check.assertEqual(broker.call("setup.install", request(**changes))["status"], "succeeded")


def become_cert(broker):
    uid = os.getuid()
    (broker.config.staging_anchor / "staging" / "cert").mkdir(mode=0o700, exist_ok=True)
    broker.restart(manager_uid=uid + 1, cert_uid=uid, staging_roots={uid: "staging/cert"})


@pytest.fixture
def worker(broker, tmp_path, authority):
    install(broker, tmp_path, authority, **acme())
    become_cert(broker)
    return broker


def stage(broker, chain: bytes, key: bytes, targets=("kumomta", "dovecot")) -> dict:
    directory = broker.staging / uuid.uuid4().hex
    directory.mkdir(mode=0o700)
    files = {"fullchain.pem": chain, "privkey.pem": key}
    entries = [{"path": name, "size": len(data), "digest": sha(data)} for name, data in files.items()]
    manifest = json.dumps({"schema_version": 1, "files": entries}).encode()
    for name, data in (files | {"manifest.json": manifest}).items():
        (directory / name).write_bytes(data)
        (directory / name).chmod(0o600)
    return {"certificate": {"artifact_id": directory.name, "digest": sha(manifest)}, "targets": list(targets)}


def publish(broker, chain: bytes, key: bytes, **options: object) -> dict:
    params = stage(broker, chain, key, **options)
    if broker.config.manager_uid == os.getuid():
        params["expected_revision"] = 1
    return broker.call("certificate.publish", params)


def current(broker) -> Path:
    return broker.config.tls_root / "current"


def active(broker) -> bytes | None:
    path = current(broker) / "smtp" / "fullchain.pem"
    return path.read_bytes() if path.exists() else None


def test_a_publication_is_stored_for_both_consumers_and_not_reported_as_observed(worker, authority):
    chain, key = authority.issue()
    reply = publish(worker, chain, key)
    check.assertEqual(reply["result"], {"revision": 1, "version": 1, "state": "published", "observed": False})
    for consumer in ("smtp", "imap"):
        directory = current(worker) / consumer
        check.assertEqual(directory.stat().st_mode & 0o777, 0o750)
        for name in ("fullchain.pem", "privkey.pem"):
            check.assertEqual((directory / name).stat().st_mode & 0o777, 0o640)
        check.assertEqual((directory / "fullchain.pem").read_bytes(), chain)
    check.assertEqual((current(worker) / "record.json").stat().st_mode & 0o777, 0o600)
    check.assertEqual(observe(worker)["certificate_state"], "published")


def test_the_same_pair_is_published_once(worker, authority):
    pair = authority.issue()
    params = stage(worker, *pair)
    first = worker.call("certificate.publish", params, "key-1")
    check.assertEqual(worker.call("certificate.publish", params, "key-1")["result"], first["result"])
    check.assertEqual(publish(worker, *pair)["result"]["version"], 1)


def rsa(bits: int) -> tuple[str, ...]:
    return ("-algorithm", "RSA", "-pkeyopt", f"rsa_keygen_bits:{bits}")


REFUSALS = {
    "wrong name": ({"names": "DNS:other.fixture.jfmfixture"}, "name exactly"),
    "additional name": ({"names": f"DNS:{HOST},DNS:outside.jfmfixture"}, "name exactly"),
    "wildcard": ({"names": f"DNS:*.{DOMAIN}"}, "name exactly"),
    "expired": ({"start": -30, "end": -1}, "has expired"),
    "not yet valid": ({"start": 1}, "not yet valid"),
    "expiring": ({"end": 2}, "less than seven days"),
    "weak key": ({"algorithm": rsa(1024)}, "RSA 2048"),
    "other curve": ({"algorithm": ("-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-521")}, "RSA 2048"),
}


@pytest.mark.parametrize("case", REFUSALS)
def test_an_unacceptable_leaf_is_refused_and_the_previous_one_stays(worker, authority, case):
    good = authority.issue()
    check.assertEqual(publish(worker, *good)["status"], "succeeded")
    options, message = REFUSALS[case]
    reply = publish(worker, *authority.issue(**options))
    check.assertEqual(outcome(reply), ("rejected", "validation_failed"))
    check.assertIn(message, reply["error"]["message"])
    check.assertEqual(active(worker), good[0])


def test_wrong_keys_and_chains_are_refused(worker, authority, tmp_path):
    chain, key = authority.issue()
    leaf = chain[: -len(authority.intermediate.read_bytes())]
    other = Authority(tmp_path / "staging-ca")
    selfsigned_key, selfsigned = authority.certificate("self", HOST, "CA:FALSE", None, names=f"DNS:{HOST}")
    cases = {
        "does not match": (chain, authority.issue()[1]),
        "public root": (leaf, key),
        "followed by its issuer": (authority.intermediate.read_bytes() + leaf, key),
        "self-signed": (selfsigned.read_bytes(), selfsigned_key.read_bytes()),
        "public root ": other.issue(),
        "unencrypted PEM key": (chain, key + key),
        "PEM certificates only": (chain + key, key),
    }
    for message, pair in cases.items():
        reply = publish(worker, *pair)
        check.assertIn(message.strip(), reply["error"]["message"], message)
        check.assertIsNone(active(worker), message)


@pytest.mark.parametrize("targets", [("kumomta",), ("kumomta", "dovecot", "web")])
def test_only_both_mail_consumers_are_a_target(worker, authority, targets):
    reply = publish(worker, *authority.issue(), targets=targets)
    check.assertEqual(outcome(reply), ("rejected", "validation_failed"))


def damage(directory: Path, kind: str, tmp_path: Path) -> None:
    key = directory / "privkey.pem"
    if kind == "symlink":
        key.rename(tmp_path / "elsewhere")
        key.symlink_to(tmp_path / "elsewhere")
    elif kind == "oversized":
        key.write_bytes(b"x" * (certificates.MAX_CHAIN + 1))
    elif kind == "hardlink":
        os.link(key, tmp_path / "second-name")
    elif kind == "writable":
        key.chmod(0o620)
    elif kind == "extra file":
        (directory / "extra").touch()
    else:
        key.write_bytes(key.read_bytes() + b"\n")


@pytest.mark.parametrize("kind", ["symlink", "oversized", "hardlink", "writable", "extra file", "changed"])
def test_an_unsafe_artifact_is_rejected(worker, authority, tmp_path, kind):
    params = stage(worker, *authority.issue())
    damage(worker.staging / params["certificate"]["artifact_id"], kind, tmp_path)
    reply = worker.call("certificate.publish", params)
    check.assertEqual(outcome(reply), ("rejected", "artifact_rejected"))
    check.assertIsNone(active(worker))


def foreign_owner(monkeypatch, path: Path) -> None:
    inode, real = path.stat().st_ino, os.fstat

    def fstat(descriptor: int) -> os.stat_result:
        info = real(descriptor)
        if info.st_ino != inode:
            return info
        return os.stat_result((info.st_mode, info.st_ino, info.st_dev, info.st_nlink, 4242, *info[5:]))

    monkeypatch.setattr(fsutil.os, "fstat", fstat)


def test_a_file_of_a_foreign_owner_is_rejected(worker, authority, monkeypatch):
    params = stage(worker, *authority.issue())
    foreign_owner(monkeypatch, worker.staging / params["certificate"]["artifact_id"] / "privkey.pem")
    check.assertEqual(outcome(worker.call("certificate.publish", params)), ("rejected", "artifact_rejected"))


def test_versions_are_bounded_and_an_older_certificate_does_not_return(worker, authority):
    old = authority.issue(start=-5)
    check.assertEqual(publish(worker, *old)["status"], "succeeded")
    for days in (-4, -3, -2):
        check.assertEqual(publish(worker, *authority.issue(start=days))["status"], "succeeded")
    check.assertEqual(sorted(p.name for p in (worker.config.tls_root / "versions").iterdir()), ["3", "4"])
    check.assertEqual(outcome(publish(worker, *old)), ("rejected", "generation_conflict"))


class Killed(BaseException):
    """Ends the request thread as a killed process would, with the journal record left pending."""


@pytest.mark.parametrize(
    ("name", "call"),
    [(name, call) for name, count in (("write_new", 5), ("fsync_dir", 5)) for call in range(1, count + 1)],
)
def test_a_publication_cut_at_any_write_leaves_a_complete_certificate(worker, authority, monkeypatch, name, call):
    old, new = authority.issue(start=-3), authority.issue()
    check.assertEqual(publish(worker, *old)["status"], "succeeded")
    params = stage(worker, *new)
    real, calls = getattr(certificates, name), []

    def interrupted(*arguments: object) -> None:
        calls.append(None)
        if len(calls) == call:
            raise Killed
        real(*arguments)

    body = {"protocol": 1, "request_id": "r1", "operation": "certificate.publish", "params": params}
    body |= {"deadline_ms": 15000, "idempotency_key": "cut"}
    with monkeypatch.context() as injected, pytest.raises(Killed):
        injected.setattr(certificates, name, interrupted)
        worker.server.dispatcher.handle(os.getuid(), parse_request(json.dumps(body).encode()))
    worker.restart()
    check.assertIn(active(worker), (old[0], new[0]))
    switched = active(worker) == new[0]
    again = worker.call("certificate.publish", params, "cut")
    check.assertEqual(again["status"], "succeeded")
    check.assertEqual(again["result"]["version"], 2, switched)
    check.assertEqual(active(worker), new[0])


def test_a_failed_write_keeps_the_previous_certificate(worker, authority, monkeypatch):
    old = authority.issue(start=-3)
    publish(worker, *old)

    def full_disk(*_: object) -> None:
        raise OSError

    with monkeypatch.context() as injected:
        injected.setattr(certificates, "write_new", full_disk)
        check.assertEqual(publish(worker, *authority.issue())["status"], "uncertain")
    check.assertEqual(active(worker), old[0])
    check.assertEqual([p.name for p in (worker.config.tls_root / "versions").iterdir()], ["1"])


def report(broker, **params: object) -> dict:
    return broker.call("certificate.report", {"revision": 1, "state": "failed"} | params)


def test_a_failed_renewal_is_visible_and_keeps_the_certificate(worker, authority):
    pair = authority.issue()
    publish(worker, *pair)
    when = "2027-01-01T00:00:00Z"
    check.assertEqual(report(worker, error="rate_limited", next_attempt_at=when)["status"], "succeeded")
    seen = observe(worker)
    check.assertEqual(
        (seen["certificate_state"], seen["certificate_error"], seen["next_attempt_at"]),
        ("failed", "rate_limited", when),
    )
    check.assertEqual(active(worker), pair[0])
    publish(worker, *authority.issue())
    check.assertEqual(observe(worker)["certificate_state"], "published")


def test_a_report_must_match_the_revision_and_the_facts(worker):
    check.assertEqual(outcome(report(worker, revision=0)), ("rejected", "generation_conflict"))
    check.assertEqual(outcome(report(worker, state="published")), ("rejected", "validation_failed"))
    check.assertEqual(outcome(report(worker, state="pending", error="ca_refused")), ("rejected", "validation_failed"))
    check.assertEqual(outcome(report(worker, next_attempt_at="2027-13-01T00:00:00Z"))[0], "rejected")
    check.assertIsNone(observe(worker)["certificate_state"])


def test_only_the_certificate_worker_sees_the_acme_settings(worker):
    check.assertEqual(observe(worker)["acme"], acme()["acme"])
    worker.restart(manager_uid=os.getuid(), cert_uid=os.getuid() + 1)
    check.assertNotIn("acme", observe(worker))


@pytest.mark.parametrize("caller", ["manager", "foreign"])
@pytest.mark.parametrize("operation", ["certificate.publish", "certificate.report"])
def test_only_the_certificate_worker_publishes_and_reports(worker, operation, caller):
    uid = os.getuid()
    worker.restart(manager_uid=uid if caller == "manager" else uid + 3, cert_uid=uid + 1)
    params = {"revision": 1, "state": "pending"}
    if operation == "certificate.publish":
        digest = sha(b"")
        params = {"certificate": {"artifact_id": "a", "digest": digest}, "targets": ["kumomta", "dovecot"]}
    check.assertEqual(outcome(worker.call(operation, params)), ("rejected", "forbidden_caller"))


def setup_of(broker) -> Setup:
    """The readiness hooks over the running broker's files."""
    config = broker.config
    ownership = Ownership(config.state_dir / "ownership")
    return Setup(config.state_dir, ownership, Services(config), certificates.Certificates(config))


def test_seal_needs_a_certificate_of_this_revision(worker, authority):
    publish(worker, *authority.issue())
    check.assertEqual(setup_of(worker).published_certificate().revision, 1)
    check.assertIsNone(setup_of(worker).applied_revision())
    uid = os.getuid()
    worker.restart(manager_uid=uid, cert_uid=uid + 1)
    check.assertEqual(outcome(worker.call("setup.seal", {"expected_revision": 1})), ("rejected", "validation_failed"))
    check.assertEqual(worker.call("setup.install", request(1, **acme()))["status"], "succeeded")
    check.assertIsNone(setup_of(worker).published_certificate())
    check.assertIsNotNone(active(worker))
    check.assertIsNone(observe(worker)["certificate_state"])


def place(broker, chain: bytes, key: bytes, mode: int = 0o600) -> None:
    for name, data in (("fullchain.pem", chain), ("privkey.pem", key)):
        path = broker.config.tls_root / "manual" / name
        path.write_bytes(data)
        path.chmod(mode)


def test_the_manual_pair_is_picked_up_and_a_bad_renewal_changes_nothing(broker, tmp_path, authority):
    install(broker, tmp_path, authority)
    pair = authority.issue()
    place(broker, *pair)
    refresh(broker, ("published", None))
    check.assertEqual(active(broker), pair[0])
    check.assertEqual(observe(broker)["certificate_state"], "published")
    place(broker, authority.issue()[0], pair[1])
    refresh(broker, ("failed", "invalid_pair"))
    seen = observe(broker)
    check.assertEqual((seen["certificate_state"], seen["certificate_error"]), ("failed", "invalid_pair"))
    check.assertEqual(active(broker), pair[0])
    renewed = authority.issue()
    place(broker, *renewed)
    broker.restart()
    check.assertEqual(active(broker), renewed[0])
    check.assertEqual(observe(broker)["certificate_state"], "published")


def test_setup_install_looks_for_the_manual_pair(broker, tmp_path, authority):
    bootstrap(broker, tmp_path)
    broker.restart(trust_store=authority.ca)
    place(broker, *authority.issue())
    broker.call("setup.install", request())
    check.assertEqual(observe(broker)["certificate_state"], "published")


@pytest.mark.parametrize("kind", ["readable", "symlink", "foreign"])
def test_an_unsafe_manual_file_is_not_read(broker, tmp_path, authority, monkeypatch, kind):
    install(broker, tmp_path, authority)
    place(broker, *authority.issue(), mode=0o640 if kind == "readable" else 0o600)
    key = broker.config.tls_root / "manual" / "privkey.pem"
    if kind == "symlink":
        key.rename(tmp_path / "elsewhere")
        key.symlink_to(tmp_path / "elsewhere")
    if kind == "foreign":
        foreign_owner(monkeypatch, key)
    broker.server.dispatcher.refresh_certificate()
    check.assertIsNone(active(broker))
    check.assertEqual(observe(broker)["certificate_error"], "invalid_pair")


def test_an_expired_certificate_is_not_published_any_more(worker, authority, monkeypatch):
    publish(worker, *authority.issue())
    later = time.time() + 100 * DAY
    monkeypatch.setattr(certificates.time, "time", lambda: later)
    check.assertIsNone(setup_of(worker).published_certificate())
    seen = observe(worker)
    check.assertEqual((seen["certificate_state"], seen["certificate_error"]), ("failed", "expired"))


def test_published_certificate_stays_usable_during_its_final_valid_week(worker, authority, monkeypatch, caplog):
    publish(worker, *authority.issue(end=10))
    target = setup_of(worker).target()
    later = time.time() + 4 * DAY
    monkeypatch.setattr(certificates.time, "time", lambda: later)
    handler = certificates.Certificates(worker.config)
    check.assertIsNotNone(handler.runtime_paths(target))
    handler.log_expiry(target)
    handler.log_expiry(target)
    check.assertEqual(caplog.text.count("event=certificate_expiring"), 1)
    later += 7 * DAY
    check.assertIsNone(handler.runtime_paths(target))
    handler.log_expiry(target)
    check.assertEqual(caplog.text.count("event=certificate_expired"), 1)


def test_expiry_logging_ignores_retained_previous_setup_revision(worker, authority, caplog):
    publish(worker, *authority.issue(end=10))
    target = setup_of(worker).target()
    handler = certificates.Certificates(worker.config)
    handler.log_expiry(replace(target, revision=target.revision + 1))
    check.assertNotIn("certificate_expir", caplog.text)
    handler.log_expiry(target)
    check.assertEqual(caplog.text.count("event=certificate_expiring"), 1)


@pytest.mark.parametrize("damage", ["link", "file"])
def test_expiry_logging_contains_runtime_pointer_read_failure(worker, authority, caplog, damage):
    publish(worker, *authority.issue(end=10))
    target = setup_of(worker).target()
    handler = certificates.Certificates(worker.config)
    pointer = worker.config.tls_root / "current"
    pointer.unlink()
    if damage == "link":
        pointer.symlink_to("versions/not-a-version")
    else:
        pointer.write_text("not a symlink")
    handler.log_expiry(target)
    check.assertIn("event=certificate_expiry_unavailable", caplog.text)
    check.assertNotIn("event=certificate_expiring", caplog.text)


def refresh(broker, expected=None) -> tuple[str | None, str | None]:
    deadline = time.monotonic() + 5
    while True:
        broker.server.dispatcher.refresh_certificate()
        seen = observe(broker)
        result = seen["certificate_state"], seen["certificate_error"]
        if expected is None or result == expected:
            return result
        check.assertLess(time.monotonic(), deadline, "Manual certificate refresh did not settle")
        time.sleep(0.01)  # The periodic reconciler may hold the mutation lock; wait for the observed pair state.


@pytest.mark.parametrize("fault", ["pair", "mode"])
def test_restoring_the_active_manual_pair_clears_the_refusal(broker, tmp_path, authority, fault):
    install(broker, tmp_path, authority)
    pair = authority.issue()
    place(broker, *pair)
    refresh(broker, ("published", None))
    if fault == "pair":
        place(broker, authority.issue()[0], pair[1])
    else:
        place(broker, *pair, mode=0o644)
    refresh(broker, ("failed", "invalid_pair"))
    place(broker, *pair)
    refresh(broker, ("published", None))


def cut(broker, monkeypatch, name: str, operation: str, params: dict) -> None:
    """Run the request and end it at the first call of `certificates.<name>`, leaving its record pending."""

    def killed(*_: object) -> None:
        raise Killed

    body = {"protocol": 1, "request_id": "r1", "operation": operation, "params": params}
    body |= {"deadline_ms": 15000, "idempotency_key": "cut"}
    with monkeypatch.context() as injected, pytest.raises(Killed):
        injected.setattr(certificates, name, killed)
        broker.server.dispatcher.handle(os.getuid(), parse_request(json.dumps(body).encode()))


def test_recovery_does_not_take_the_certificate_of_an_earlier_revision_as_success(worker, authority, monkeypatch):
    params = stage(worker, *authority.issue())
    check.assertEqual(worker.call("certificate.publish", params)["status"], "succeeded")
    uid = os.getuid()
    worker.restart(manager_uid=uid, cert_uid=uid + 1)
    check.assertEqual(worker.call("setup.install", request(1, **acme()))["status"], "succeeded")
    become_cert(worker)
    cut(worker, monkeypatch, "write_new", "certificate.publish", params)
    check.assertEqual(worker.call("certificate.publish", params, "cut")["result"]["revision"], 2)


def test_a_report_of_an_earlier_version_does_not_prove_a_cut_report(worker, authority, monkeypatch):
    publish(worker, *authority.issue(start=-3))
    params = {"revision": 1, "state": "failed", "error": "rate_limited"}
    check.assertEqual(worker.call("certificate.report", params)["status"], "succeeded")
    publish(worker, *authority.issue())
    cut(worker, monkeypatch, "write_atomic", "certificate.report", params)
    check.assertEqual(worker.call("certificate.report", params, "cut")["status"], "succeeded")
    check.assertEqual(observe(worker)["certificate_state"], "failed")


def timeout(*_: object) -> None:
    raise TimeoutError


def full_disk(*_: object) -> None:
    raise OSError(errno.ENOSPC, "full")


@pytest.mark.parametrize(("name", "fault"), [("run", timeout), ("write_new", full_disk)])
def test_a_temporary_failure_runs_again_under_the_same_key(worker, authority, monkeypatch, name, fault):
    params = stage(worker, *authority.issue())
    with monkeypatch.context() as injected:
        injected.setattr(certificates, name, fault)
        check.assertNotEqual(worker.call("certificate.publish", params, "k")["status"], "succeeded")
    check.assertEqual(worker.call("certificate.publish", params, "k")["status"], "succeeded")


def test_a_lasting_refusal_is_final_for_its_key(worker, authority, monkeypatch):
    params = stage(worker, *authority.issue(start=-30, end=-1))
    first = worker.call("certificate.publish", params, "k")
    monkeypatch.setattr(certificates, "run", timeout)
    check.assertEqual(worker.call("certificate.publish", params, "k")["error"], first["error"])


@pytest.mark.parametrize("failure", [("run", timeout), ("write_new", full_disk)], ids=["timeout", "full disk"])
def test_a_temporary_failure_of_a_manual_renewal_is_an_internal_error(
    broker, tmp_path, authority, monkeypatch, failure
):
    install(broker, tmp_path, authority)
    place(broker, *authority.issue())
    refresh(broker, ("published", None))
    renewed = authority.issue()
    place(broker, *renewed)
    with monkeypatch.context() as injected:
        injected.setattr(certificates, *failure)
        refresh(broker, ("failed", "internal_error"))
    refresh(broker, ("published", None))
    check.assertEqual(active(broker), renewed[0])


def slow(monkeypatch) -> None:
    """Each openssl call takes a noticeable part of a short deadline."""
    real = certificates.run

    async def delayed(command, data, deadline, files=()):
        await asyncio.sleep(0.05)
        return await real(command, data, deadline, files)

    monkeypatch.setattr(certificates, "run", delayed)


def test_nothing_is_published_after_the_request_deadline(worker, authority, monkeypatch):
    params = stage(worker, *authority.issue())
    slow(monkeypatch)
    reply = worker.call("certificate.publish", params, deadline_ms=200)
    check.assertNotEqual(reply["status"], "succeeded")
    check.assertIsNone(active(worker))


def test_the_manual_refresh_has_one_bound_for_all_openssl_calls(broker, tmp_path, authority, monkeypatch):
    install(broker, tmp_path, authority)
    place(broker, *authority.issue())
    slow(monkeypatch)
    monkeypatch.setattr(certificates, "REFRESH_SECONDS", 0.2, raising=False)
    refresh(broker, ("failed", "internal_error"))
    check.assertIsNone(active(broker))


def replace_by_symlink(path: Path, tmp_path: Path) -> None:
    path.rename(tmp_path / "moved")
    path.symlink_to(tmp_path / "moved")


@pytest.mark.parametrize("case", ["root", "versions", "current", "read-only", "stray", "manual"])
def test_a_damaged_tls_directory_does_not_stop_the_broker(broker, tmp_path, authority, monkeypatch, case):
    install(broker, tmp_path, authority, **({} if case == "manual" else acme()))
    root = broker.config.tls_root
    if case in ("root", "versions"):
        replace_by_symlink(root if case == "root" else root / "versions", tmp_path)
    elif case == "current":
        (root / "current").touch()
    elif case == "stray":
        (root / "versions" / "notes").touch()
        (root / "versions" / "1").touch()
    elif case == "manual":
        (root / "manual").rmdir()
        (root / "manual").touch()
    else:

        def read_only(*_: object) -> None:
            raise OSError(errno.EROFS, "read-only")

        monkeypatch.setattr(certificates, "make_dir", read_only)
    broker.restart()
    check.assertEqual(broker.call("dkim.observe", {})["status"], "succeeded")
    if case == "manual":
        check.assertEqual(observe(broker)["certificate_error"], "invalid_pair")
        return
    become_cert(broker)
    reply = publish(broker, *authority.issue())
    if case == "stray":
        check.assertEqual(reply["status"], "succeeded")
    else:
        check.assertEqual(outcome(reply), ("failed", "internal_error"))
        check.assertEqual(observe(broker)["certificate_error"], "internal_error")


def test_the_expiry_of_the_active_certificate_is_observed(worker, authority):
    check.assertIsNone(observe(worker)["certificate_not_after"])
    publish(worker, *authority.issue(end=30))
    stamped = datetime.fromisoformat(observe(worker)["certificate_not_after"])
    check.assertLess(abs(stamped - datetime.now(UTC) - timedelta(days=30)), timedelta(hours=1))


@pytest.mark.parametrize(("directory", "status"), [("letsencrypt-staging", "succeeded"), ("letsencrypt", "rejected")])
def test_a_staging_order_is_reported_only_for_the_staging_directory(broker, tmp_path, authority, directory, status):
    install(broker, tmp_path, authority, **acme(directory))
    become_cert(broker)
    check.assertEqual(report(broker, state="staging_issued")["status"], status)
    expected = "staging_issued" if status == "succeeded" else None
    check.assertEqual(observe(broker)["certificate_state"], expected)
    check.assertIsNone(setup_of(broker).published_certificate())


def test_dns_names_are_compared_without_ascii_case(worker, authority):
    mixed = authority.issue(names=f"DNS:{HOST.title()}")
    check.assertEqual(publish(worker, *mixed)["status"], "succeeded")
    other = authority.issue(names=f"DNS:{HOST},DNS:OUTSIDE.jfmfixture")
    check.assertEqual(outcome(publish(worker, *other)), ("rejected", "validation_failed"))


def test_the_manual_key_is_read_from_the_file_that_was_checked(broker, tmp_path, authority, monkeypatch):
    install(broker, tmp_path, authority)
    pair = authority.issue()
    place(broker, *pair)
    real, swapped = fsutil.open_beneath, []

    def swap_after_first_open(directory: int, path: str, flags: int) -> int:
        descriptor = real(directory, path, flags)
        if path == "privkey.pem" and not swapped:
            swapped.append(None)
            # Moved aside, not replaced, so the checked file keeps its one link.
            key = broker.config.tls_root / "manual" / path
            key.rename(tmp_path / "checked")
            key.write_bytes(authority.issue()[1])
            key.chmod(0o644)
        return descriptor

    monkeypatch.setattr(certificates, "open_beneath", swap_after_first_open)
    monkeypatch.setattr(fsutil, "open_beneath", swap_after_first_open)
    broker.server.dispatcher.refresh_certificate()
    check.assertEqual(active(broker), pair[0])


def test_a_refresh_with_nothing_to_clear_writes_nothing(broker, tmp_path, authority, monkeypatch):
    install(broker, tmp_path, authority)
    place(broker, *authority.issue())
    refresh(broker, ("published", None))
    synced = []
    monkeypatch.setattr(certificates, "fsync_dir", synced.append)
    broker.server.dispatcher.refresh_certificate()
    check.assertEqual(synced, [])


def mail_projections(broker):
    policy = {
        "domains": [{"tenant_id": "t1", "name": DOMAIN, "enabled": True}],
        "occupied": [],
        "senders": [],
        "catchalls": [],
        "recipients": [],
        "required_tls_domains": [],
        "max_message_bytes": 1000,
    }
    for engine, data in (
        ("kumomta", {"policy.json": policy}),
        ("dovecot", {"users.json": {"users": []}}),
        ("rspamd", {"settings.json": {"signing": [], "add_header_score": 5, "reject_score": 15}}),
    ):
        reply = broker.call("generation.install", broker.stage(engine, data=data))
        check.assertEqual(reply["status"], "succeeded", reply)


def test_manager_manual_publication_is_bound_to_installed_mode(broker, tmp_path, authority):
    install(broker, tmp_path, authority)
    stale = stage(broker, *authority.issue()) | {"expected_revision": 0}
    check.assertEqual(outcome(broker.call("certificate.publish", stale)), ("rejected", "generation_conflict"))
    check.assertIsNone(active(broker))
    check.assertEqual(publish(broker, *authority.issue())["status"], "succeeded")
    check.assertEqual(active(broker), (current(broker) / "imap" / "fullchain.pem").read_bytes())
    broker.call("setup.install", request(1, **acme()))
    check.assertEqual(outcome(publish(broker, *authority.issue())), ("rejected", "forbidden_caller"))


def test_prepared_revision_and_seal_publish_native_configuration(broker, tmp_path, authority, monkeypatch):
    install(broker, tmp_path, authority)
    check.assertEqual(publish(broker, *authority.issue())["status"], "succeeded")
    mail_projections(broker)
    monkeypatch.setattr(
        Services,
        "observe_engines",
        lambda _: dict.fromkeys(("kumod", "dovecot", "rspamd", "valkey", "unbound"), "running"),
    )
    root = broker.config.projection_root / "mail-runtime"
    check.assertEqual(observe(broker)["ready_revision"], 1)
    check.assertFalse(root.exists())
    check.assertEqual(broker.call("setup.seal", {"expected_revision": 1})["status"], "succeeded")
    listener = json.loads((root / "kumomta" / "listener.json").read_bytes())
    check.assertEqual(listener["revision"], 1)
    check.assertEqual(listener["options"]["listen"], ["[::]:25"])
    check.assertEqual(listener["options"]["submission"]["starttls"], ["[::]:587"])
    check.assertEqual(listener["options"]["submission"]["bridge_url"], "https://127.0.0.1:8643/check")
    check.assertEqual(listener["options"]["scan_url"], "https://127.0.0.2:11333/checkv2")
    imap = (root / "dovecot" / "mail.conf").read_text()
    check.assertIn("protocols = lmtp imap", imap)
    check.assertIn("ssl = required", imap)
    check.assertIn("port = 993", imap)
    check.assertIn("port = 0", imap)
    for engine, name in (("kumomta", "listener.json"), ("dovecot", "mail.conf")):
        check.assertEqual((root / engine).stat().st_mode & 0o777, 0o750)
        check.assertEqual((root / engine / name).stat().st_mode & 0o777, 0o640)
    broker.restart()
    check.assertEqual(observe(broker)["ready_revision"], 1)
    check.assertEqual(json.loads((root / "kumomta" / "listener.json").read_bytes()), listener)
    check.assertEqual(publish(broker, *authority.issue())["status"], "succeeded")
    renewed = json.loads((root / "kumomta" / "listener.json").read_bytes())
    check.assertEqual(renewed["tls_version"], listener["tls_version"] + 1)
    check.assertEqual(renewed["options"], listener["options"])
    path = root / "kumomta" / "listener.json"
    future = renewed | {"future": {"field": "retained"}}
    path.write_text(json.dumps(future))
    broker.server.dispatcher.refresh_certificate()
    check.assertEqual(json.loads(path.read_bytes())["future"], future["future"])
    path.chmod(0o660)
    with mock.patch.object(Services, "close_mail") as closed:
        broker.server.dispatcher.refresh_certificate()
    closed.assert_called()
    check.assertIsNone(observe(broker)["ready_revision"])
    check.assertEqual(path.stat().st_mode & 0o777, 0o660)


def test_matching_consumer_copies_of_a_wrong_private_key_do_not_prepare_mail(broker, tmp_path, authority):
    install(broker, tmp_path, authority)
    check.assertEqual(publish(broker, *authority.issue())["status"], "succeeded")
    mail_projections(broker)
    invalid = authority.issue()[1]
    for consumer in ("smtp", "imap"):
        (current(broker) / consumer / "privkey.pem").write_bytes(invalid)
    check.assertIsNone(setup_of(broker).applied_revision())
    check.assertEqual(broker.call("setup.seal", {"expected_revision": 1})["status"], "rejected")


@pytest.mark.parametrize("missing", ["smtp", "imap", "projection", "marker", "tls symlink", "projection writable"])
def test_native_activation_rejects_missing_current_inputs(broker, tmp_path, authority, missing):
    install(broker, tmp_path, authority)
    place(broker, *authority.issue())
    broker.server.dispatcher.refresh_certificate()
    mail_projections(broker)
    if missing in ("smtp", "imap"):
        (current(broker) / missing / "privkey.pem").unlink()
    elif missing == "projection":
        (broker.config.projection_root / "kumomta" / "current" / "policy.sqlite").unlink()
    elif missing == "marker":
        (broker.config.state_dir / "setup" / "marker.json").write_text('{"revision":2}')
    elif missing == "tls symlink":
        path = current(broker) / "imap" / "privkey.pem"
        path.rename(path.with_name("moved"))
        path.symlink_to("moved")
    else:
        (broker.config.projection_root / "kumomta" / "current" / "policy.sqlite").chmod(0o660)
    check.assertIsNone(observe(broker)["ready_revision"])
    check.assertEqual(broker.call("setup.seal", {"expected_revision": 1})["status"], "rejected")
    check.assertFalse((broker.config.projection_root / "mail-runtime").exists())
