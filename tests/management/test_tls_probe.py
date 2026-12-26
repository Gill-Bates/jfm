#!/usr/bin/env python3
#
# tests/management/test_tls_probe.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Fixed-listener TLS trust, certificate evidence and owned subprocess contracts."""

import asyncio
import json
import socket
import ssl
import subprocess
import sys
import threading
import time
import uuid
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from unittest import TestCase

import pytest

from app.manager import tls_probe as tls
from app.manager.tls_probe import _child as probe_batch
from app.manager.tls_probe import _context as public_context
from app.manager.tls_probe import _endpoint as probe_endpoint
from app.manager.tls_probe import _metadata as peer_metadata

check = TestCase()
HOST = "mail.example.test"


class Authority:
    """Synthetic local CA; production never accepts this test trust path."""

    def __init__(self, root):
        self.root = root
        root.mkdir()
        (root / "index").touch()
        self.config = root / "ca.conf"
        self.config.write_text(
            f"[ca]\ndefault_ca=test\n[test]\ndatabase={root}/index\nnew_certs_dir={root}\n"
            "default_md=sha256\npolicy=any\nunique_subject=no\nrand_serial=yes\n[any]\ncommonName=supplied\n"
        )
        self.ca_key, self.ca = self.certificate("root", None, "critical,CA:TRUE")
        self.key, self.intermediate = self.certificate("intermediate", "root", "critical,CA:TRUE,pathlen:0")

    def run(self, *arguments):
        async def execute():
            process = await asyncio.create_subprocess_exec(
                "/usr/bin/openssl",
                *arguments,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            try:
                _, error = await asyncio.wait_for(process.communicate(), 10)
                check.assertEqual(process.returncode, 0, error.decode())
            finally:
                if process.returncode is None:
                    process.kill()
                await process.wait()

        asyncio.run(execute())

    def certificate(self, name, issuer, constraints, **options):
        names, start, end = options.get("names"), options.get("start", -1), options.get("end", 90)
        key, csr, cert, ext = (self.root / f"{name}.{suffix}" for suffix in ("key", "csr", "pem", "ext"))
        self.run("genpkey", "-quiet", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", str(key))
        self.run("req", "-new", "-key", str(key), "-subj", f"/CN={HOST}", "-out", str(csr))
        ext.write_text(
            f"basicConstraints={constraints}\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n"
            + (
                "keyUsage=critical,keyCertSign,cRLSign\n"
                if "TRUE" in constraints
                else "keyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n"
            )
            + (f"subjectAltName={names}\n" if names else "")
        )
        signer = (
            ["-selfsign", "-keyfile", str(key)]
            if issuer is None
            else ["-cert", str(self.root / f"{issuer}.pem"), "-keyfile", str(self.root / f"{issuer}.key")]
        )

        def stamp(days):
            return (datetime.now(UTC) + timedelta(days=days)).strftime("%Y%m%d%H%M%SZ")

        self.run(
            "ca",
            "-batch",
            "-notext",
            "-config",
            str(self.config),
            *signer,
            "-in",
            str(csr),
            "-extfile",
            str(ext),
            "-startdate",
            stamp(start),
            "-enddate",
            stamp(end),
            "-out",
            str(cert),
        )
        return key, cert

    def issue(self, **options):
        key, cert = self.certificate(uuid.uuid4().hex, "intermediate", "critical,CA:FALSE", **options)
        return cert.read_bytes() + self.intermediate.read_bytes(), key.read_bytes()


@pytest.fixture(scope="module")
def authority(tmp_path_factory):
    return Authority(tmp_path_factory.mktemp("tls-pki") / "ca")


@contextmanager
def server(pair, directory, *, smtp):
    chain, key = pair
    certificate, private = directory / "chain.pem", directory / "key.pem"
    certificate.write_bytes(chain)
    private.write_bytes(key)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate, private)
    commands = []
    errors = []
    finished = threading.Event()
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(3)

        def run():
            try:
                raw, _ = listener.accept()
                with raw:
                    raw.settimeout(3)
                    if smtp:
                        raw.sendall(b"220 local ESMTP\r\n")
                        with raw.makefile("rb") as stream:
                            commands.append(stream.readline())
                            raw.sendall(b"250-local\r\n250 STARTTLS\r\n")
                            commands.append(stream.readline())
                            raw.sendall(b"220 Begin TLS\r\n")
                        check.assertTrue(commands[0].startswith(b"ehlo "))
                        check.assertEqual(commands[1].upper(), b"STARTTLS\r\n")
                    with context.wrap_socket(raw, server_side=True) as secured:
                        check.assertTrue(secured.version())
                        check.assertTrue(finished.wait(3))
            except ssl.SSLError:
                pass
            except (OSError, AssertionError) as error:
                errors.append(error)

        thread = threading.Thread(target=run)
        thread.start()
        try:
            yield listener.getsockname()[1], commands
        finally:
            finished.set()
            thread.join(5)
            check.assertFalse(thread.is_alive())
            check.assertEqual(errors, [])


@pytest.mark.parametrize("port", tls.PORTS)
def test_fixed_listener_validated_certificate_has_public_evidence(authority, tmp_path, monkeypatch, port):
    pair = authority.issue(names=f"DNS:{HOST}")
    monkeypatch.setattr(tls, "TRUST", str(authority.ca))
    context = public_context()
    check.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
    check.assertTrue(context.check_hostname)
    check.assertFalse(context.hostname_checks_common_name)
    check.assertFalse(context.verify_flags & ssl.VERIFY_X509_PARTIAL_CHAIN)
    original = socket.create_connection
    with server(pair, tmp_path, smtp=port != tls.IMAPS) as (local_port, commands):

        def connect(address, timeout):
            check.assertEqual(address, ("127.0.0.1", port))
            return original(("127.0.0.1", local_port), timeout=timeout)

        monkeypatch.setattr(tls.socket, "create_connection", connect)
        found = probe_endpoint(HOST, port, context, time.monotonic() + 3)
    check.assertEqual(found["state"], "correct")
    check.assertEqual(found["names"], [HOST])
    check.assertGreaterEqual(found["verified_chain_count"], 2)
    check.assertEqual(found["served_chain_count"], 2)
    check.assertEqual(len(found["sha256"]), 64)
    check.assertEqual(len(commands), 0 if port == tls.IMAPS else 2)


@pytest.mark.parametrize("fault", ["hostname", "expired", "future", "missing_intermediate", "untrusted", "cn_only"])
def test_positive_certificate_failure_never_becomes_correct(authority, tmp_path, monkeypatch, fault):
    options = {"names": f"DNS:{HOST}"}
    if fault == "hostname":
        options["names"] = "DNS:wrong.example.test"
    elif fault == "expired":
        options.update(start=-10, end=-1)
    elif fault == "future":
        options.update(start=1, end=90)
    elif fault == "cn_only":
        options["names"] = None
    pair = authority.issue(**options)
    if fault == "missing_intermediate":
        pair = (pair[0].split(b"-----END CERTIFICATE-----")[0] + b"-----END CERTIFICATE-----\n", pair[1])
    trust = authority.ca
    if fault == "untrusted":
        trust = Authority(tmp_path / "other").ca
    monkeypatch.setattr(tls, "TRUST", str(trust))
    original = socket.create_connection
    with server(pair, tmp_path, smtp=False) as (port, _commands):
        monkeypatch.setattr(
            tls.socket, "create_connection", lambda _address, timeout: original(("127.0.0.1", port), timeout)
        )
        found = probe_endpoint(HOST, tls.IMAPS, public_context(), time.monotonic() + 3)
    check.assertEqual(found["state"], "wrong")
    check.assertEqual(found["reason"], "local_verification_failed")
    check.assertNotIn("names", found)


@pytest.mark.parametrize(
    "remaining,lifetime,reason",
    [(6, 90, "local_expiry_critical"), (20, 90, "local_expiry_warning"), (30, 90, "local_valid")],
)
def test_expiry_thresholds_use_verified_peer_lifetime(remaining, lifetime, reason):
    now = 1700000000
    before, after = now + (remaining - lifetime) * tls.DAY, now + remaining * tls.DAY

    class Peer:
        def getpeercert(self, binary_form=False):
            return (
                b"leaf"
                if binary_form
                else {
                    "notBefore": time.strftime("%b %d %H:%M:%S %Y GMT", time.gmtime(before)),
                    "notAfter": time.strftime("%b %d %H:%M:%S %Y GMT", time.gmtime(after)),
                    "subjectAltName": [("DNS", HOST)],
                }
            )

        def get_verified_chain(self):
            return [b"leaf", b"root"]

        def get_unverified_chain(self):
            return [b"leaf"]

    check.assertEqual(peer_metadata(Peer(), now)["reason"], reason)


def reply(state="correct"):
    return {
        "protocol": 1,
        "hostname": HOST,
        "revision": 1,
        "endpoints": [
            {
                "port": port,
                "state": state,
                "reason": "local_valid",
                "sha256": "a" * 64,
                "names": [HOST],
                "not_before": 1699000000,
                "not_after": 1710000000,
                "observed_at": 1700000000,
                "verified_chain_count": 2,
                "served_chain_count": 1,
            }
            for port in tls.PORTS
        ],
    }


@pytest.fixture
def native(monkeypatch):
    original = subprocess.Popen
    monkeypatch.setattr(tls.os, "geteuid", lambda: tls.MANAGER_UID)
    monkeypatch.setattr(tls.time, "time", lambda: 1700000000)

    def install(code):
        processes = []

        def launch(command, **kwargs):
            check.assertEqual(command, ["/usr/local/bin/python3", "-I", "-B", "/opt/jfm/app/manager/tls_probe.py"])
            check.assertNotIn("shell", kwargs)
            process = original([sys.executable, "-I", "-B", "-c", code], **kwargs)
            processes.append(process)
            return process

        monkeypatch.setattr(tls.subprocess, "Popen", launch)
        return processes

    return install


def test_complete_fixed_protocol_passes_without_external_route_claim(native):
    native(
        "import json,sys; request=json.load(sys.stdin); assert request == "
        + repr({"hostname": HOST, "revision": 1})
        + "; print("
        + repr(json.dumps(reply()))
        + ")"
    )
    result = tls.observe(HOST, 1)
    check.assertEqual(result["state"], "correct")
    check.assertEqual(result["expected"]["scope"], "local_product_listeners")
    check.assertEqual([row["port"] for row in result["found"]], list(tls.PORTS))


@pytest.mark.parametrize(
    "fault",
    [
        "empty",
        "malformed",
        "incomplete",
        "identity",
        "error",
        "stdout",
        "stderr",
        "timeout",
        "unknown_reason",
        "duplicates",
        "invalid_chain",
        "wrong_state",
        "reason_list",
        "reason_object",
        "state_list",
        "state_object",
        "expired",
        "future",
        "san",
        "timestamp",
        "expiry_reason",
        "bad_wildcard",
    ],
)
def test_invalid_or_incomplete_child_result_is_unknown_and_reaped(native, fault):
    body = reply()
    if fault == "incomplete":
        body["endpoints"].pop()
    elif fault == "identity":
        body["hostname"] = "foreign.test"
    elif fault == "duplicates":
        body["endpoints"][1]["port"] = tls.PORTS[0]
    elif fault in ("reason_list", "reason_object", "state_list", "state_object"):
        body["endpoints"][0][fault.split("_")[0]] = [] if fault.endswith("list") else {}
    updates = {
        "unknown_reason": ("reason", "unexpected"),
        "invalid_chain": ("verified_chain_count", 0),
        "wrong_state": ("state", "wrong"),
        "expired": ("not_after", 1699999999),
        "future": ("not_before", 1700000001),
        "san": ("names", ["other.example.test"]),
        "timestamp": ("observed_at", 1700000001),
        "expiry_reason": ("not_after", 1700000000 + tls.DAY),
        "bad_wildcard": ("names", ["m*.example.test"]),
    }
    if fault in updates:
        field, value = updates[fault]
        body["endpoints"][0][field] = value
    code = "print(" + repr(json.dumps(body)) + ")"
    if fault == "empty":
        code = "pass"
    elif fault == "malformed":
        code = "print('invalid')"
    elif fault == "error":
        code += "; raise SystemExit(1)"
    elif fault in ("stdout", "stderr"):
        code = f"import os; os.write({1 if fault == 'stdout' else 2}, b'x'*{tls.OUTPUT_LIMIT + 1})"
    elif fault == "timeout":
        code = "import signal; signal.signal(signal.SIGTERM, signal.SIG_IGN); signal.pause()"
    processes = native(code)
    check.assertEqual(tls.observe(HOST, 1, timeout=0.2)["state"], "unknown")
    check.assertIsNotNone(processes[0].returncode)


@pytest.mark.parametrize("state,reason", [("wrong", "local_verification_failed"), ("unknown", "local_timeout")])
def test_available_endpoints_do_not_hide_failed_endpoint(native, state, reason):
    body = reply()
    body["endpoints"][1] = {"port": 587, "state": state, "reason": reason}
    if state == "wrong":
        body["endpoints"][1]["verify_code"] = 20
    native("print(" + repr(json.dumps(body)) + ")")
    check.assertEqual(tls.observe(HOST, 1)["state"], state)


@pytest.mark.parametrize("name", ["MAIL.EXAMPLE.TEST", "*.example.test"])
def test_verified_evidence_accepts_exact_case_and_complete_leftmost_wildcard(native, name):
    body = reply()
    body["endpoints"][0]["names"] = [name]
    native("print(" + repr(json.dumps(body)) + ")")
    check.assertEqual(tls.observe(HOST, 1)["state"], "correct")


@pytest.mark.parametrize("partial", [True, False])
def test_slow_first_smtp_reply_cannot_starve_other_endpoints(authority, tmp_path, monkeypatch, partial):
    monkeypatch.setattr(tls, "TRUST", str(authority.ca))
    monkeypatch.setattr(tls, "ENDPOINT_TIMEOUT", 0.2)
    pair = authority.issue(names=f"DNS:{HOST}")
    stopped = threading.Event()
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(2)
        with (
            server(pair, tmp_path, smtp=True) as (smtp_port, _commands),
            server(pair, tmp_path, smtp=False) as (imap_port, _),
        ):

            def drip():
                raw, _ = listener.accept()
                with raw:
                    try:
                        while not stopped.is_set():
                            raw.sendall(b"2" if partial else b"220-still waiting\r\n")
                            # Keep bytes arriving inside the socket timeout to test the absolute read deadline.
                            stopped.wait(0.02)
                    except OSError:
                        pass

            thread = threading.Thread(target=drip)
            thread.start()
            original = socket.create_connection
            ports = {25: listener.getsockname()[1], 587: smtp_port, tls.IMAPS: imap_port}

            def connect(address, timeout):
                check.assertEqual(address[0], "127.0.0.1")
                return original((address[0], ports[address[1]]), timeout=timeout)

            monkeypatch.setattr(tls.socket, "create_connection", connect)
            try:
                result = probe_batch({"hostname": HOST, "revision": 1})["endpoints"]
            finally:
                stopped.set()
                thread.join(3)
            check.assertFalse(thread.is_alive())
            check.assertEqual([row["state"] for row in result], ["unknown", "correct", "correct"])
            check.assertEqual(result[0]["reason"], "local_timeout")


def test_single_observation_slot_is_retained_through_reaping(native, monkeypatch):
    processes = native("import signal; signal.signal(signal.SIGTERM, signal.SIG_IGN); signal.pause()")
    original = subprocess.Popen
    entered = threading.Event()

    def launch(*args, **kwargs):
        process = original(*args, **kwargs)
        entered.set()
        return process

    monkeypatch.setattr(tls.subprocess, "Popen", launch)
    results = []
    thread = threading.Thread(target=lambda: results.append(tls.observe(HOST, 1, timeout=0.2)))
    thread.start()
    try:
        check.assertTrue(entered.wait(2))
        check.assertEqual(tls.observe(HOST, 1)["reason"], "local_busy")
    finally:
        thread.join(3)
    check.assertFalse(thread.is_alive())
    check.assertIsNotNone(processes[0].returncode)
    check.assertEqual(results[0]["state"], "unknown")


@pytest.mark.parametrize("host,revision", [("127.0.0.1", 1), ("foreign;code", 1), (None, 1), (HOST, True), (HOST, 0)])
def test_input_rejects_noncanonical_identity_before_launch(native, host, revision):
    processes = native("raise RuntimeError")
    with pytest.raises(ValueError):
        tls.observe(host, revision)
    check.assertEqual(processes, [])


def test_transport_and_missing_trust_remain_unknown(monkeypatch):
    def refuse(*_args, **_kwargs):
        raise ConnectionRefusedError

    monkeypatch.setattr(tls.socket, "create_connection", refuse)
    check.assertEqual(
        probe_endpoint(HOST, tls.IMAPS, ssl.create_default_context(), time.monotonic() + 1)["state"], "unknown"
    )
    monkeypatch.setattr(tls, "TRUST", "/nonexistent/trust")
    check.assertTrue(
        all(row["state"] == "unknown" for row in probe_batch({"hostname": HOST, "revision": 1})["endpoints"])
    )
