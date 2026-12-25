#!/usr/bin/env python3
#
# tests/auth_bridge/test_service.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Security properties of the sign-in bridge against a stand-in for Dovecot's auth socket."""

import base64
import contextlib
import http.client
import json
import socket
import socketserver
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path

import pytest

from app.auth_bridge.service import DENIED, OK, UNAVAILABLE, Checker, Guard, Limits, Server

check = unittest.TestCase()
CREDENTIAL = b"c" * 64
GOOD, BAD, NONE = "right", "wrong", ""


class FakeDovecot(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True

    def __init__(self, path):
        self.requests, self.connections, self.answer, self.hold = [], 0, None, 0.0
        super().__init__(path, FakeAuth)


class FakeAuth(socketserver.StreamRequestHandler):
    def handle(self):
        self.server.connections += 1
        self.wfile.write(b"VERSION\t1\t2\nMECH\tPLAIN\nDONE\n")
        for raw in self.rfile:
            fields = raw.decode().rstrip("\n").split("\t")
            if fields[0] != "AUTH":
                continue
            self.server.requests.append(fields)
            password = base64.b64decode(fields[-1].removeprefix("resp=")).split(b"\0")[2]
            if self.server.hold:
                time.sleep(self.server.hold)
            default = b"OK\t1\tuser=a\n" if password == b"right" else b"FAIL\t1\tuser=a\n"
            self.wfile.write(self.server.answer if self.server.answer is not None else default)


@pytest.fixture
def dovecot():
    with tempfile.TemporaryDirectory() as directory:
        server = FakeDovecot(f"{directory}/client")
        threading.Thread(target=server.serve_forever, daemon=True).start()
        yield server
        server.shutdown()
        server.server_close()


def body(user="a@example.invalid", password=GOOD, rip="192.0.2.1"):
    return json.dumps({"user": user, "password": password, "rip": rip}).encode()


def checker(dovecot, **limits):
    return Checker(dovecot.server_address, Limits(**limits), sleep=lambda _seconds: None)


def test_dovecot_decides_and_every_check_uses_a_new_connection(dovecot):
    subject = checker(dovecot)
    check.assertEqual(subject.check(body()), OK)
    check.assertEqual(subject.check(body(password=BAD)), DENIED)
    check.assertEqual(dovecot.connections, 2)
    check.assertIn("rip=192.0.2.1", dovecot.requests[0])


@pytest.mark.parametrize(("rip", "sent"), [("::ffff:192.0.2.7", "192.0.2.7"), ("2001:db8::7", "2001:db8::7")])
def test_real_client_address_reaches_dovecot(dovecot, rip, sent):
    checker(dovecot).check(body(rip=rip))
    check.assertIn(f"rip={sent}", dovecot.requests[0])


@pytest.mark.parametrize(
    "request_body",
    [
        body(user="a\tb"),
        body(user="a\nAUTH"),
        body(user="a\0b"),
        body(user=""),
        body(password=NONE),
        body(password=GOOD + "\0b"),
        body(rip="192.0.2.1\tsecured"),
        body(rip="fe80::1%eth0\t"),
        body(user="\ud800"),
        b"[]",
        b"{",
    ],
)
def test_hostile_fields_never_reach_dovecot(dovecot, request_body):
    check.assertEqual(checker(dovecot).check(request_body), DENIED)
    check.assertEqual(dovecot.connections, 0)


@pytest.mark.parametrize("answer", [b"FAIL\t1\tcode=temp_fail\n", b"FAIL\t1\ttemp_fail\n", b"CONT\t1\t\n", b""])
def test_doubt_is_never_acceptance_or_denial(dovecot, answer):
    dovecot.answer = answer
    check.assertEqual(checker(dovecot, deadline=0.3).check(body()), UNAVAILABLE)


def test_missing_dovecot_is_unavailable(tmp_path):
    check.assertEqual(Checker(str(tmp_path / "none"), Limits()).check(body()), UNAVAILABLE)


def test_source_is_blocked_for_a_time_after_ten_failures(dovecot):
    now = [0.0]
    subject = Checker(dovecot.server_address, Limits(), clock=lambda: now[0])
    for _ in range(10):
        check.assertEqual(subject.check(body(password=BAD, rip="2001:db8:1:1::1")), DENIED)
    check.assertEqual(subject.check(body(rip="2001:db8:1:1::2")), UNAVAILABLE)
    check.assertEqual(subject.check(body(rip="2001:db8:1:2::1")), OK)
    now[0] = 901.0
    check.assertEqual(subject.check(body(rip="2001:db8:1:1::2")), OK)


def test_mailbox_under_attack_is_delayed_but_never_locked(dovecot):
    delays = []
    subject = Checker(dovecot.server_address, Limits(account_failures=3), sleep=delays.append)
    for number in range(3):
        subject.check(body(password=BAD, rip=f"192.0.2.{number}"))
    check.assertEqual(subject.check(body(rip="198.51.100.1")), OK)
    check.assertEqual(delays, [0.0, 0.0, 0.0, 2.0])


def test_waiting_places_are_bounded_per_source_and_in_total():
    guard = Guard(Limits(waiting=3, waiting_per_source=2))
    check.assertEqual([guard.enter("a"), guard.enter("a"), guard.enter("a")], [True, True, False])
    check.assertEqual([guard.enter("b"), guard.enter("c")], [True, False])
    guard.leave("a")
    check.assertTrue(guard.enter("c"))


def test_counters_stay_bounded():
    guard = Guard(Limits(tracked=5, source_failures=2))
    for number in range(50):
        guard.failed(f"s{number}", f"m{number}")
        guard.failed(f"s{number}", f"m{number}")
    check.assertLessEqual(max(guard.sizes()), 5)


@pytest.fixture
def https(dovecot, tmp_path):
    subprocess.run(
        ["/usr/bin/openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
         "-days", "1", "-subj", "/CN=jfm-bridge", "-addext", "subjectAltName=IP:127.0.0.1",
         "-addext", "basicConstraints=critical,CA:FALSE", "-keyout", "key", "-out", "cert"],
        cwd=tmp_path, check=True, capture_output=True,
    )  # fmt: skip
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(tmp_path / "cert", tmp_path / "key")
    subject = checker(dovecot, io_timeout=0.3, request_seconds=1.0)
    server = Server(("127.0.0.1", 0), context, CREDENTIAL, subject)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_address[1], ssl.create_default_context(cafile=tmp_path / "cert")
    server.shutdown()
    server.server_close()


@pytest.fixture
def https_server(dovecot):
    server = Server(("127.0.0.1", 0), ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER), CREDENTIAL, checker(dovecot))
    yield server
    server.server_close()


def post(https, credential=CREDENTIAL, payload=None, length=None):
    port, context = https
    connection = http.client.HTTPSConnection("127.0.0.1", port, context=context, timeout=5)
    headers = {"Authorization": "Bearer " + credential.decode()}
    if length:
        headers["Content-Length"] = str(length)
    connection.request("POST", "/check", body() if payload is None else payload, headers)
    response = connection.getresponse()
    return response.status, response.read().decode()


def test_only_the_holder_of_the_credential_is_answered(https, dovecot):
    check.assertEqual(post(https), (200, OK))
    check.assertEqual(post(https, b"x" * 64), (401, UNAVAILABLE))
    check.assertEqual(post(https, payload=b"", length=20000)[0], 413)
    check.assertEqual(dovecot.connections, 1)


def test_silent_peer_is_dropped(https):
    with socket.create_connection(("127.0.0.1", https[0]), timeout=5) as connection:
        check.assertEqual(connection.recv(1), b"")


def test_each_container_start_makes_a_new_leaf_whose_issuer_key_is_gone(tmp_path):
    script = Path(__file__).resolve().parents[2] / "docker/rootfs/usr/local/sbin/jfm-start"
    system = tmp_path / "system.pem"
    system.write_text("SYSTEM\n")
    # The image accounts do not exist on a test host, so ownership changes are stubbed.
    source = script.read_text().removesuffix('main "$@"\n') + (
        f'chown() {{ :; }}\ninstall() {{ mkdir -p "${{!#}}"; }}\ncreate_bridge_identity {tmp_path}/run {system}\n'
    )
    # The issuer's key goes to a file of the test, which must be gone afterwards.
    source = source.replace(
        "create_bridge_identity " + str(tmp_path),
        f'mktemp() {{ command mktemp "{tmp_path}/ca-key.XXXXXX"; }}\ncreate_bridge_identity {tmp_path}',
        1,
    )

    def start():
        subprocess.run(["/usr/bin/bash", "-s"], input=source, text=True, check=True, capture_output=True)
        return (tmp_path / "run/cert.pem").read_text(), (tmp_path / "run/credential").read_text()

    first, second = start(), start()
    check.assertNotEqual(first[0], second[0])
    check.assertNotEqual(first[1], second[1])
    check.assertEqual((tmp_path / "run/ca-bundle.pem").read_text(), "SYSTEM\n" + (tmp_path / "run/ca.pem").read_text())
    check.assertEqual(
        sorted(path.name for path in (tmp_path / "run").iterdir()),
        ["ca-bundle.pem", "ca.pem", "cert.pem", "credential", "key.pem"],
    )
    check.assertEqual(list(tmp_path.glob("ca-key.*")), [])
    subprocess.run(
        ["/usr/bin/openssl", "verify", "-CAfile", "run/ca.pem", "run/cert.pem"],
        cwd=tmp_path, check=True, capture_output=True,
    )  # fmt: skip
    check.assertEqual((tmp_path / "run/key.pem").stat().st_mode & 0o777, 0o400)
    check.assertEqual((tmp_path / "run/credential").stat().st_mode & 0o777, 0o440)
    text = subprocess.run(
        ["/usr/bin/openssl", "x509", "-noout", "-text", "-in", "run/cert.pem"],
        cwd=tmp_path, check=True, capture_output=True, text=True,
    ).stdout  # fmt: skip
    check.assertIn("CA:FALSE", text)
    check.assertIn("IP Address:127.0.0.1", text)
    check.assertNotIn("DNS:", text)


def test_a_failed_certificate_call_stops_the_start_with_its_reason(tmp_path):
    script = Path(__file__).resolve().parents[2] / "docker/rootfs/usr/local/sbin/jfm-start"
    source = script.read_text().removesuffix('main "$@"\n') + (
        'openssl() { echo broken-openssl >&2; return 1; }\ninstall() { mkdir -p "${!#}"; }\n'
        f"create_bridge_identity {tmp_path}/run /dev/null\necho reached\n"
    )
    result = subprocess.run(["/usr/bin/bash", "-s"], input=source, text=True, check=False, capture_output=True)
    check.assertNotEqual(result.returncode, 0)
    check.assertIn("Cannot create the sign-in bridge certificate: broken-openssl", result.stderr)
    check.assertNotIn("reached", result.stdout)


def test_scan_identity_has_separate_immutable_credential_copies_and_combined_trust(tmp_path):
    script = Path(__file__).resolve().parents[2] / "docker/rootfs/usr/local/sbin/jfm-start"
    source = script.read_text().removesuffix('main "$@"\n').replace("readonly RUN=/run/jfm", f"readonly RUN={tmp_path}")
    # Engine groups are image-only; retain ownership intent and exercise real file modes and certificate creation.
    source += (
        "chown() { :; }\n"
        'install() { if [[ "$1" == -d ]]; then mkdir -p "${!#}"; '
        'else cp "${@: -2:1}" "${!#}"; chmod 0440 "${!#}"; fi; }\n'
        'create_bridge_identity "$RUN/auth-bridge"\ncreate_scan_identity\n'
    )
    subprocess.run(["/usr/bin/bash", "-s"], input=source, text=True, check=True, capture_output=True)
    scan = tmp_path / "scan-identity"
    credential = (scan / "credential").read_bytes()
    check.assertEqual(len(credential.strip()), 64)
    check.assertEqual(credential, (scan / "server-credential").read_bytes())
    check.assertNotEqual(credential, (tmp_path / "auth-bridge/credential").read_bytes())
    for name in ("credential", "server-credential"):
        check.assertEqual((scan / name).stat().st_mode & 0o777, 0o440)
    bundle = (tmp_path / "kumo-trust.pem").read_bytes()
    check.assertIn((tmp_path / "auth-bridge/ca.pem").read_bytes(), bundle)
    check.assertIn((scan / "ca.pem").read_bytes(), bundle)
    context = ssl.create_default_context(cafile=str(tmp_path / "kumo-trust.pem"))
    for name, address in (("auth-bridge", "127.0.0.1"), ("scan-identity", "127.0.0.2")):
        server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_context.load_cert_chain(tmp_path / name / "cert.pem", tmp_path / name / "key.pem")
        for target in ("127.0.0.1", "127.0.0.2"):
            with socket.socket() as listener:
                listener.bind(("127.0.0.1", 0))
                listener.listen()

                def serve(tls=server_context):
                    with (
                        listener.accept()[0] as connection,
                        contextlib.suppress(ssl.SSLError),
                        tls.wrap_socket(connection, server_side=True),
                    ):
                        pass

                worker = threading.Thread(target=serve)
                worker.start()
                expected = (
                    check.assertRaises(ssl.SSLCertVerificationError) if target != address else contextlib.nullcontext()
                )
                with (
                    socket.create_connection(listener.getsockname(), timeout=3) as connection,
                    expected,
                    context.wrap_socket(connection, server_hostname=target),
                ):
                    pass
                worker.join(timeout=3)
                check.assertFalse(worker.is_alive())


def test_one_site_cannot_fill_the_waiting_places():
    guard = Guard(Limits())
    taken = [guard.enter(f"2001:db8:0:{net:x}::/64", "2001:db8::/48") for net in range(40)]
    check.assertEqual(taken.count(True), 8)


def test_places_are_kept_for_sources_without_a_recent_failure():
    guard = Guard(Limits(waiting=8, source_failures=9))
    for number in range(8):
        guard.failed(f"bad{number}", "m")
    check.assertEqual([guard.enter(f"bad{number}") for number in range(8)].count(True), 6)
    check.assertEqual([guard.enter("new"), guard.enter("new"), guard.enter("other")], [True, False, True])


@pytest.mark.parametrize(
    "attempt",
    [
        {"user": "a@example.invalid", "password": GOOD, "authz": "b@example.invalid"},
        {"user": "a\nb", "password": GOOD},
        {"user": "a@example.invalid", "password": "x" * 1025},
    ],
)
def test_a_refused_credential_counts_against_its_source(dovecot, attempt):
    subject = checker(dovecot)
    request_body = json.dumps({**attempt, "rip": "192.0.2.1"}).encode()
    check.assertEqual([subject.check(request_body) for _ in range(11)], [DENIED] * 10 + [UNAVAILABLE])
    check.assertEqual(dovecot.connections, 0)


def test_the_delay_is_part_of_the_one_deadline(dovecot):
    dovecot.answer = b""
    dovecot.hold = 2.0
    subject = Checker(dovecot.server_address, Limits(account_failures=0, account_delay=0.4, deadline=0.6))
    began = time.monotonic()
    check.assertEqual(subject.check(body()), UNAVAILABLE)
    check.assertLess(time.monotonic() - began, 0.9)


def test_a_thread_that_cannot_start_gives_its_slot_back(https_server, monkeypatch):
    started = []

    def refuse(*args):
        started.append(args)
        raise RuntimeError

    monkeypatch.setattr(socketserver.ThreadingMixIn, "process_request", refuse)
    attempts = https_server.checker.limits.connections + 1
    for _ in range(attempts):
        with socket.socket() as request, contextlib.suppress(RuntimeError):
            https_server.process_request(request, ("127.0.0.1", 1))
    check.assertEqual(len(started), attempts)


def test_the_longest_penalty_still_leaves_room_to_count_a_denial():
    # Dovecot delays a penalised source by up to 15 s; a denial arriving after the deadline is not counted.
    limits = Limits()
    check.assertLessEqual(limits.account_delay + 15.0, limits.deadline - 2.0)
