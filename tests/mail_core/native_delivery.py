#!/usr/bin/env python3
#
# tests/mail_core/native_delivery.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Synthetic native transport/SQL adoption checks inside one network-isolated product container."""

import argparse
import errno
import hashlib
import imaplib
import json
import logging
import os
import re
import signal
import smtplib
import socket
import socketserver
import statistics
import struct
import subprocess
import time
import unittest
import uuid
from compression import zstd
from email import policy
from email.parser import BytesParser
from pathlib import Path

MANAGER_UID = 10001
KUMO_UID = 10010
MAX_FRAME = 65536
SMTP_OK = 250
SMTP_REJECT = 550
TRANSIENT_CLASS = 4
MAX_LOG_BYTES = 32 * 1024 * 1024
OBSERVATION_SECONDS = 45
# KumoMTA serves a failed queue resolution for 60 s; the hand-over backs off for up to 30 s.
RECOVERY_SECONDS = 120
DOMAIN = "mail.example.test"
TERMINAL_RECIPIENT = f"missing-dovecot@{DOMAIN}"
OUTAGE_ID = "<outage-recovery@mail.example.test>"
MIXED_ID = "<mixed-disposition@mail.example.test>"
PARTIAL_ID = "<partial-recovery@mail.example.test>"
SIEVE_ID = "<sieve-fileinto@mail.example.test>"
QUOTA_ID = "<quota-recovery@mail.example.test>"
FIXTURE_STATE = Path("/run/jfm-fixture")
check = unittest.TestCase()
log = logging.getLogger("native_delivery")
ADDRESSES = (f"first@{DOMAIN}", f"second@{DOMAIN}")
MESSAGE = (
    b"From: sender@sender.example.test\r\nTo: first@mail.example.test\r\n"
    b"Subject: Native delivery fixture\r\nMessage-ID: <native-delivery@mail.example.test>\r\n"
    b"MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"
    b"Native LMTP body: preserved bytes.\r\n"
)


def broker_call(operation: str, params: dict) -> dict:
    body = json.dumps(
        {
            "protocol": 1,
            "request_id": uuid.uuid4().hex,
            "operation": operation,
            "deadline_ms": 15000,
            "idempotency_key": uuid.uuid4().hex,
            "params": params,
        }
    ).encode()
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(20)
        client.connect("/run/jfm/broker/broker.sock")
        client.sendall(struct.pack("!I", len(body)) + body)
        header = receive(client, 4)
        size = struct.unpack("!I", header)[0]
        check.assertLessEqual(size, MAX_FRAME)
        response = json.loads(receive(client, size))
        check.assertEqual(response["status"], "succeeded", response)
        return response["result"]


def receive(client: socket.socket, size: int) -> bytes:
    result = bytearray()
    while len(result) < size:
        chunk = client.recv(size - len(result))
        check.assertTrue(chunk, "Broker closed before the complete frame")
        result.extend(chunk)
    return bytes(result)


def digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def install(engine: str, filename: str, data: dict, generation: int = 1) -> dict:
    lock = json.loads(Path("/usr/share/jfm/engine-artifacts.json").read_text())
    directory = Path("/var/lib/jfm/staging/manager") / uuid.uuid4().hex
    directory.mkdir(mode=0o700)
    content = json.dumps(data).encode()
    (directory / filename).write_bytes(content)
    (directory / filename).chmod(0o600)
    manifest = json.dumps(
        {
            "schema_version": 1,
            "engine": engine,
            "engine_version": lock["engines"][engine]["version"],
            "generation": generation,
            "desired_revision": generation,
            "created_at": "2026-12-23T00:00:00Z",
            "files": [{"path": filename, "size": len(content), "digest": digest(content)}],
        }
    ).encode()
    (directory / "manifest.json").write_bytes(manifest)
    (directory / "manifest.json").chmod(0o600)
    return broker_call(
        "generation.install",
        {
            "engine": engine,
            "artifact": {"artifact_id": directory.name, "digest": digest(manifest)},
            "generation": generation,
            "expected_generation": generation - 1,
        },
    )


def stage() -> None:
    check.assertEqual(os.getuid(), MANAGER_UID, "Stage as the real manager identity")
    credential = uuid.uuid4().hex
    credential_file = Path("/var/lib/jfm/staging/manager/fixture-credential")
    credential_file.write_text(credential)
    credential_file.chmod(0o600)
    result = subprocess.run(
        ["/usr/bin/doveadm", "pw", "-s", "ARGON2ID"],
        input=f"{credential}\n{credential}\n",
        capture_output=True,
        text=True,
        check=True,
        timeout=10,
    )
    verifier = result.stdout.strip()
    users = [
        {
            "tenant_id": "tenant1",
            "mailbox_id": f"mailbox{index}",
            "address": address,
            "password_hash": verifier,
            "quota_bytes": 1024 * 1024,
        }
        for index, address in enumerate(ADDRESSES, 1)
    ]
    users_file = Path("/var/lib/jfm/staging/manager/fixture-users.json")
    users_file.write_text(json.dumps({"users": users}))
    users_file.chmod(0o600)
    check.assertEqual(install("dovecot", "users.json", {"users": users})["generation"], 1)
    result = install(
        "kumomta",
        "policy.json",
        {
            "domains": [{"name": DOMAIN, "tenant_id": "tenant1"}],
            "recipients": [
                *[{"address": address, "tenant_id": "tenant1", "targets": [address]} for address in ADDRESSES],
                {"address": f"foreign@{DOMAIN}", "tenant_id": "tenant2", "targets": [f"foreign@{DOMAIN}"]},
                {"address": f"alias@{DOMAIN}", "tenant_id": "tenant1", "targets": [ADDRESSES[0]]},
                {"address": TERMINAL_RECIPIENT, "tenant_id": "tenant1", "targets": [TERMINAL_RECIPIENT]},
            ],
            "required_tls_domains": [],
            "max_message_bytes": 1024 * 1024,
        },
    )
    check.assertEqual(result["generation"], 1)
    log.info("Manager-staged generations installed through the real broker")


def decode_records(data: bytes) -> list[dict]:
    """Read complete JSON lines even in an open, partially written native zstd frame."""
    check.assertLessEqual(len(data), MAX_LOG_BYTES, "Native log segment exceeds fixture read budget")
    output = bytearray()
    while data:
        decoder = zstd.ZstdDecompressor()
        output.extend(decoder.decompress(data, max_length=MAX_LOG_BYTES + 1 - len(output)))
        check.assertLessEqual(len(output), MAX_LOG_BYTES, "Decompressed log exceeds fixture read budget")
        if not decoder.eof:
            check.assertTrue(decoder.needs_input, "Native log exceeds decompression budget")
            break
        data = decoder.unused_data
    return [json.loads(line) for line in output.split(b"\n")[:-1] if line]


def message_records(message_id: str) -> list[dict]:
    result = []
    for path in sorted(Path("/var/log/kumomta").glob("*")):
        if path.is_file():
            for record in decode_records(path.read_bytes()):
                headers = {key.lower(): value for key, value in record.get("headers", {}).items()}
                value = headers.get("message-id")
                if value in (message_id, [message_id]):
                    result.append(record)
    return result


def recipients(record: dict) -> set[str]:
    value = record["recipient"]
    return {value} if isinstance(value, str) else set(value)


def wait_records(message_id: str, expected: dict[str, set[str]]) -> list[dict]:
    deadline = time.monotonic() + OBSERVATION_SECONDS
    last = []
    while time.monotonic() < deadline:
        last = message_records(message_id)
        observed = {
            kind: set().union(*(recipients(record) for record in last if record["type"] == kind)) for kind in expected
        }
        if all(wanted <= observed[kind] for kind, wanted in expected.items()):
            return last
        time.sleep(0.2)  # Poll native durable disposition logs, not elapsed-time success.
    message = f"Missing native dispositions for {message_id}: expected={expected}, last={last}"
    raise AssertionError(message)


def submit(message_id: str, targets: tuple[str, ...]) -> None:
    message = MESSAGE.replace(b"<native-delivery@mail.example.test>", message_id.encode())
    with smtplib.SMTP("127.0.0.1", 2525, timeout=10) as smtp:
        smtp.ehlo()
        # Null reverse-path keeps DSN generation out of this transport-only scenario.
        check.assertEqual(smtp.sendmail("", targets, message), {})


def check_imap_message(message_id: str, targets: tuple[str, ...]) -> None:
    credential = Path("/var/lib/jfm/staging/manager/fixture-credential").read_text()
    expected = MESSAGE.replace(b"<native-delivery@mail.example.test>", message_id.encode()).split(b"\r\n\r\n", 1)[1]
    for address in targets:
        with imaplib.IMAP4("127.0.0.1", 1143, timeout=5) as imap:
            check.assertEqual(imap.login(address, credential)[0], "OK")
            check.assertEqual(imap.select("INBOX")[0], "OK")
            status, ids = imap.search(None, "HEADER", "Message-ID", f'"{message_id}"')
            check.assertEqual(status, "OK")
            check.assertEqual(len(ids[0].split()), 1, f"Missing or duplicate IMAP delivery for {address}")
            status, data = imap.fetch(ids[0], "(BODY.PEEK[])")
            check.assertEqual(status, "OK")
            content = next(item[1] for item in data if isinstance(item, tuple))
            check.assertEqual(content.split(b"\r\n\r\n", 1)[1], expected)


def outage_accept() -> None:
    # A stopped Dovecot can leave its socket inode behind; prove the real listener is unavailable.
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(2)
        with check.assertRaises((ConnectionRefusedError, FileNotFoundError)):
            client.connect("/run/jfm/lmtp/lmtp")
    submit(OUTAGE_ID, ADDRESSES)
    records = wait_records(OUTAGE_ID, {"Reception": set(ADDRESSES), "TransientFailure": set(ADDRESSES)})
    check.assertFalse(any(record["type"] in {"Delivery", "Bounce", "Expiration"} for record in records))
    state = {"accepted_ids": sorted({record["id"] for record in records if record["type"] == "Reception"})}
    Path("/var/lib/jfm/staging/manager/outage-observation.json").write_text(json.dumps(state))
    log.info("SMTP acknowledged while Dovecot down; native transient failures retain both recipients")


def outage_recover() -> None:
    records = wait_records(OUTAGE_ID, {"Delivery": set(ADDRESSES)})
    accepted = set(json.loads(Path("/var/lib/jfm/staging/manager/outage-observation.json").read_text())["accepted_ids"])
    deliveries = [record for record in records if record["type"] == "Delivery"]
    check.assertTrue(
        all(record["id"] in accepted for record in deliveries), "Recovered spool IDs must match acceptance"
    )
    for address in ADDRESSES:
        check.assertEqual(
            sum(address in recipients(record) for record in deliveries), 1, "Duplicate successful disposition"
        )
    check_imap_message(OUTAGE_ID, ADDRESSES)
    log.info("After Kumo restart and Dovecot recovery, accepted spool IDs delivered once and IMAP bodies match")


def mixed_disposition() -> None:
    submit(MIXED_ID, (*ADDRESSES, TERMINAL_RECIPIENT))
    records = wait_records(MIXED_ID, {"Delivery": set(ADDRESSES), "Bounce": {TERMINAL_RECIPIENT}})
    for address in ADDRESSES:
        check.assertEqual(sum(address in recipients(r) for r in records if r["type"] == "Delivery"), 1)
        check.assertFalse(any(address in recipients(r) for r in records if r["type"] == "Bounce"))
    failed = [r for r in records if r["type"] == "Bounce" and TERMINAL_RECIPIENT in recipients(r)]
    check.assertEqual(len(failed), 1)
    check.assertEqual(failed[0]["response"]["code"] // 100, 5)
    check.assertFalse(any(TERMINAL_RECIPIENT in recipients(r) for r in records if r["type"] == "Delivery"))
    check_imap_message(MIXED_ID, ADDRESSES)
    # Recheck prior success after later traffic to catch a resend of the recovered recipients.
    check_imap_message(OUTAGE_ID, ADDRESSES)
    log.info("Native LMTP: healthy recipients delivered, missing Dovecot user terminal 5xx, no recipient resend")


def partial_recovery() -> None:
    mailbox = Path("/var/lib/jfm/mail/tenant1/mailbox2")
    info = mailbox.stat()
    try:
        # A real storage access failure for one mailbox must not turn another recipient into a retry.
        mailbox.chmod(0)
        os.chown(mailbox, 0, 0)
        submit(PARTIAL_ID, ADDRESSES)
        records = wait_records(PARTIAL_ID, {"Delivery": {ADDRESSES[0]}, "TransientFailure": {ADDRESSES[1]}})
        check.assertFalse(any(r["type"] == "Bounce" for r in records), "Temporary mailbox failure cannot be terminal")
        check.assertFalse(any(ADDRESSES[1] in recipients(r) for r in records if r["type"] == "Delivery"))
        deferred = [r for r in records if r["type"] == "TransientFailure" and ADDRESSES[1] in recipients(r)]
        check.assertTrue(all(r["response"]["code"] // 100 == TRANSIENT_CLASS for r in deferred), deferred)
    finally:
        os.chown(mailbox, info.st_uid, info.st_gid)
        mailbox.chmod(info.st_mode & 0o7777)
    records = wait_records(PARTIAL_ID, {"Delivery": set(ADDRESSES)})
    for address in ADDRESSES:
        check.assertEqual(sum(address in recipients(r) for r in records if r["type"] == "Delivery"), 1)
    check_imap_message(PARTIAL_ID, ADDRESSES)
    log.info("Per-recipient native LMTP 4xx recovers without re-delivering the already successful recipient")


def prepare_sieve() -> None:
    home = Path("/var/lib/jfm/mail/tenant1/mailbox1")
    check.assertEqual(os.getuid(), home.stat().st_uid, "Sieve fixture must use the owning vmail identity")
    scripts = home / "sieve"
    scripts.mkdir(mode=0o700, exist_ok=True)
    script = scripts / "fixture.sieve"
    script.write_text(
        'require ["fileinto", "mailbox"];\n'
        'if header :is "Message-ID" "<sieve-fileinto@mail.example.test>" {\n'
        '  fileinto :create "Filed"; stop;\n}\n'
    )
    script.chmod(0o600)
    subprocess.run(
        ["/usr/bin/sievec", "/var/lib/jfm/mail/tenant1/mailbox1/sieve/fixture.sieve"],
        check=True,
        capture_output=True,
        text=True,
        timeout=10,
    )
    (home / ".dovecot.sieve").symlink_to("sieve/fixture.sieve")
    log.info("Synthetic fileinto script compiled and activated by vmail")


def sieve_fileinto() -> None:
    active = Path("/var/lib/jfm/mail/tenant1/mailbox1/.dovecot.sieve")
    try:
        submit(SIEVE_ID, (ADDRESSES[0],))
        wait_records(SIEVE_ID, {"Delivery": {ADDRESSES[0]}})
        credential = Path("/var/lib/jfm/staging/manager/fixture-credential").read_text()
        with imaplib.IMAP4("127.0.0.1", 1143, timeout=5) as imap:
            check.assertEqual(imap.login(ADDRESSES[0], credential)[0], "OK")
            check.assertEqual(imap.select("Filed")[0], "OK")
            status, ids = imap.search(None, "HEADER", "Message-ID", f'"{SIEVE_ID}"')
            check.assertEqual(status, "OK")
            check.assertEqual(len(ids[0].split()), 1)
            status, data = imap.fetch(ids[0], "(BODY.PEEK[])")
            check.assertEqual(status, "OK")
            content = next(item[1] for item in data if isinstance(item, tuple))
            check.assertEqual(content.split(b"\r\n\r\n", 1)[1], MESSAGE.split(b"\r\n\r\n", 1)[1])
            check.assertEqual(imap.select("INBOX")[0], "OK")
            status, ids = imap.search(None, "HEADER", "Message-ID", f'"{SIEVE_ID}"')
            check.assertEqual(status, "OK")
            check.assertEqual(ids[0], b"", "fileinto must not also deliver to INBOX")
    finally:
        active.unlink(missing_ok=True)
    log.info("Native Pigeonhole fileinto: compiled owner script, target IMAP folder and preserved body verified")


def change_quota(limited: bool) -> None:
    check.assertEqual(os.getuid(), MANAGER_UID)
    data = json.loads(Path("/var/lib/jfm/staging/manager/fixture-users.json").read_text())
    data["users"][1]["quota_bytes"] = 1024 if limited else 1024 * 1024
    generation = 2 if limited else 3
    check.assertEqual(install("dovecot", "users.json", data, generation)["generation"], generation)
    log.info("Mailbox quota revision installed through manager staging and broker: generation=%s", generation)


def quota_storage(response: list[list[bytes]]) -> tuple[int, int]:
    """Extract observed IMAP STORAGE values in KiB, not the desired projection value."""
    values = [value for group in response for value in group if isinstance(value, bytes)]
    matches = [re.search(rb"\bSTORAGE (\d+) (\d+)\b", value) for value in values]
    found = [match for match in matches if match is not None]
    check.assertEqual(len(found), 1, f"Expected one observed STORAGE root: {response}")
    return int(found[0][1]), int(found[0][2])


def quota_failure() -> None:
    credential = Path("/var/lib/jfm/staging/manager/fixture-credential").read_text()
    with imaplib.IMAP4("127.0.0.1", 1143, timeout=5) as imap:
        check.assertEqual(imap.login(ADDRESSES[1], credential)[0], "OK")
        status, quota = imap.getquotaroot("INBOX")
        check.assertEqual(status, "OK")
        usage, limit = quota_storage(quota)
        check.assertEqual(limit, 1, "Dovecot must adopt the 1 KiB quota from the installed generation")
        check.assertGreater(usage, limit, "Fixture mailbox must already exceed the constrained quota")
        log.info("Native IMAP quota before constrained delivery: %s", quota)
    submit(QUOTA_ID, ADDRESSES)
    records = wait_records(QUOTA_ID, {"Delivery": {ADDRESSES[0]}, "TransientFailure": {ADDRESSES[1]}})
    deferred = [r for r in records if r["type"] == "TransientFailure" and ADDRESSES[1] in recipients(r)]
    check.assertTrue(deferred)
    check.assertTrue(all(r["response"]["code"] // 100 == TRANSIENT_CLASS for r in deferred))
    check.assertTrue(any("quota" in r["response"]["content"].lower() for r in deferred), deferred)
    check.assertFalse(any(r["type"] == "Bounce" for r in records))
    check.assertFalse(any(ADDRESSES[1] in recipients(r) for r in records if r["type"] == "Delivery"))
    check_imap_message(QUOTA_ID, (ADDRESSES[0],))
    log.info("Native quota exceeded: only affected recipient deferred, healthy recipient delivered")


def quota_recovery() -> None:
    records = wait_records(QUOTA_ID, {"Delivery": set(ADDRESSES)})
    for address in ADDRESSES:
        check.assertEqual(sum(address in recipients(r) for r in records if r["type"] == "Delivery"), 1)
    check_imap_message(QUOTA_ID, ADDRESSES)
    credential = Path("/var/lib/jfm/staging/manager/fixture-credential").read_text()
    with imaplib.IMAP4("127.0.0.1", 1143, timeout=5) as imap:
        check.assertEqual(imap.login(ADDRESSES[1], credential)[0], "OK")
        status, quota = imap.getquotaroot("INBOX")
        check.assertEqual(status, "OK")
        usage, limit = quota_storage(quota)
        check.assertEqual(limit, 1024, "Dovecot must observe the 1 MiB quota increase")
        check.assertGreater(usage, 0)
        check.assertLess(usage, limit)
    # Native administrative readback, independent of the stored SQL quota value.
    output = subprocess.run(
        ["/usr/bin/doveadm", "-c", "/etc/jfm/dovecot/dovecot.conf", "quota", "get", "-u", "second@mail.example.test"],
        capture_output=True,
        text=True,
        check=True,
        timeout=10,
    ).stdout
    log.info("Native Dovecot quota usage after recovery:\n%s", output.strip())
    check.assertIn("STORAGE", output)
    log.info("Quota increase adopted by Dovecot; queued recipient delivered once, successful recipient not resent")


def mailbox_reports(address: str) -> list:
    credential = Path("/var/lib/jfm/staging/manager/fixture-credential").read_text()
    result = []
    with imaplib.IMAP4("127.0.0.1", 1143, timeout=5) as imap:
        check.assertEqual(imap.login(address, credential)[0], "OK")
        check.assertEqual(imap.select("INBOX")[0], "OK")
        status, ids = imap.search(None, "HEADER", "Content-Type", '"multipart/report"')
        check.assertEqual(status, "OK")
        for identifier in ids[0].split():
            status, data = imap.fetch(identifier, "(BODY.PEEK[])")
            check.assertEqual(status, "OK")
            body = next(item[1] for item in data if isinstance(item, tuple))
            result.append(BytesParser(policy=policy.default).parsebytes(body))
    return result


class SinkHandler(socketserver.StreamRequestHandler):
    """Minimal SMTP receiver that records each report addressed to the external fixture domain."""

    def handle(self) -> None:
        self.wfile.write(b"220 sink ESMTP\r\n")
        sender = None
        while line := self.rfile.readline(MAX_FRAME):
            verb = line[:4].upper()
            if verb == b"DATA":
                self.wfile.write(b"354 go\r\n")
                data = bytearray()
                while (part := self.rfile.readline(MAX_FRAME)) not in (b".\r\n", b""):
                    data.extend(part.removeprefix(b"."))
                    check.assertLessEqual(len(data), MAX_LOG_BYTES)
                name = uuid.uuid4().hex
                (FIXTURE_STATE / "sink" / f"{name}.tmp").write_bytes(sender + b"\n" + data)
                (FIXTURE_STATE / "sink" / f"{name}.tmp").rename(FIXTURE_STATE / "sink" / f"{name}.eml")
            if verb == b"MAIL":
                sender = line.strip()
            self.wfile.write(b"221 bye\r\n" if verb == b"QUIT" else b"250 ok\r\n")
            if verb == b"QUIT":
                return


def sink() -> None:
    (FIXTURE_STATE / "sink").mkdir(exist_ok=True)
    path = FIXTURE_STATE / "sink.sock"
    path.unlink(missing_ok=True)
    with socketserver.ThreadingUnixStreamServer(str(path), SinkHandler) as server:
        path.chmod(0o666)
        server.serve_forever()


def sink_reports(message_id: str) -> list:
    result = []
    for path in (FIXTURE_STATE / "sink").glob("*.eml"):
        envelope, data = path.read_bytes().split(b"\n", 1)
        if message_id.encode() in data:
            check.assertTrue(envelope.upper().startswith(b"MAIL FROM:<>"), "Report envelope sender must be null")
            result.append(BytesParser(policy=policy.default).parsebytes(data))
    return result


def count(name: str) -> int:
    path = FIXTURE_STATE / name
    return path.stat().st_size if path.exists() else 0


def wait_for(condition, what: str, seconds: int = OBSERVATION_SECONDS) -> None:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if condition():
            return
        time.sleep(0.2)  # Observe real engine state, not elapsed-time success.
    raise AssertionError(what)


def route(*, is_open: bool) -> None:
    flag = FIXTURE_STATE / "route-open"
    if is_open:
        flag.touch(mode=0o644)
    else:
        flag.unlink(missing_ok=True)


def kumo_pid() -> str:
    return subprocess.run(
        ["/usr/local/bin/supervisorctl", "-c", "/etc/jfm/supervisord.conf", "pid", "kumod"],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    ).stdout.strip()


def kumo_listening() -> bool:
    try:
        with smtplib.SMTP("127.0.0.1", 2525, timeout=2) as smtp:
            return smtp.noop()[0] == SMTP_OK
    except OSError:
        return False


def restart_kumo(*, kill: bool) -> None:
    previous = kumo_pid()
    check.assertNotIn(previous, ("", "0"))
    if kill:
        os.kill(int(previous), signal.SIGKILL)  # Supervisor autorestarts the unexpected exit.
    else:
        subprocess.run(
            ["/usr/local/bin/supervisorctl", "-c", "/etc/jfm/supervisord.conf", "restart", "kumod"],
            capture_output=True,
            check=True,
            timeout=120,
        )
    wait_for(lambda: kumo_pid() not in (previous, "0", "") and kumo_listening(), "kumod did not come back")


def send(message_id: str, sender: str, target: str = TERMINAL_RECIPIENT, *, expire: bool = False) -> None:
    message = MESSAGE.replace(b"<native-delivery@mail.example.test>", message_id.encode())
    if expire:
        message = b"X-Fixture: expire\r\n" + message
    with smtplib.SMTP("127.0.0.1", 2525, timeout=10) as smtp:
        smtp.ehlo()
        check.assertEqual(smtp.sendmail(sender, (target,), message), {})


def check_report(report, message_id: str, recipient: str, status_prefix: str) -> None:
    check.assertEqual(report.get_content_type(), "multipart/report")
    check.assertEqual(report.get_param("report-type"), "delivery-status")
    statuses = [part for part in report.walk() if part.get_content_type() == "message/delivery-status"]
    check.assertEqual(len(statuses), 1)
    failed = [part for part in statuses[0].get_payload() if part.get("Final-Recipient")]
    check.assertEqual(len(failed), 1)
    check.assertIn(recipient, failed[0]["Final-Recipient"])
    check.assertEqual(failed[0]["Action"], "failed")
    check.assertTrue(failed[0]["Status"].startswith(status_prefix), failed[0]["Status"])
    check.assertIn(message_id.encode(), report.as_bytes(), "Report must carry the original headers")
    check.assertNotIn(b"Native LMTP body", report.as_bytes(), "Headers-only report must not copy the body")


def settle(seconds: int = 8) -> None:
    time.sleep(seconds)  # Bounded window covering several fixture retry intervals for unwanted extra reports.


def delivery_reports() -> None:
    for address in ADDRESSES:
        check.assertEqual(mailbox_reports(address), [], "Null sender must not create a report loop")

    local_id = "<report-local@mail.example.test>"
    send(local_id, ADDRESSES[0])
    wait_for(lambda: len(mailbox_reports(ADDRESSES[0])) == 1, "Local sender report missing")
    check_report(mailbox_reports(ADDRESSES[0])[0], local_id, TERMINAL_RECIPIENT, "5.")
    log.info("PASS bounce: one RFC 3464 report delivered to the local sender via LMTP/IMAP")

    odd = (
        b"Message-ID: <report-malformed@mail.example.test>\r\nSubject: \xff\xfe raw\r\n"
        b"Content-Type: multipart/mixed; boundary=\r\nbroken header line\r\n\r\n--\r\nNative LMTP body\r\n"
    )
    with smtplib.SMTP("127.0.0.1", 2525, timeout=10) as smtp:
        smtp.ehlo()
        check.assertEqual(smtp.sendmail(ADDRESSES[1], (TERMINAL_RECIPIENT,), odd), {})
    wait_for(lambda: len(mailbox_reports(ADDRESSES[1])) == 1, "Malformed original blocked its report")
    log.info("PASS malformed MIME original still produces its report")

    builds = count("builds")
    send("<report-null@mail.example.test>", "")
    send("<expired-null@mail.example.test>", "", ADDRESSES[0], expire=True)
    wait_records("<report-null@mail.example.test>", {"Bounce": {TERMINAL_RECIPIENT}})
    wait_records("<expired-null@mail.example.test>", {"Expiration": {ADDRESSES[0]}})
    check.assertEqual(count("builds"), builds + 2, "Both null-sender failures must reach the generator")
    log.info("PASS null sender: bounce and expiration produce no report")

    route(is_open=True)
    expired_id = "<expired@mail.example.test>"
    send(expired_id, "origin@pending.example.test", ADDRESSES[0], expire=True)
    wait_for(lambda: sink_reports(expired_id), "Expiration report missing")
    settle()
    check.assertEqual(len(sink_reports(expired_id)), 1)
    check_report(sink_reports(expired_id)[0], expired_id, ADDRESSES[0], "5.4.7")
    log.info("PASS expiration: exactly one 5.4.7 report")

    # A fresh process has no resolved queue for the pending domain, so its resolution can fail.
    restart_kumo(kill=False)
    route(is_open=False)
    recover_id = "<recover@mail.example.test>"
    refusals = count("refusals")
    send(recover_id, "origin@pending.example.test")
    wait_for(lambda: count("refusals") > refusals, "Report injection did not fail")
    settle(5)  # Several hand-over retries must fail while the route stays closed.
    check.assertEqual(sink_reports(recover_id), [])
    route(is_open=True)
    wait_for(lambda: sink_reports(recover_id), "Report not recovered after the route returned", RECOVERY_SECONDS)
    wait_records(recover_id, {"Bounce": {TERMINAL_RECIPIENT}})
    restart_kumo(kill=False)
    settle()
    check.assertEqual(len(sink_reports(recover_id)), 1, "Recovered report must not repeat")
    check.assertEqual(len(mailbox_reports(ADDRESSES[0])), 1, "Earlier report must not repeat after restart")
    log.info("PASS injection failure then recovery: exactly one report, no repeat after restart")


def blocked_report(message_id: str, **options) -> None:
    route(is_open=False)
    refusals = count("refusals")
    send(message_id, "origin@pending.example.test", **options)
    wait_for(lambda: count("refusals") > refusals, "Report injection did not fail")


def recovered_count(message_id: str, builds_before: int) -> int:
    route(is_open=True)
    wait_for(lambda: sink_reports(message_id), f"Report lost for {message_id}", RECOVERY_SECONDS)
    # A restart re-enumerates report copies saved by attempts that ended before queue ownership.
    restart_kumo(kill=False)
    settle()
    found = len(sink_reports(message_id))
    restart_kumo(kill=False)
    settle(4)
    check.assertEqual(len(sink_reports(message_id)), found, "Delivered report repeated")
    check.assertLessEqual(found, count("builds") - builds_before, "More copies than hand-over attempts")
    return found


def delivery_report_crashes() -> None:
    restart_kumo(kill=False)
    message_id = "<kill-blocked@mail.example.test>"
    builds = count("builds")
    blocked_report(message_id)
    refusals = count("refusals")
    restart_kumo(kill=True)
    wait_for(lambda: count("refusals") > refusals, "Original not reprocessed after kill")
    found = recovered_count(message_id, builds)
    log.info("PASS SIGKILL while injection fails: report survives, %d copies", found)

    message_id = "<stop-blocked@mail.example.test>"
    builds = count("builds")
    blocked_report(message_id)
    started = time.monotonic()
    restart_kumo(kill=False)
    elapsed = time.monotonic() - started
    found = recovered_count(message_id, builds)
    log.info("PASS graceful restart while injection fails (%.0fs): report survives, %d copies", elapsed, found)

    message_id = "<watchdog@mail.example.test>"
    (FIXTURE_STATE / "short-watchdog").touch(mode=0o644)
    restart_kumo(kill=False)
    builds = count("builds")
    blocked_report(message_id)
    wait_for(lambda: count("builds") >= builds + 2, "Watchdog did not hand the original back", RECOVERY_SECONDS)
    (FIXTURE_STATE / "short-watchdog").unlink()
    found = recovered_count(message_id, builds)
    attempts = count("builds") - builds
    log.info("PASS watchdog abort while injection fails: %d attempts, %d copies", attempts, found)

    message_id = "<expired-blocked@mail.example.test>"
    builds = count("builds")
    blocked_report(message_id, target=ADDRESSES[0], expire=True)
    settle()
    found = recovered_count(message_id, builds)
    log.info("PASS expiration while injection fails: report survives, %d copies", found)

    # The report is queued but cannot be delivered yet when the process dies.
    message_id = "<kill-queued@mail.example.test>"
    (FIXTURE_STATE / "sink.sock").rename(FIXTURE_STATE / "sink.hidden")
    route(is_open=True)
    send(message_id, "origin@pending.example.test")
    wait_records(message_id, {"Bounce": {TERMINAL_RECIPIENT}})
    restart_kumo(kill=True)
    (FIXTURE_STATE / "sink.hidden").rename(FIXTURE_STATE / "sink.sock")
    wait_for(lambda: sink_reports(message_id), "Queued report lost by kill")
    settle()
    log.info("PASS SIGKILL after the report was queued: %d copies", len(sink_reports(message_id)))
    check.assertEqual(len(sink_reports(message_id)), 1)


def delivery_report_safety() -> None:
    """Measure whether an unrouteable reverse path occupies a shared delivery slot."""
    flag = FIXTURE_STATE / "single-slot"
    flag.touch(mode=0o644)
    restart_kumo(kill=True)
    with smtplib.SMTP("127.0.0.1", 2525, timeout=10) as smtp:
        smtp.ehlo()
        for invalid in (b"MAIL FROM:<a@@bad.example.test>\r\n", b"MAIL FROM:<a@>\r\n"):
            smtp.send(invalid)
            code, _ = smtp.getreply()
            check.assertEqual(code // 100, 5, "Invalid reverse path was accepted")
            smtp.rset()
    blocked_id = "<unrouteable-sender@mail.example.test>"
    send(blocked_id, "origin@unrouteable.example.test")
    time.sleep(3)  # Give the synchronous terminal hook one native injection/backoff attempt.
    # A healthy direct recipient shares the same LMTP ready queue as the blocked report's original.
    healthy_delivery_id = "<healthy-direct-after-unrouteable@mail.example.test>"
    send(healthy_delivery_id, "", ADDRESSES[0])
    started = time.monotonic()
    time.sleep(5)  # Measured progress window covering several fixture retry intervals.
    observed = message_records(healthy_delivery_id)
    blocked = message_records(blocked_id)
    received = any(row["type"] == "Reception" for row in observed)
    delivered = any(row["type"] == "Delivery" for row in observed)
    check.assertTrue(received, "Healthy control was not accepted; the blocking probe is invalid")
    result = {
        "accepted_control": received,
        "delivered_control": delivered,
        "window_seconds": time.monotonic() - started,
        "blocked_records": blocked,
        "control_records": observed,
    }
    (FIXTURE_STATE / "dsn-safety.json").write_text(json.dumps(result, indent=2))
    log.info(
        "DSN safety observation: accepted=%s delivered=%s window=%.2fs", received, delivered, result["window_seconds"]
    )
    check.assertTrue(delivered, "Unrouteable sender blocked a healthy recipient's shared LMTP slot")
    check.assertTrue(any(row["type"] == "Bounce" for row in blocked), "Original still waits for report ownership")
    check.assertEqual(count("builds"), 1, "Unrouteable report was generated more than once")
    check_imap_message(healthy_delivery_id, (ADDRESSES[0],))


def spool_benchmark() -> None:
    """Measure native synchronous writes and process-crash recovery, not host power loss."""
    sample_count = 20
    payload_bytes = 4 * 1024
    flag = FIXTURE_STATE / "flush-enabled"
    (FIXTURE_STATE / "spool-benchmark").touch(mode=0o644)
    accepted = []
    samples = []
    subprocess.run(
        ["/usr/local/bin/supervisorctl", "-c", "/etc/jfm/supervisord.conf", "stop", "dovecot"],
        check=True,
        capture_output=True,
        timeout=30,
    )
    for repetition in range(3):
        for flush in (False, True):
            if flush:
                flag.touch(mode=0o644)
            else:
                flag.unlink(missing_ok=True)
            restart_kumo(kill=False)
            latencies = []
            with smtplib.SMTP("127.0.0.1", 2525, timeout=20) as smtp:
                smtp.ehlo()
                for index in range(sample_count):
                    message_id = f"<flush-{repetition}-{flush}-{index}@mail.example.test>"
                    header = MESSAGE.split(b"\r\n\r\n", 1)[0].replace(
                        b"<native-delivery@mail.example.test>",
                        message_id.encode(),
                    )
                    # Short RFC-compliant lines keep transport identical in both modes.
                    body = (b"synthetic durability payload " + b"x" * 35 + b"\r\n") * (payload_bytes // 64)
                    started = time.perf_counter()
                    check.assertEqual(smtp.sendmail("", (ADDRESSES[0],), header + b"\r\n\r\n" + body), {})
                    latencies.append(time.perf_counter() - started)
                    accepted.append(message_id)
            samples.append(
                {
                    "flush": flush,
                    "repetition": repetition,
                    "messages": sample_count,
                    "payload_bytes": len(body),
                    "seconds": sum(latencies),
                    "median_ack_ms": statistics.median(latencies) * 1000,
                    "p95_ack_ms": sorted(latencies)[int(0.95 * sample_count) - 1] * 1000,
                    "messages_per_second": sample_count / sum(latencies),
                }
            )

    # Ensure Supervisor has observed startsecs before injecting one actual process crash.
    def supervisor_running() -> bool:
        result = subprocess.run(
            ["/usr/local/bin/supervisorctl", "-c", "/etc/jfm/supervisord.conf", "status", "kumod"],
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
        )
        return result.returncode == 0 and "RUNNING" in result.stdout

    wait_for(supervisor_running, "Supervisor did not observe Kumo RUNNING before crash")
    restart_kumo(kill=True)
    subprocess.run(
        ["/usr/local/bin/supervisorctl", "-c", "/etc/jfm/supervisord.conf", "start", "dovecot"],
        check=True,
        capture_output=True,
        timeout=30,
    )
    for message_id in accepted:
        rows = wait_records(message_id, {"Delivery": {ADDRESSES[0]}})
        check.assertEqual(sum(row["type"] == "Delivery" for row in rows), 1)
        check.assertEqual(len({row["id"] for row in rows}), 1)
    result = {"samples": samples, "accepted": len(accepted), "recovered": len(accepted), "power_loss_proven": False}
    (FIXTURE_STATE / "spool-benchmark.json").write_text(json.dumps(result, indent=2))
    for flush in (False, True):
        selected = [sample for sample in samples if sample["flush"] == flush]
        log.info(
            "Spool flush=%s: median throughput=%.1f messages/s, median ACK=%.2fms; %d accepted IDs recovered",
            flush,
            statistics.median(sample["messages_per_second"] for sample in selected),
            statistics.median(sample["median_ack_ms"] for sample in selected),
            len(accepted),
        )


def spool_enumeration() -> None:
    """Prove replay invokes the production durability handler on the accepted message IDs."""
    (FIXTURE_STATE / "enumeration-check").touch(mode=0o644)
    subprocess.run(
        ["/usr/local/bin/supervisorctl", "-c", "/etc/jfm/supervisord.conf", "stop", "dovecot"],
        check=True,
        capture_output=True,
        timeout=30,
    )
    accepted = []
    for index in range(3):
        message_id = f"<sync-replay-{index}@mail.example.test>"
        send(message_id, "", ADDRESSES[0])
        rows = wait_records(message_id, {"Reception": {ADDRESSES[0]}})
        accepted.append((message_id, next(row["id"] for row in rows if row["type"] == "Reception")))
    restart_kumo(kill=False)
    observed = (FIXTURE_STATE / "enumerated-ids").read_text().splitlines()
    for _, spool_id in accepted:
        check.assertEqual(observed.count(spool_id), 1, "Accepted ID did not pass the replay durability handler once")
    subprocess.run(
        ["/usr/local/bin/supervisorctl", "-c", "/etc/jfm/supervisord.conf", "start", "dovecot"],
        check=True,
        capture_output=True,
        timeout=30,
    )
    for message_id, spool_id in accepted:
        rows = wait_records(message_id, {"Delivery": {ADDRESSES[0]}})
        check.assertEqual(sum(row["type"] == "Delivery" for row in rows), 1)
        check.assertTrue(all(row["id"] == spool_id for row in rows))
        check_imap_message(message_id, (ADDRESSES[0],))
    log.info("PASS three acknowledged messages replayed through native sync handler and delivered once via LMTP/IMAP")


def delivery_report_loading() -> None:
    """A report-route outage must not stop unrelated accepted mail from loading after restart."""
    message_id = "<expired-on-load@mail.example.test>"
    healthy_id = "<healthy-spool-on-load@mail.example.test>"
    (FIXTURE_STATE / "enumeration-check").touch(mode=0o644)
    route(is_open=False)
    subprocess.run(
        ["/usr/local/bin/supervisorctl", "-c", "/etc/jfm/supervisord.conf", "stop", "dovecot"],
        check=True,
        capture_output=True,
        timeout=30,
    )
    send(healthy_id, "", ADDRESSES[0])
    send(message_id, "origin@pending.example.test", ADDRESSES[0], expire=True)
    accepted = wait_records(message_id, {"Reception": {ADDRESSES[0]}})
    spool_id = next(row["id"] for row in accepted if row["type"] == "Reception")
    subprocess.run(
        ["/usr/local/bin/supervisorctl", "-c", "/etc/jfm/supervisord.conf", "stop", "kumod"],
        check=True,
        capture_output=True,
        timeout=90,
    )
    time.sleep(5)  # The 4-second native queue max_age must elapse while the process is down.
    refusals = count("refusals")
    subprocess.run(
        ["/usr/local/bin/supervisorctl", "-c", "/etc/jfm/supervisord.conf", "start", "dovecot", "kumod"],
        check=True,
        capture_output=True,
        timeout=30,
    )
    wait_for(lambda: count("refusals") > refusals, "Expired-on-load report did not attempt native injection")
    check.assertIn(
        spool_id,
        (FIXTURE_STATE / "enumerated-ids").read_text().splitlines(),
        "Expired control did not pass native spool enumeration after restart",
    )
    probe_started = time.monotonic()
    time.sleep(5)  # Progress measurement spans multiple fixture retry intervals, not a timeout workaround.
    observed = message_records(healthy_id)
    progress = any(row["type"] == "Delivery" for row in observed)
    startup_ready = kumo_listening()
    live_id = "<accepted-during-report-outage@mail.example.test>"
    send(live_id, "", ADDRESSES[0])
    live = wait_records(live_id, {"Delivery": {ADDRESSES[0]}})
    result = {
        "control_delivered_while_report_route_failed": progress,
        "control_records": observed,
        "expired_records": message_records(message_id),
        "report_injection_failures": count("refusals") - refusals,
        "measurement_seconds": time.monotonic() - probe_started,
        "smtp_ready_while_report_route_failed": startup_ready,
        "new_mail_during_report_outage": live,
    }
    (FIXTURE_STATE / "dsn-loading.json").write_text(json.dumps(result, indent=2))
    # Restore the own fixture so failure observation does not leave its process blocked during cleanup.
    route(is_open=True)
    wait_for(lambda: sink_reports(message_id), "Expired-on-load report not recovered", RECOVERY_SECONDS)
    wait_records(message_id, {"Expiration": {ADDRESSES[0]}})
    check.assertEqual(len(sink_reports(message_id)), 1, "Expired-on-load report duplicated during recovery")
    check_imap_message(healthy_id, (ADDRESSES[0],))
    check_imap_message(live_id, (ADDRESSES[0],))
    log.info(
        "DSN spool-load safety: healthy delivery=%s, report attempts=%d", progress, result["report_injection_failures"]
    )
    check.assertTrue(progress, "Expired report's failed injection blocked unrelated spool replay")
    check.assertTrue(startup_ready, "Expired report's failed injection prevented SMTP startup completion")
    result["recovered_reports"] = len(sink_reports(message_id))
    result["expired_message_enumerated"] = True
    (FIXTURE_STATE / "dsn-loading.json").write_text(json.dumps(result, indent=2))
    log.info("PASS spool-load expiration: SMTP and new mail continue; one report recovered after route restoration")


def spool_full() -> None:
    """A real ENOSPC on the isolated native spool must not acknowledge a new message."""
    mounts = Path("/proc/mounts").read_text().splitlines()
    check.assertTrue(
        any(line.split()[1:3] == ["/var/spool/kumomta", "tmpfs"] for line in mounts),
        "Full-spool probe requires its own tmpfs mount",
    )
    earlier_id = "<accepted-before-spool-full@mail.example.test>"
    refused_id = "<refused-spool-full@mail.example.test>"
    subprocess.run(
        ["/usr/local/bin/supervisorctl", "-c", "/etc/jfm/supervisord.conf", "stop", "dovecot"],
        check=True,
        capture_output=True,
        timeout=30,
    )
    send(earlier_id, "", ADDRESSES[0])
    earlier = wait_records(earlier_id, {"Reception": {ADDRESSES[0]}})
    spool_id = next(row["id"] for row in earlier if row["type"] == "Reception")
    filler = Path("/var/spool/kumomta/fixture-full")
    builds_before = count("builds")
    filled = 0
    try:
        with filler.open("wb", buffering=0) as stream:
            try:
                while True:
                    filled += stream.write(b"x" * (256 * 1024))
                    check.assertLessEqual(filled, 32 * 1024 * 1024, "Full-spool probe exceeded its mount budget")
            except OSError as error:
                check.assertEqual(error.errno, errno.ENOSPC, "Spool filling failed for a different reason")
        check.assertGreater(filled, 0, "Spool was already full before the probe")
        header = MESSAGE.split(b"\r\n\r\n", 1)[0].replace(b"<native-delivery@mail.example.test>", refused_id.encode())
        # Incompressible valid lines exceed unused preallocated WAL space without exhausting mailbox quota.
        body = b"\r\n".join(os.urandom(32).hex().encode() for _ in range(4096)) + b"\r\n"
        message = header + b"\r\n\r\n" + body
        with smtplib.SMTP("127.0.0.1", 2525, timeout=25) as smtp:
            smtp.ehlo()
            check.assertEqual(smtp.mail(ADDRESSES[1])[0], SMTP_OK)
            check.assertEqual(smtp.rcpt(ADDRESSES[0])[0], SMTP_OK)
            response, reply = smtp.data(message)
            check.assertEqual(response // 100, TRANSIENT_CLASS, "Full spool acknowledged a new message")
        refused = message_records(refused_id)
        check.assertFalse(any(row["type"] == "Reception" for row in refused), "Refused DATA logged as accepted")
        check.assertEqual(count("builds"), builds_before, "Refused message generated a report/backscatter")
    finally:
        filler.unlink(missing_ok=True)
    # RocksDB write failures latch native spool health; reopen after removing the own filler.
    restart_kumo(kill=False)
    subprocess.run(
        ["/usr/local/bin/supervisorctl", "-c", "/etc/jfm/supervisord.conf", "start", "dovecot"],
        check=True,
        capture_output=True,
        timeout=30,
    )
    rows = wait_records(earlier_id, {"Delivery": {ADDRESSES[0]}})
    check.assertTrue(all(row["id"] == spool_id for row in rows), "Earlier accepted message changed spool ID")
    check.assertEqual(sum(row["type"] == "Delivery" for row in rows), 1)
    check_imap_message(earlier_id, (ADDRESSES[0],))
    refused = message_records(refused_id)
    check.assertFalse(
        any(row["type"] in ("Reception", "Delivery") for row in refused),
        "Refused message survived as an accepted delivery",
    )
    result = {
        "data_response": response,
        "data_reply": reply.decode(errors="replace"),
        "earlier_records": rows,
        "refused_records": refused,
        "filled_bytes": filled,
        "recovery_required_restart": True,
        "power_loss_proven": False,
    }
    (FIXTURE_STATE / "spool-full.json").write_text(json.dumps(result, indent=2))
    log.info(
        "PASS native ENOSPC: DATA=%d, earlier accepted message recovered after restart, no refused-message report",
        response,
    )


def exercise() -> None:
    credential = Path("/var/lib/jfm/staging/manager/fixture-credential").read_text()
    with smtplib.SMTP("127.0.0.1", 2525, timeout=10) as smtp:
        smtp.ehlo()
        for recipient in ("outside@external.example.test", f"missing@{DOMAIN}", f"foreign@{DOMAIN}", f"alias@{DOMAIN}"):
            check.assertEqual(smtp.mail("sender@sender.example.test")[0], SMTP_OK)
            check.assertEqual(smtp.rcpt(recipient)[0], SMTP_REJECT, recipient)
            smtp.rset()
        check.assertEqual(smtp.mail("sender@sender.example.test")[0], SMTP_OK)
        check.assertEqual(smtp.rcpt(f"first@{DOMAIN.upper()}")[0], SMTP_OK)
        smtp.rset()
        check.assertEqual(smtp.sendmail("sender@sender.example.test", ADDRESSES, MESSAGE), {})
    for address in ADDRESSES:
        deadline = time.monotonic() + 30
        found = False
        with imaplib.IMAP4("127.0.0.1", 1143, timeout=5) as imap:
            check.assertEqual(imap.login(address, credential)[0], "OK")
            while time.monotonic() < deadline:
                check.assertEqual(imap.select("INBOX")[0], "OK")
                status, messages = imap.search(None, "HEADER", "Message-ID", '"<native-delivery@mail.example.test>"')
                check.assertEqual(status, "OK")
                if messages[0]:
                    check.assertEqual(len(messages[0].split()), 1, "Duplicate delivery")
                    status, data = imap.fetch(messages[0], "(BODY.PEEK[])")
                    check.assertEqual(status, "OK")
                    content = next(item[1] for item in data if isinstance(item, tuple))
                    check.assertEqual(MESSAGE.split(b"\r\n\r\n", 1)[1], content.split(b"\r\n\r\n", 1)[1])
                    found = True
                    break
                time.sleep(0.2)  # Poll real delivery observation, not elapsed-time success.
            check.assertTrue(found, f"No IMAP-observed native delivery for {address}")
    with imaplib.IMAP4("127.0.0.1", 1143, timeout=5) as imap, check.assertRaises(imaplib.IMAP4.error):
        imap.login(ADDRESSES[0], uuid.uuid4().hex)
    for index, address in enumerate(ADDRESSES, 1):
        mailbox = Path(f"/var/lib/jfm/mail/tenant1/mailbox{index}/Maildir")
        check.assertTrue(mailbox.is_dir(), address)
        check.assertTrue(list(mailbox.rglob("dovecot-uidlist")), "Dovecot owns the mailbox index")
    log.info("Native SMTP -> Kumo spool -> Unix LMTP -> Dovecot Maildir -> IMAP verified for two recipients")
    log.info("Unknown recipient and external relay rejected; message bodies preserved; no duplicate observed")


def check_missing_projection() -> None:
    current = Path("/var/lib/jfm/projections/kumomta/current")
    saved = current.with_name("fixture-saved-current")
    current.rename(saved)
    try:
        with smtplib.SMTP("127.0.0.1", 2525, timeout=10) as smtp:
            smtp.ehlo()
            check.assertEqual(smtp.mail("sender@sender.example.test")[0], SMTP_OK)
            code, _ = smtp.rcpt(ADDRESSES[0])
            check.assertEqual(code // 100, 4, "Missing projection must defer, not accept")
    finally:
        saved.rename(current)
    with smtplib.SMTP("127.0.0.1", 2525, timeout=10) as smtp:
        smtp.ehlo()
        check.assertEqual(smtp.mail("sender@sender.example.test")[0], SMTP_OK)
        check.assertEqual(smtp.rcpt(ADDRESSES[0])[0], SMTP_OK)
        smtp.rset()
    log.info("Missing routing projection defers recipient acceptance and recovers after restoration")


def check_kumo_boundary() -> None:
    check.assertEqual(os.getuid(), KUMO_UID)
    current = Path("/var/lib/jfm/projections/kumomta/current")
    files = list(current.iterdir())
    check.assertTrue(files)
    for path in files:
        check.assertFalse(path.stat().st_mode & 0o022, "Engine generation must not permit engine writes")
    for path in (Path("/var/lib/jfm/mail/tenant1/mailbox1/probe"), Path("/var/lib/jfm/projections/kumomta/probe")):
        with check.assertRaises(PermissionError):
            path.write_text("must not be writable")
    log.info("Kumo cannot write Maildir or its read-only routing projection")


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "mode",
        choices=(
            "stage",
            "exercise",
            "kumo-boundary",
            "missing-projection",
            "outage-accept",
            "outage-recover",
            "mixed",
            "partial-recovery",
            "prepare-sieve",
            "sieve-fileinto",
            "quota-limit",
            "quota-failure",
            "quota-increase",
            "quota-recovery",
            "sink",
            "delivery-reports",
            "delivery-report-crashes",
            "delivery-report-safety",
            "spool-benchmark",
            "spool-enumeration",
            "delivery-report-loading",
            "spool-full",
        ),
    )
    arguments = parser.parse_args()
    if arguments.mode == "stage":
        stage()
    elif arguments.mode == "exercise":
        exercise()
    elif arguments.mode == "missing-projection":
        check_missing_projection()
    elif arguments.mode == "outage-accept":
        outage_accept()
    elif arguments.mode == "outage-recover":
        outage_recover()
    elif arguments.mode == "mixed":
        mixed_disposition()
    elif arguments.mode == "partial-recovery":
        partial_recovery()
    elif arguments.mode == "prepare-sieve":
        prepare_sieve()
    elif arguments.mode == "sieve-fileinto":
        sieve_fileinto()
    elif arguments.mode == "quota-limit":
        change_quota(True)
    elif arguments.mode == "quota-failure":
        quota_failure()
    elif arguments.mode == "quota-increase":
        change_quota(False)
    elif arguments.mode == "quota-recovery":
        quota_recovery()
    elif arguments.mode == "sink":
        sink()
    elif arguments.mode == "delivery-reports":
        delivery_reports()
    elif arguments.mode == "delivery-report-crashes":
        delivery_report_crashes()
    elif arguments.mode == "delivery-report-safety":
        delivery_report_safety()
    elif arguments.mode == "spool-benchmark":
        spool_benchmark()
    elif arguments.mode == "spool-enumeration":
        spool_enumeration()
    elif arguments.mode == "delivery-report-loading":
        delivery_report_loading()
    elif arguments.mode == "spool-full":
        spool_full()
    else:
        check_kumo_boundary()
