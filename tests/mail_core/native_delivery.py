#!/usr/bin/env python3
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0

"""Synthetic native transport/SQL adoption checks inside one network-isolated product container."""

import argparse
import hashlib
import imaplib
import json
import logging
import os
import smtplib
import socket
import struct
import subprocess
import time
import unittest
import uuid
from pathlib import Path

MANAGER_UID = 10001
KUMO_UID = 10010
MAX_FRAME = 65536
SMTP_OK = 250
SMTP_REJECT = 550
check = unittest.TestCase()
log = logging.getLogger("native_delivery")
DOMAIN = "mail.example.test"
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


def install(engine: str, filename: str, data: dict) -> dict:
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
            "generation": 1,
            "desired_revision": 1,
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
            "generation": 1,
            "expected_generation": 0,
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
            ],
            "required_tls_domains": [],
            "max_message_bytes": 1024 * 1024,
        },
    )
    check.assertEqual(result["generation"], 1)
    current = Path("/var/lib/jfm/projections/kumomta/current")
    for path in current.iterdir():
        check.assertFalse(path.stat().st_mode & 0o022, "Engine generation must not permit engine writes")
    log.info("Manager-staged generations installed through the real broker")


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
    for path in (Path("/var/lib/jfm/mail/tenant1/mailbox1/probe"), Path("/var/lib/jfm/projections/kumomta/probe")):
        with check.assertRaises(PermissionError):
            path.write_text("must not be writable")
    log.info("Kumo cannot write Maildir or its read-only routing projection")


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("stage", "exercise", "kumo-boundary", "missing-projection"))
    arguments = parser.parse_args()
    if arguments.mode == "stage":
        stage()
    elif arguments.mode == "exercise":
        exercise()
    elif arguments.mode == "missing-projection":
        check_missing_projection()
    else:
        check_kumo_boundary()
