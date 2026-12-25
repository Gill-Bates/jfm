#!/usr/bin/env python3
#
# tests/filter_core/native_smtp.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Final SMTP DATA reply of the inbound scan module in an isolated KumoMTA fixture."""

import argparse
import contextlib
import hashlib
import http.client
import json
import logging
import re
import smtplib
import socket
import sqlite3
import time
from pathlib import Path

from native_filter import HAM, check

log = logging.getLogger("native_smtp")
PROJECTION = Path("/var/lib/jfm/projections/kumomta")
VALKEY_SOCKET = "/run/jfm/valkey/valkey.sock"
ACL = Path("/var/lib/jfm/secrets/valkey/users.acl")
SMTP_OK = 250


def invalidate_rspamd_password(acl: str) -> str:
    """Change exactly the Rspamd verifier without modifying another ACL identity."""
    pattern = re.compile(r"(?m)^(user rspamd on #)([0-9a-f]{64})(?=\s)")
    matches = list(pattern.finditer(acl))
    check.assertEqual(len(matches), 1, "Expected one Rspamd password verifier")
    value = matches[0].group(2)
    replacement = ("0" if value[0] != "0" else "1") + value[1:]
    return pattern.sub(lambda match: match.group(1) + replacement, acl, count=1)


def wrong_credentials() -> None:
    original = ACL.read_text()
    changed = invalidate_rspamd_password(original)
    check.assertNotEqual(original, changed, "Credential fault must change the verifier")
    ACL.write_text(changed)
    log.info("Rspamd verifier changed; other ACL identities and permissions retained")


def authentication(expected: str) -> None:
    config = Path("/var/lib/jfm/secrets/rspamd/redis.conf").read_text()
    match = re.search(r'password\s*=\s*"([^"]+)"', config)
    check.assertIsNotNone(match, "Rspamd password configuration is missing")
    password = match.group(1).encode()
    original = (ACL.parent / "fixture-original.acl").read_text()
    verifier = re.search(r"(?m)^user rspamd on #([0-9a-f]{64})(?=\s)", original)
    check.assertIsNotNone(verifier, "Original verifier is missing")
    check.assertTrue(
        hashlib.sha256(password).hexdigest() == verifier.group(1), "Saved ACL and Rspamd credential do not match"
    )
    arguments = (b"AUTH", b"rspamd", password)
    request = b"*3\r\n" + b"".join(b"$" + str(len(arg)).encode() + b"\r\n" + arg + b"\r\n" for arg in arguments)
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(5)
        client.connect(VALKEY_SOCKET)
        client.sendall(request)
        with client.makefile("rb") as reader:
            reply = reader.readline(1024)
    check.assertTrue(reply.endswith(b"\r\n"), "Incomplete Valkey authentication response")
    if expected == "auth-ok":
        check.assertEqual(reply, b"+OK\r\n", "Running Valkey did not accept the configured credential")
    else:
        check.assertTrue(reply.startswith(b"-WRONGPASS "), "Running Valkey did not reject the changed verifier")
    log.info("Running Valkey authentication: %s (credential material omitted)", expected)


def projection() -> None:
    target = PROJECTION / "fixture"
    target.mkdir(parents=True)
    database = sqlite3.connect(target / "policy.sqlite")
    with database:
        database.execute("CREATE TABLE recipients (address TEXT PRIMARY KEY, tenant_id TEXT, target TEXT)")
        database.execute("CREATE TABLE domains (name TEXT PRIMARY KEY, tenant_id TEXT, enabled INTEGER)")
        database.execute(
            "CREATE TABLE occupied(address TEXT PRIMARY KEY, tenant_id TEXT, kind TEXT, receive_state TEXT)"
        )
        database.execute("CREATE TABLE catchalls(domain TEXT PRIMARY KEY, tenant_id TEXT, target TEXT)")
        database.execute("CREATE TABLE senders(address TEXT PRIMARY KEY, tenant_id TEXT, mailbox TEXT)")
        for address, tenant in (("m@one.example.test", "one"), ("m@two.example.test", "two")):
            database.execute("INSERT INTO recipients VALUES (?, ?, ?)", (address, tenant, address))
            database.execute("INSERT INTO domains VALUES (?, ?, 1)", (address.partition("@")[2], tenant))
            database.execute("INSERT INTO occupied VALUES (?, ?, 'mailbox', 'ready')", (address, tenant))
            database.execute("INSERT INTO senders VALUES (?, ?, ?)", (address, tenant, address))
        database.execute("INSERT INTO recipients VALUES ('team@one.example.test', 'one', 'm@one.example.test')")
        database.execute("INSERT INTO occupied VALUES ('team@one.example.test', 'one', 'alias', 'ready')")
        database.execute("INSERT INTO senders VALUES ('team@one.example.test', 'one', 'm@one.example.test')")
    database.close()
    target.chmod(0o755)
    (target / "policy.sqlite").chmod(0o644)
    (PROJECTION / "current").symlink_to(target)


def send(expected: int, recipients: list[str], host: str = "127.0.0.1", helo: str = "mx.sender.example.test") -> None:
    with smtplib.SMTP(host, 2525, timeout=60, local_hostname=helo) as client:
        client.ehlo()
        check.assertEqual(client.mail("a@sender.example.test")[0], 250)
        for recipient in recipients:
            check.assertEqual(client.rcpt(recipient)[0], 250)
        code, text = client.data(HAM.replace(b"agenda ", b"agenda\r\n"))
    log.info("DATA reply for %s: %s %s", recipients, code, text.decode(errors="replace")[:90])
    check.assertEqual(code, expected)


def probe(ip: str) -> None:
    """Log the block list outcome and duration of one direct scan of the same message."""
    headers = {
        "IP": ip,
        "Helo": "mx.sender.example.test",
        "From": "a@sender.example.test",
        "Rcpt": "m@one.example.test",
        "Jfm-Tenant": "one",
    }
    started = time.monotonic()
    with contextlib.closing(http.client.HTTPConnection("127.0.0.1", 11333, timeout=30)) as client:
        client.request("POST", "/checkv2", HAM.replace(b"agenda ", b"agenda\r\n"), headers)
        reply = json.load(client.getresponse())
    elapsed = time.monotonic() - started
    symbols = reply["symbols"]
    lists = {name: round(value["score"], 2) for name, value in symbols.items() if name.startswith("JFM_BL_")}
    status = symbols.get("JFM_DNSBL_STATUS", {}).get("options")
    log.info(
        "probe ip=%s seconds=%.2f action=%s score=%.2f status=%s lists=%s",
        ip,
        elapsed,
        reply["action"],
        reply["score"],
        status,
        lists,
    )


def wait_ready() -> None:
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        try:
            with smtplib.SMTP("127.0.0.1", 2525, timeout=1) as client:
                if client.ehlo()[0] == SMTP_OK:
                    return
        except OSError, smtplib.SMTPException:
            pass
        time.sleep(0.2)  # Poll the native SMTP greeting, not a fixed startup delay.
    message = "Native SMTP fixture did not become ready on 127.0.0.1:2525"
    raise AssertionError(message)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--helo", default="mx.sender.example.test")
    parser.add_argument("expected", help="DATA code, probe, projection, wrong-credentials, auth-ok or auth-denied")
    parser.add_argument("recipients", nargs="*", default=["m@one.example.test"])
    arguments = parser.parse_args()
    if arguments.expected == "ready":
        wait_ready()
    elif arguments.expected == "probe":
        probe(arguments.recipients[0])
    elif arguments.expected == "projection":
        projection()
    elif arguments.expected == "wrong-credentials":
        wrong_credentials()
    elif arguments.expected in ("auth-ok", "auth-denied"):
        authentication(arguments.expected)
    else:
        send(int(arguments.expected), arguments.recipients or ["m@one.example.test"], arguments.host, arguments.helo)
