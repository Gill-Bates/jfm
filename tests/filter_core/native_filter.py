#!/usr/bin/env python3
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0

"""Selected-image Rspamd/Valkey scan, tenant-scoped learning and restart observations."""

import argparse
import http.client
import json
import logging
import socket
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

check = unittest.TestCase()
log = logging.getLogger("native_filter")
MAX_RESPONSE = 1024 * 1024
SCOPE = "tenant1"
SPAM = (
    b"From: offer@sender.example.test\r\nTo: mailbox@mail.example.test\r\n"
    b"Subject: synthetic special offer\r\nMessage-ID: <spam-training@example.test>\r\n"
    b"MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"
    + b"exclusive lottery prize credit winner urgent offer promotion cash bonus jackpot reward " * 20
    + b"\r\n"
)
HAM = (
    b"From: meeting@sender.example.test\r\nTo: mailbox@mail.example.test\r\n"
    b"Subject: synthetic meeting notes\r\nMessage-ID: <ham-training@example.test>\r\n"
    b"MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"
    + b"project meeting minutes engineering review calendar planning requirements feedback agenda " * 20
    + b"\r\n"
)


class ScanConnection(http.client.HTTPConnection):
    def __init__(self):
        super().__init__("localhost", timeout=15)

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(self.timeout)
        self.sock.connect("/run/jfm/scan/rspamd.sock")


def request(path: str, body: bytes = b"", *, scope: str = SCOPE, learn: bool = False) -> tuple[int, dict]:
    connection = http.client.HTTPConnection("127.0.0.1", 11334, timeout=15) if learn else ScanConnection()
    headers = {
        "Jfm-Tenant": scope,
        "From": "sender@sender.example.test",
        "Rcpt": "mailbox@mail.example.test",
        "IP": "192.0.2.1",
        "Content-Type": "message/rfc822",
    }
    if learn:
        headers["Password"] = Path("/var/lib/jfm/secrets/filter/enable-password").read_text().strip()
    try:
        connection.request("POST", path, body=body, headers=headers)
        reply = connection.getresponse()
        content = reply.read(MAX_RESPONSE + 1)
        check.assertLessEqual(len(content), MAX_RESPONSE)
        return reply.status, json.loads(content)
    finally:
        connection.close()


def request_scan(body: bytes, headers: dict[str, str]) -> tuple[int, dict]:
    connection = ScanConnection()
    try:
        connection.request("POST", "/checkv2", body=body, headers=headers)
        reply = connection.getresponse()
        content = reply.read(MAX_RESPONSE + 1)
        check.assertLessEqual(len(content), MAX_RESPONSE)
        return reply.status, json.loads(content)
    finally:
        connection.close()


def symbols(reply: dict) -> set[str]:
    result = reply.get("symbols")
    check.assertIsInstance(result, dict, f"Scan omitted symbols: {reply}")
    check.assertFalse(reply.get("error"), f"Scan error: {reply}")
    check.assertIn("action", reply)
    return set(result)


def required_bayes(reply: dict, expected: str) -> dict:
    """A successful HTTP/JSON response alone never proves a required trained classifier ran."""
    check.assertIn(expected, symbols(reply), "Required trained Bayes verdict is unavailable")
    return reply["symbols"][expected]


def scan_trained() -> dict:
    status, spam = request("/checkv2", SPAM)
    check.assertEqual(status, 200)
    spam_result = required_bayes(spam, "BAYES_SPAM")
    status, ham = request("/checkv2", HAM)
    check.assertEqual(status, 200)
    ham_result = required_bayes(ham, "BAYES_HAM")
    status, foreign = request("/checkv2", SPAM, scope="tenant2")
    check.assertEqual(status, 200)
    check.assertFalse(symbols(foreign) & {"BAYES_SPAM", "BAYES_HAM"}, "Training leaked into another tenant")
    return {"spam": spam_result, "ham": ham_result}


def train() -> None:
    for endpoint, sample in (("/learnspam", SPAM), ("/learnham", HAM)):
        status, reply = request(endpoint, sample, learn=True)
        check.assertEqual(status, 200, reply)
        check.assertTrue(reply.get("success"), reply)
    log.info("Native tenant-scoped spam and ham training succeeded")


def learncache() -> None:
    status, reply = request("/learnspam", SPAM, learn=True)
    check.assertFalse(status == http.client.OK and reply.get("success"), "Duplicate training must not count again")
    check.assertTrue(reply.get("error"), reply)
    log.info("Native learn cache rejects duplicate training")


def wait_ready() -> None:
    deadline = time.monotonic() + 30
    last = None
    while time.monotonic() < deadline:
        try:
            status, reply = request("/checkv2", HAM)
            if status == http.client.OK:
                symbols(reply)
                return
            last = status
        except OSError as error:
            last = type(error).__name__
        time.sleep(0.2)  # Bounded real process/API startup, not a retry of failed classification assertions.
    message = f"Native scan worker did not become available: {last}"
    raise AssertionError(message)


def manager_denied() -> None:
    for filename in ("/run/jfm/scan/rspamd.sock", "/run/jfm/valkey/valkey.sock"):
        with socket.socket(socket.AF_UNIX) as client, check.assertRaises(PermissionError):
            client.connect(filename)
    connection = http.client.HTTPConnection("127.0.0.1", 11334, timeout=5)
    try:
        connection.request("POST", "/learnspam", body=SPAM)
        reply = connection.getresponse()
        check.assertNotEqual(reply.status, http.client.OK, "Unauthenticated controller learning must be denied")
        reply.read(MAX_RESPONSE)
    finally:
        connection.close()
    log.info("Manager UID denied native scan/store sockets and unauthenticated controller learning")


def trusted_scope() -> None:
    # A MIME header cannot replace the User identity supplied by the protected caller.
    forged = SPAM.replace(
        b"To: mailbox@mail.example.test\r\n",
        b"To: other@foreign.example.test\r\nDelivered-To: jfm-tenant:tenant1\r\n",
    )
    status, reply = request("/checkv2", forged, scope="tenant2")
    check.assertEqual(status, http.client.OK)
    check.assertFalse(symbols(reply) & {"BAYES_SPAM", "BAYES_HAM"}, "MIME metadata crossed tenant scope")
    log.info("Forged Delivered-To/MIME recipient cannot select another tenant's Bayes statistics")


def learned_scan() -> None:
    observed = scan_trained()
    log.info("Native Bayes spam/ham classification and foreign tenant isolation verified")
    log.info("Observed Bayes results: %s", json.dumps(observed))


def parallel_scans() -> None:
    # Each scan opens its own connection; one native engine/store handles independent requests.
    with ThreadPoolExecutor(max_workers=4) as workers:
        observed = list(workers.map(lambda _index: scan_trained(), range(4)))
    check.assertEqual(len(observed), 4)
    log.info("Four independent parallel native Bayes scans retain spam/ham and tenant isolation")


def observe(message_id: str) -> None:
    """Report one learn attempt and the trained scan result; the runner states the expectation."""
    status, learned = request("/learnspam", SPAM.replace(b"spam-training", message_id.encode()), learn=True)
    _, scanned = request("/checkv2", SPAM)
    bayes = sorted(symbols(scanned) & {"BAYES_SPAM", "BAYES_HAM"})
    log.info("OBSERVED learn=%s bayes=%s error=%s", status == 200 and bool(learned.get("success")), bayes,
             learned.get("error"))


def relearn() -> None:
    """Learning the other class for the same message is the native correction path."""
    sample = SPAM.replace(b"spam-training", b"relearn")
    for tenant, endpoint in (("tenant3", "/learnspam"), ("tenant3", "/learnham")):
        status, reply = request(endpoint, sample, scope=tenant, learn=True)
        check.assertEqual(status, 200, reply)
        check.assertTrue(reply.get("success"), reply)
        _, scanned = request("/checkv2", sample, scope=tenant)
        log.info("After %s: %s", endpoint, {k: v.get("options") for k, v in scanned["symbols"].items() if "BAYES" in k})


def cold_scan() -> None:
    status, reply = request("/checkv2", HAM)
    check.assertEqual(status, 200)
    check.assertFalse(symbols(reply) & {"BAYES_HAM", "BAYES_SPAM"})
    log.info("Cold native Bayes has no trained verdict; absence is not reported as a required-check success")


def unavailable() -> None:
    status, reply = request("/checkv2", SPAM)
    if status == http.client.OK:
        result = symbols(reply)
        check.assertFalse(result & {"BAYES_SPAM", "BAYES_HAM"})
        with check.assertRaises(AssertionError):
            required_bayes(reply, "BAYES_SPAM")
        log.info("Valkey unavailable: native HTTP200 lacks required Bayes verdict; must not be accepted as clean")
    else:
        log.info("Valkey unavailable: native scan HTTP status=%s", status)
    log.info("Native unavailable reply metadata: %s", json.dumps({key: reply.get(key) for key in ("action", "error")}))


def learning_outage() -> None:
    status, reply = request("/learnspam", SPAM.replace(b"spam-training", b"outage-training"), learn=True)
    check.assertFalse(status == http.client.OK and reply.get("success"), "Unavailable storage must not report learned")
    check.assertTrue(reply.get("error"), reply)
    log.info("Native learning refuses unavailable Valkey instead of silently enqueueing or reporting success")


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "mode",
        choices=(
            "cold",
            "train",
            "scan",
            "outage",
            "learncache",
            "ready",
            "manager-denied",
            "parallel",
            "learn-outage",
            "trusted-scope",
            "observe",
            "relearn",
        ),
    )
    parser.add_argument("message_id", nargs="?", default="observe")
    arguments = parser.parse_args()
    mode = arguments.mode
    if mode == "cold":
        cold_scan()
    elif mode == "train":
        train()
    elif mode == "scan":
        learned_scan()
    elif mode == "learncache":
        learncache()
    elif mode == "ready":
        wait_ready()
    elif mode == "manager-denied":
        manager_denied()
    elif mode == "trusted-scope":
        trusted_scope()
    elif mode == "parallel":
        parallel_scans()
    elif mode == "observe":
        observe(arguments.message_id)
    elif mode == "relearn":
        relearn()
    elif mode == "learn-outage":
        learning_outage()
    else:
        unavailable()
