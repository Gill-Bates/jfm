#!/usr/bin/env python3
#
# tests/tls_core/native_tls.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Observe native outbound TLS and queued recovery in one network-none product container."""

import argparse
import hashlib
import json
import logging
import smtplib
import socketserver
import ssl
import subprocess
import threading
import time
import unittest
from compression import zstd
from contextlib import ExitStack
from pathlib import Path

STATE = Path("/run/jfm-tls")
MAX_BYTES = 8 * 1024 * 1024
WAIT_SECONDS = 45
REFUSAL_ATTEMPTS = 2
CASES = {
    "valid": (2601, "valid", True),
    "required-valid": (2602, "valid", True),
    "plain": (2603, "plain", False),
    "required-plain": (2604, "plain", True),
    "self-signed": (2605, "self-signed", True),
    "wrong-name": (2606, "wrong-name", True),
}
check = unittest.TestCase()
log = logging.getLogger("native_tls")


def prepare() -> None:
    config = Path("/etc/jfm/supervisord.conf")
    original = config.read_text()
    replacement = original.replace("--policy /etc/jfm/kumo/init.lua", "--policy /run/jfm-tls/kumo-fixture.lua")
    check.assertNotEqual(original, replacement, "Kumo supervised command was not found")
    config.write_text(replacement)
    subprocess.run(
        ["/opt/kumomta/sbin/kumod", "--validate", "--user", "kumod", "--policy", "/run/jfm-tls/kumo-fixture.lua"],
        check=True,
        text=True,
        timeout=30,
    )


class Sink(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, port: int, mode: str) -> None:
        self.lock = threading.Lock()
        self.mode = mode
        self.events: list[dict] = []
        super().__init__(("127.0.0.1", port), SinkHandler)

    def record(self, event: str, **details: object) -> None:
        with self.lock:
            self.events.append({"event": event, **details})

    def snapshot(self) -> list[dict]:
        with self.lock:
            return list(self.events)

    def current_mode(self) -> str:
        with self.lock:
            return self.mode

    def recover(self) -> None:
        with self.lock:
            self.mode = "valid"


class SinkHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        client = self.request
        client.settimeout(10)
        mode = self.server.current_mode()
        encrypted = False
        reader = client.makefile("rb")
        try:
            self.server.record("connection", mode=mode)
            client.sendall(b"220 mx.tls.example.test ESMTP fixture\r\n")
            while line := reader.readline(MAX_BYTES + 1):
                check.assertLessEqual(len(line), MAX_BYTES)
                verb = line.split(b" ", 1)[0].strip().upper()
                if verb in (b"EHLO", b"HELO"):
                    self.server.record("ehlo", mode=mode, encrypted=encrypted)
                    extensions = b"250-mx.tls.example.test\r\n"
                    if mode != "plain" and not encrypted:
                        extensions += b"250-STARTTLS\r\n"
                    client.sendall(extensions + b"250 SIZE 8388608\r\n")
                elif verb == b"STARTTLS":
                    self.server.record("starttls", mode=mode)
                    client.sendall(b"220 Begin TLS\r\n")
                    reader.close()
                    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                    context.load_cert_chain(STATE / "certs" / f"{mode}.crt", STATE / "certs" / f"{mode}.key")
                    client = context.wrap_socket(client, server_side=True)
                    reader = client.makefile("rb")
                    encrypted = True
                    self.server.record("tls", version=client.version())
                elif verb == b"MAIL":
                    self.server.record("mail", encrypted=encrypted, mode=mode)
                    client.sendall(b"250 Sender accepted\r\n")
                elif verb == b"DATA":
                    client.sendall(b"354 Send message\r\n")
                    self.server.record("data", encrypted=encrypted, body=self.read_data(reader))
                    client.sendall(b"250 Message accepted\r\n")
                elif verb == b"QUIT":
                    client.sendall(b"221 Bye\r\n")
                    return
                elif verb in (b"RCPT", b"RSET", b"NOOP"):
                    client.sendall(b"250 OK\r\n")
                else:
                    client.sendall(b"500 Unsupported command\r\n")
        except (OSError, ssl.SSLError) as error:
            self.server.record("transport_error", error=type(error).__name__)
        finally:
            reader.close()
            client.close()

    @staticmethod
    def read_data(reader) -> str:
        body = bytearray()
        while True:
            part = reader.readline(MAX_BYTES + 1)
            check.assertTrue(part, "SMTP DATA ended before its terminator")
            if part == b".\r\n":
                return bytes(body).decode("ascii")
            body.extend(part[1:] if part.startswith(b"..") else part)
            check.assertLessEqual(len(body), MAX_BYTES)


def decode_records(data: bytes) -> list[dict]:
    check.assertLessEqual(len(data), MAX_BYTES, "Compressed log read limit exceeded")
    output = bytearray()
    while data:
        decoder = zstd.ZstdDecompressor()
        output.extend(decoder.decompress(data, max_length=MAX_BYTES + 1 - len(output)))
        check.assertLessEqual(len(output), MAX_BYTES, "Decompressed log read limit exceeded")
        if not decoder.eof:
            check.assertTrue(decoder.needs_input, "Native log decompression did not progress")
            break
        data = decoder.unused_data
    return [json.loads(line) for line in output.split(b"\n")[:-1] if line]


def records(message_id: str) -> list[dict]:
    result = []
    for path in Path("/var/log/kumomta").glob("*"):
        if not path.is_file():
            continue
        check.assertLessEqual(path.stat().st_size, MAX_BYTES, "Native segment read limit exceeded")
        for record in decode_records(path.read_bytes()):
            headers = {name.lower(): value for name, value in record.get("headers", {}).items()}
            if headers.get("message-id") in (message_id, [message_id]):
                result.append(record)
    return result


def wait_for(condition, description: str) -> None:
    deadline = time.monotonic() + WAIT_SECONDS
    while time.monotonic() < deadline:
        if condition():
            return
        time.sleep(0.2)  # Poll native SMTP/disposition state; elapsed time alone is not success.
    raise AssertionError(description)


def submit(name: str) -> tuple[str, bytes]:
    message_id = f"<{name}@tls.example.test>"
    body = f"TLS fixture payload {name}.\r\n".encode()
    message = (
        f"From: sender@sender.example.test\r\nTo: mailbox@{name}.example.test\r\n"
        f"Message-ID: {message_id}\r\nSubject: Synthetic outbound TLS\r\n\r\n"
    ).encode() + body
    with smtplib.SMTP("127.0.0.1", 2526, timeout=10) as client:
        check.assertEqual(client.sendmail("sender@sender.example.test", [f"mailbox@{name}.example.test"], message), {})
    return message_id, body


def assert_delivery(sink: Sink, message_id: str, body: bytes, *, encrypted: bool) -> list[dict]:
    wait_for(lambda: any(row["type"] == "Delivery" for row in records(message_id)), f"No delivery: {message_id}")
    delivered = [event for event in sink.snapshot() if event["event"] == "data" and message_id in event["body"]]
    check.assertEqual(len(delivered), 1, delivered)
    check.assertIs(delivered[0]["encrypted"], encrypted)
    check.assertEqual(
        delivered[0]["body"].encode().partition(b"\r\n\r\n")[2], body, "Sink body differs from sent payload"
    )
    native = records(message_id)
    check.assertFalse(any(row["type"] == "Bounce" for row in native), native)
    check.assertEqual(sum(row["type"] == "Delivery" for row in native), 1, native)
    return native


def exercise() -> None:
    sinks: dict[str, Sink] = {}
    results = {}
    with ExitStack() as stack:
        for name, (port, mode, _) in CASES.items():
            server = stack.enter_context(Sink(port, mode))
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            stack.callback(thread.join, 5)
            stack.callback(server.shutdown)
            sinks[name] = server
        subprocess.run(
            ["/usr/local/bin/supervisorctl", "-c", "/etc/jfm/supervisord.conf", "reread"],
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        )
        subprocess.run(
            ["/usr/local/bin/supervisorctl", "-c", "/etc/jfm/supervisord.conf", "update"],
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        )
        wait_for(lambda: Path("/run/jfm/supervisord.pid").exists(), "Supervisor disappeared")

        # A bounded connection probe waits for the real Kumo listener, not Supervisor RUNNING.
        def listener_ready() -> bool:
            try:
                with smtplib.SMTP("127.0.0.1", 2526, timeout=1):
                    return True
            except OSError:
                return False

        wait_for(listener_ready, "Kumo TLS fixture listener did not start")
        for name, (_, _, encrypted) in CASES.items():
            sink = sinks[name]
            message_id, body = submit(name)
            if name in ("required-plain", "self-signed", "wrong-name"):
                wait_for(
                    lambda mid=message_id: (
                        sum(row["type"] == "TransientFailure" for row in records(mid)) >= REFUSAL_ATTEMPTS
                    ),
                    f"No TLS refusal: {message_id}",
                )
                before = records(message_id)
                check.assertFalse(any(row["type"] in ("Delivery", "Bounce") for row in before), before)
                check.assertFalse(any(event["event"] in ("mail", "data") for event in sink.snapshot()), sink.snapshot())
                check.assertGreaterEqual(sum(event["event"] == "ehlo" for event in sink.snapshot()), REFUSAL_ATTEMPTS)
                if name != "required-plain":
                    check.assertGreaterEqual(
                        sum(event["event"] == "starttls" for event in sink.snapshot()),
                        REFUSAL_ATTEMPTS,
                    )
                reception = next(row for row in before if row["type"] == "Reception")
                check.assertTrue(all(row["id"] == reception["id"] for row in before), before)
                results[name] = {"before_recovery": before, "refusal_events": sink.snapshot()}
                sink.recover()
            native = assert_delivery(sink, message_id, body, encrypted=encrypted)
            check.assertEqual(len({row["id"] for row in native}), 1, "Recovery changed the native spool ID")
            results.setdefault(name, {}).update(
                {
                    "records": native,
                    "events": sink.snapshot(),
                    "body_sha256": hashlib.sha256(body).hexdigest(),
                }
            )
            log.info("PASS %s: native TLS policy, sink body and original spool ID verified", name)
    (STATE / "summary.json").write_text(json.dumps(results, indent=2))


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("prepare", "exercise"))
    args = parser.parse_args()
    {"prepare": prepare, "exercise": exercise}[args.mode]()
