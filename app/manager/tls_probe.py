#!/usr/bin/env python3
#
# app/manager/tls_probe.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Public-trust certificate observations of fixed local mail listeners, not external routing."""

import hashlib
import io
import ipaddress
import json
import math
import os
import re
import selectors
import smtplib
import socket
import ssl
import subprocess
import sys
import threading
import time

IMAPS = 993
SMTP_READY = 220
PORTS = (25, 587, IMAPS)
TRUST = "/etc/ssl/certs/ca-certificates.crt"
TIMEOUT = 10.0
OUTPUT_LIMIT = 32 * 1024
ERROR_LIMIT = 8 * 1024
DAY = 86400
MANAGER_UID = 10001
MAX_NAME = 253
MAX_NAMES = 64
MAX_CHAIN = 16
MAX_TIMEOUT = 15
MAX_INPUT = 4096
ENDPOINT_TIMEOUT = 2.5
_SLOT = threading.Lock()
_NAME = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+")


def _result(state, reason, found, host):
    return {
        "kind": "certificate",
        "selector": "",
        "state": state,
        "reason": reason,
        "found": found,
        "expected": {"hostname": host, "scope": "local_product_listeners", "ports": list(PORTS)},
    }


def _context():
    context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=TRUST)
    context.hostname_checks_common_name = False
    context.verify_flags &= ~ssl.VERIFY_X509_PARTIAL_CHAIN
    return context


def _metadata(connection, now):
    certificate = connection.getpeercert()
    before = int(ssl.cert_time_to_seconds(certificate["notBefore"]))
    after = int(ssl.cert_time_to_seconds(certificate["notAfter"]))
    names = [value for kind, value in certificate.get("subjectAltName", ()) if kind == "DNS"]
    chain = connection.get_verified_chain()
    served = connection.get_unverified_chain()
    if not names or not chain or not served or after <= before:
        raise ValueError
    remaining = after - now
    reason = "local_valid"
    if remaining < 7 * DAY:
        reason = "local_expiry_critical"
    elif remaining < (after - before) / 4:
        reason = "local_expiry_warning"
    return {
        "state": "correct" if reason == "local_valid" else "wrong",
        "reason": reason,
        "sha256": hashlib.sha256(connection.getpeercert(binary_form=True)).hexdigest(),
        "names": names,
        "not_before": before,
        "not_after": after,
        "verified_chain_count": len(chain),
        "served_chain_count": len(served),
        "observed_at": now,
    }


def _remaining(deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError
    return remaining


class _ReplyReader(io.RawIOBase):
    def __init__(self, client):
        self.client = client

    def readable(self):
        return True

    def readinto(self, buffer):
        try:
            self.client.sock.settimeout(_remaining(self.client.deadline))
            return self.client.sock.recv_into(buffer)
        except TimeoutError:
            self.client.timed_out = True
            raise


class _DeadlineTLS:
    def __init__(self, context, deadline):
        self.context, self.deadline = context, deadline

    def wrap_socket(self, raw, **kwargs):
        raw.settimeout(_remaining(self.deadline))
        return self.context.wrap_socket(raw, **kwargs)


class _LocalSMTP(smtplib.SMTP):
    def __init__(self, host, deadline):
        self.deadline, self.timed_out = deadline, False
        super().__init__(local_hostname=host, timeout=_remaining(deadline))
        self._host = host

    def _get_socket(self, _host, port, _timeout):
        return socket.create_connection(("127.0.0.1", port), timeout=_remaining(self.deadline))

    def getreply(self):
        if self.file is None:
            self.file = io.BufferedReader(_ReplyReader(self))
        try:
            return super().getreply()
        except smtplib.SMTPServerDisconnected:
            if self.timed_out:
                raise TimeoutError from None
            raise

    def send(self, value):
        if self.sock is not None:
            self.sock.settimeout(_remaining(self.deadline))
        try:
            super().send(value)
        except smtplib.SMTPServerDisconnected:
            if time.monotonic() >= self.deadline:
                raise TimeoutError from None
            raise


def _endpoint(host, port, context, deadline):
    try:
        if port == IMAPS:
            with (
                socket.create_connection(("127.0.0.1", port), timeout=_remaining(deadline)) as raw,
                _DeadlineTLS(context, deadline).wrap_socket(raw, server_hostname=host) as connection,
            ):
                return _metadata(connection, time.time()) | {"port": port}
        client = _LocalSMTP(host, deadline)
        try:
            code, _ = client.connect(host, port)
            if code != SMTP_READY:
                raise smtplib.SMTPConnectError(code, b"Unexpected greeting")
            client.ehlo()
            client.starttls(context=_DeadlineTLS(context, deadline))
            return _metadata(client.sock, time.time()) | {"port": port}
        finally:
            client.close()
    except ssl.SSLCertVerificationError as error:
        return {"port": port, "state": "wrong", "reason": "local_verification_failed", "verify_code": error.verify_code}
    except TimeoutError:
        return {"port": port, "state": "unknown", "reason": "local_timeout"}
    except OSError, smtplib.SMTPException, ValueError, KeyError:
        return {"port": port, "state": "unknown", "reason": "local_listener_unavailable"}


def _child(request):
    host = request["hostname"]
    if set(request) != {"hostname", "revision"} or not _valid(host, request["revision"]):
        raise ValueError
    try:
        context = _context()
    except OSError:
        records = [{"port": port, "state": "unknown", "reason": "local_trust_unavailable"} for port in PORTS]
    else:
        records = [_endpoint(host, port, context, time.monotonic() + ENDPOINT_TIMEOUT) for port in PORTS]
    return {"protocol": 1, **request, "endpoints": records}


def _valid(host, revision):
    if not isinstance(host, str):
        return False
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        return False
    return (
        isinstance(host, str)
        and len(host) <= MAX_NAME
        and _NAME.fullmatch(host) is not None
        and type(revision) is int
        and revision > 0
    )


def _exchange(payload, deadline):
    with subprocess.Popen(
        ["/usr/local/bin/python3", "-I", "-B", "/opt/jfm/app/manager/tls_probe.py"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd="/",
        env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "HOME": "/nonexistent"},
    ) as process:
        try:
            process.stdin.write(payload)
            process.stdin.close()
            output, errors = bytearray(), 0
            with selectors.DefaultSelector() as streams:
                streams.register(process.stdout, selectors.EVENT_READ, "out")
                streams.register(process.stderr, selectors.EVENT_READ, "err")
                while streams.get_map():
                    left = deadline - time.monotonic()
                    if left <= 0:
                        raise TimeoutError
                    for key, _ in streams.select(left):
                        limit = OUTPUT_LIMIT - len(output) if key.data == "out" else ERROR_LIMIT - errors
                        chunk = os.read(key.fd, min(limit + 1, 65536))
                        if len(chunk) > limit:
                            raise ValueError
                        if not chunk:
                            streams.unregister(key.fileobj)
                        elif key.data == "out":
                            output.extend(chunk)
                        else:
                            errors += len(chunk)
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError
            if process.wait(timeout=left) != 0:
                raise ValueError
            return bytes(output)
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=0.5)
                except subprocess.TimeoutExpired:
                    process.kill()
            process.wait()


def _matches(name, host):
    name = name.lower()
    if "*" not in name:
        return name == host
    return name.startswith("*.") and name.count("*") == 1 and host.partition(".")[2] == name[2:]


def _evidence(row, host, window):
    observed = row["observed_at"]
    if (
        type(observed) not in (int, float)
        or not math.isfinite(observed)
        or not window[0] <= observed <= window[1]
        or not row["not_before"] <= observed < row["not_after"]
        or not any(_matches(name, host) for name in row["names"])
    ):
        raise ValueError
    remaining = row["not_after"] - observed
    reason = "local_valid"
    if remaining < 7 * DAY:
        reason = "local_expiry_critical"
    elif remaining < (row["not_after"] - row["not_before"]) / 4:
        reason = "local_expiry_warning"
    if row["reason"] != reason:
        raise ValueError


def _decode(data, host, revision, window):
    def unique(pairs):
        value = dict(pairs)
        if len(value) != len(pairs):
            raise ValueError
        return value

    reply = json.loads(data.decode("utf-8"), object_pairs_hook=unique)
    if (
        not isinstance(reply, dict)
        or set(reply) != {"protocol", "hostname", "revision", "endpoints"}
        or type(reply["protocol"]) is not int
        or reply["protocol"] != 1
        or reply["hostname"] != host
        or type(reply["revision"]) is not int
        or reply["revision"] != revision
        or not isinstance(reply["endpoints"], list)
        or len(reply["endpoints"]) != len(PORTS)
    ):
        raise ValueError
    for row, port in zip(reply["endpoints"], PORTS, strict=True):
        if not isinstance(row, dict) or type(row.get("port")) is not int or row["port"] != port:
            raise ValueError
        state, reason = row.get("state"), row.get("reason")
        typed = isinstance(state, str) and isinstance(reason, str)
        if not typed:
            raise ValueError
        if reason == "local_verification_failed":
            if (
                state != "wrong"
                or set(row) != {"port", "state", "reason", "verify_code"}
                or type(row["verify_code"]) is not int
            ):
                raise ValueError
        elif reason in {"local_timeout", "local_listener_unavailable", "local_trust_unavailable"}:
            if state != "unknown" or set(row) != {"port", "state", "reason"}:
                raise ValueError
        elif reason in {"local_valid", "local_expiry_warning", "local_expiry_critical"}:
            fields = {
                "port",
                "state",
                "reason",
                "sha256",
                "names",
                "not_before",
                "not_after",
                "verified_chain_count",
                "served_chain_count",
                "observed_at",
            }
            if (
                set(row) != fields
                or state != ("correct" if reason == "local_valid" else "wrong")
                or not isinstance(row["sha256"], str)
                or not re.fullmatch("[0-9a-f]{64}", row["sha256"])
                or not isinstance(row["names"], list)
                or not row["names"]
                or len(row["names"]) > MAX_NAMES
                or any(not isinstance(name, str) or len(name) > MAX_NAME for name in row["names"])
                or any(
                    type(row[key]) is not int
                    for key in ("not_before", "not_after", "verified_chain_count", "served_chain_count")
                )
                or not 0 < row["verified_chain_count"] <= MAX_CHAIN
                or not 0 < row["served_chain_count"] <= MAX_CHAIN
                or row["not_after"] <= row["not_before"]
            ):
                raise ValueError
            _evidence(row, host, window)
        else:
            raise ValueError
    records = reply["endpoints"]
    state = (
        "wrong"
        if any(row["state"] == "wrong" for row in records)
        else ("unknown" if any(row["state"] == "unknown" for row in records) else "correct")
    )
    return _result(state, f"local_{state}", records, host)


def observe(host: str, revision: int, *, timeout: float = TIMEOUT) -> dict:
    """Probe all fixed endpoints; retain the slot through child termination and reaping."""
    if (
        not _valid(host, revision)
        or isinstance(timeout, bool)
        or not isinstance(timeout, int | float)
        or not math.isfinite(timeout)
        or not 0 < timeout <= MAX_TIMEOUT
    ):
        raise ValueError
    if os.geteuid() != MANAGER_UID:
        return _result("unknown", "local_caller_not_allowed", [], host)
    if not _SLOT.acquire(blocking=False):
        return _result("unknown", "local_busy", [], host)
    try:
        payload = json.dumps({"hostname": host, "revision": revision}).encode()
        started = time.time()
        data = _exchange(payload, time.monotonic() + timeout)
        return _decode(data, host, revision, (started, time.time()))
    except TimeoutError, subprocess.TimeoutExpired:
        return _result("unknown", "local_timeout", [], host)
    except OSError, ValueError, RecursionError:
        return _result("unknown", "local_probe_unavailable", [], host)
    finally:
        _SLOT.release()


if __name__ == "__main__":
    raw = sys.stdin.buffer.read(MAX_INPUT + 1)
    if len(raw) > MAX_INPUT:
        raise ValueError
    sys.stdout.write(json.dumps(_child(json.loads(raw))) + "\n")
