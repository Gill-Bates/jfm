#!/usr/bin/env python3
#
# tests/resolver_core/native_resolver.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""In-container checks of the running resolver against the synthetic authority."""

import json
import os
import signal
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

from dns_fixture import encode_name

DIRECTORY = Path(__file__).resolve().parent
ZONE = DIRECTORY / "zone.json"
NOERROR, SERVFAIL = 0, 2
TYPE_A, POINTER = 1, 0xC0
# The product cap, and the named override the runner applies before the outage phase.
PRODUCT_TTL_CAP, TEST_TTL_CAP = 3600, 5
# Above Rspamd's task timeout of 8 s.
SCAN_BOUND = 12


def check(condition: bool, detail: object) -> None:
    if not condition:
        raise AssertionError(detail)


def exchange(name: str, packet: bytes) -> bytes:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(5)
        client.connect(("127.0.0.1", 5335))
        # Like a stub resolver, retransmit: the daemon sends no late reply to a query it has held too long.
        deadline = time.monotonic() + 300
        while True:
            client.send(packet)
            try:
                reply = client.recv(4096)
                break
            except TimeoutError:
                check(time.monotonic() < deadline, f"no reply for {name}")
    return reply


def query(name: str, *, checking_disabled: bool = False) -> tuple[int, bool, list[str]]:
    """Return rcode, AD flag and A records from the local resolver."""
    flags = 0x0130 if checking_disabled else 0x0120
    packet = struct.pack("!6H", 7, flags, 1, 0, 0, 0) + encode_name(name) + struct.pack("!2H", 1, 1)
    reply = exchange(name, packet)
    status, _, count = struct.unpack("!3H", reply[2:8])
    offset, addresses = len(packet), []
    for _ in range(count):
        while reply[offset] and reply[offset] < POINTER:
            offset += 1 + reply[offset]
        offset += 2 if reply[offset] >= POINTER else 1
        kind, _, _, size = struct.unpack("!HHIH", reply[offset : offset + 10])
        if kind == TYPE_A:
            addresses.append(socket.inet_ntoa(reply[offset + 10 : offset + 14]))
        offset += 10 + size
    return status & 0x0F, bool(status & 0x20), addresses


def root_ttl() -> int:
    """TTL of the root NS answer, the record the health probe asks for."""
    packet = struct.pack("!6H", 7, 0x0100, 1, 0, 0, 0) + b"\0" + struct.pack("!2H", 2, 1)
    reply = exchange(".", packet)
    check(struct.unpack("!H", reply[6:8])[0] > 0, "no root NS answer")
    offset = len(packet) + (2 if reply[len(packet)] >= POINTER else 1)
    return struct.unpack("!HHI", reply[offset : offset + 8])[2]


def write_zone(address: str) -> None:
    short = {"ttl": 3, "A": [address]}
    records = {
        ".": {"ttl": 518400, "NS": ["a.root-servers.test"]},
        "a.root-servers.test": {"A": ["127.0.0.2"]},
        "plain.test": {"A": ["192.0.2.10"]},
        "ttl.test": short,
        "good.signed.test": {"A": ["192.0.2.20"]},
        "bogus.signed.test": {"bogus": True, "A": ["192.0.2.30"]},
        "stripped.signed.test": {"unsigned": True, "A": ["192.0.2.31"]},
        "kumo.test": {"A": ["192.0.2.40"]},
    }
    for name in ("down.test", "again.test", "restarted.test"):
        records[name] = {"A": ["192.0.2.50"]}
    ZONE.write_text(json.dumps({"records": records}))


def start_authority() -> None:
    (DIRECTORY / "pid").unlink(missing_ok=True)
    with (DIRECTORY / "authority.log").open("a") as log:
        subprocess.Popen(
            ["/usr/local/bin/python3", "-B", "authority.py", "."],
            cwd=DIRECTORY,
            stdout=log,
            stderr=log,
            start_new_session=True,
        )
    for _ in range(50):
        if (DIRECTORY / "pid").exists():
            return
        time.sleep(0.1)
    check(False, (DIRECTORY / "authority.log").read_text())


def stop_authority() -> None:
    os.kill(int((DIRECTORY / "pid").read_text()), signal.SIGKILL)


def health() -> subprocess.CompletedProcess:
    return subprocess.run(["/usr/local/sbin/jfm-health"], capture_output=True, text=True, check=False, timeout=30)


def eventually(name: str, address: str) -> None:
    deadline = time.monotonic() + 300
    while time.monotonic() < deadline:
        status, _, addresses = query(name)
        if status == NOERROR and addresses == [address]:
            return
        time.sleep(1)
    check(False, f"{name} did not resolve")


def validation() -> None:
    eventually("plain.test", "192.0.2.10")
    ttl = root_ttl()
    check(0 < ttl <= PRODUCT_TTL_CAP, f"root NS TTL {ttl}")
    check(query("plain.test")[1] is False, "unsigned data marked secure")
    good = query("good.signed.test")
    check(good == (NOERROR, True, ["192.0.2.20"]), good)
    bogus = query("bogus.signed.test")
    check(bogus == (SERVFAIL, False, []), bogus)
    stripped = query("stripped.signed.test")
    check(stripped == (SERVFAIL, False, []), stripped)
    check(query("stripped.signed.test", checking_disabled=True)[2] == ["192.0.2.31"], "stripped record not served")
    unchecked = query("bogus.signed.test", checking_disabled=True)
    check(unchecked[2] == ["192.0.2.30"], unchecked)
    sys.stdout.write("Recursion, secure answer and refused bogus and unsigned answers verified, root NS TTL capped\n")


def expiry_and_outage() -> None:
    check(query("ttl.test")[2] == ["192.0.2.1"], "initial answer")
    write_zone("192.0.2.2")
    check(query("ttl.test")[2] == ["192.0.2.1"], "answer was not cached")
    time.sleep(5)
    check(query("ttl.test")[2] == ["192.0.2.2"], "expired answer still served")
    healthy = health()
    check(healthy.returncode == 0 and not healthy.stdout, healthy)
    stop_authority()
    # The root NS record itself lives for days; only the cache cap lets the outage surface.
    time.sleep(TEST_TTL_CAP + 1)
    for name in ("ttl.test", "down.test"):
        started = time.monotonic()
        result = query(name)
        check(result == (SERVFAIL, False, []), (name, result))
        sys.stdout.write(f"SERVFAIL for {name} after {time.monotonic() - started:.1f} s\n")
    degraded = health()
    check(degraded.returncode == 0 and "upstream recursion is unavailable" in degraded.stdout, degraded)
    start_authority()
    eventually("again.test", "192.0.2.50")
    sys.stdout.write("TTL expiry, SERVFAIL during outage without stale answers, and recovery verified\n")


def unbound_pid() -> int:
    reply = subprocess.run(
        ["/usr/local/bin/supervisorctl", "-c", "/etc/jfm/supervisord.conf", "pid", "unbound"],
        check=True,
        capture_output=True,
        text=True,
    )
    return int(reply.stdout)


def restart() -> None:
    subprocess.run(["/usr/local/bin/supervisorctl", "-c", "/etc/jfm/supervisord.conf", "stop", "unbound"], check=True)
    down = health()
    check(down.returncode != 0, down)
    subprocess.run(["/usr/local/bin/supervisorctl", "-c", "/etc/jfm/supervisord.conf", "start", "unbound"], check=True)
    eventually("restarted.test", "192.0.2.50")
    before = unbound_pid()
    os.kill(before, signal.SIGKILL)
    eventually("restarted.test", "192.0.2.50")
    check(unbound_pid() != before, "daemon was not replaced")
    sys.stdout.write("Health without daemon, restart and supervised replacement after a kill verified\n")


def scan(domain: str) -> dict:
    """Ask the running Rspamd to evaluate SPF for a synthetic sender domain."""
    message = f"From: sender@{domain}\r\nTo: mailbox@example.test\r\nSubject: resolver\r\n\r\nbody\r\n".encode()
    head = (
        f"POST /checkv2 HTTP/1.0\r\nContent-Length: {len(message)}\r\nIP: 192.0.2.99\r\n"
        f"Helo: {domain}\r\nFrom: sender@{domain}\r\nRcpt: mailbox@example.test\r\n\r\n"
    ).encode()
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(30)
        client.connect("/run/jfm/scan/rspamd.sock")
        client.sendall(head + message)
        reply = b"".join(iter(lambda: client.recv(65536), b""))
    check(reply.startswith(b"HTTP/1.1 200"), reply[:200])
    return json.loads(reply.split(b"\r\n\r\n", 1)[1])


def silent() -> None:
    """A resolver that never answers must not hold a scan beyond Rspamd's own bounds."""
    os.kill(unbound_pid(), signal.SIGSTOP)
    try:
        started = time.monotonic()
        verdict = scan("rspamd-silent.test")
        elapsed = time.monotonic() - started
    finally:
        os.kill(unbound_pid(), signal.SIGCONT)
    check(elapsed < SCAN_BOUND, f"scan took {elapsed:.1f} s")
    sys.stdout.write(f"Scan with a silent resolver ended after {elapsed:.1f} s\n")
    # The inbound policy defers on these, so an unanswered lookup never looks like a clean result.
    check("R_SPF_DNSFAIL" in verdict["symbols"], sorted(verdict["symbols"]))


def main() -> None:
    mode = sys.argv[1]
    if mode == "setup":
        subprocess.run(
            ["/usr/bin/openssl", "genpkey", "-algorithm", "ed25519", "-out", "key.pem"], cwd=DIRECTORY, check=True
        )
        write_zone("192.0.2.1")
        start_authority()
    elif mode == "scan":
        scan(sys.argv[2])
    elif mode == "silent":
        silent()
    else:
        {"validation": validation, "outage": expiry_and_outage, "restart": restart}[mode]()


if __name__ == "__main__":
    main()
