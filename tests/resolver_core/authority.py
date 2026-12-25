#!/usr/bin/env python3
#
# tests/resolver_core/authority.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Synthetic root and authoritative server with one Ed25519-signed zone, signed by the openssl CLI."""

import argparse
import base64
import json
import os
import socketserver
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

from dns_fixture import encode_name, rdata

ADDRESS = "127.0.0.2"
SIGNED = "signed.test"
A, NS, SOA, MX, TXT, RRSIG, NSEC, DNSKEY = 1, 2, 6, 15, 16, 46, 47, 48
TYPES = {A: "A", NS: "NS", MX: "MX", TXT: "TXT"}
LENGTH_PREFIX = 2
SIGNING = threading.Lock()
ALGORITHM = 15
UDP_PAYLOAD_SIZE = 1232


def public_key(key: Path) -> bytes:
    return subprocess.run(
        ["/usr/bin/openssl", "pkey", "-in", "key.pem", "-pubout", "-outform", "DER"],
        cwd=key.parent,
        check=True,
        capture_output=True,
    ).stdout[-32:]


def dnskey(key: Path) -> bytes:
    return struct.pack("!HBB", 257, 3, ALGORITHM) + public_key(key)


def key_tag(data: bytes) -> int:
    total = sum(byte << 8 if index % 2 == 0 else byte for index, byte in enumerate(data))
    return (total + (total >> 16)) & 0xFFFF


def record(name: str, kind: int, ttl: int, data: bytes) -> bytes:
    return encode_name(name) + struct.pack("!HHIH", kind, 1, ttl, len(data)) + data


def signature(key: Path, name: str, kind: int, ttl: int, values: list[bytes]) -> bytes:
    now = int(time.time())
    labels = len([part for part in name.split(".") if part])
    head = struct.pack("!HBBIIIH", kind, ALGORITHM, labels, ttl, now + 86400, now - 3600, key_tag(dnskey(key)))
    head += encode_name(SIGNED)
    with SIGNING:
        (key.parent / "rrset").write_bytes(head + b"".join(record(name, kind, ttl, value) for value in sorted(values)))
        signed = subprocess.run(
            ["/usr/bin/openssl", "pkeyutl", "-sign", "-rawin", "-inkey", "key.pem", "-in", "rrset"],
            cwd=key.parent,
            check=True,
            capture_output=True,
        ).stdout
    return head + signed


def canonical(name: str) -> tuple[bytes, ...]:
    return tuple(label.encode("ascii") for label in reversed(name.lower().split(".")))


def denial(name: str, zone: dict, key: Path) -> list[bytes]:
    """Supply signed SOA and NSEC coverage for existing types and absent names/wildcards."""
    entries = {owner: entry for owner, entry in zone["records"].items() if owner.endswith("." + SIGNED)}
    entries[SIGNED] = {"SOA": [], "NS": [], "DNSKEY": []}
    for owner in tuple(entries):
        parent = owner.partition(".")[2]
        while parent.endswith("." + SIGNED):
            entries.setdefault(parent, {})
            parent = parent.partition(".")[2]
    owners = sorted(entries, key=canonical)
    soa = encode_name("ns.signed.test") + encode_name("hostmaster.signed.test")
    soa += struct.pack("!5I", 1, 60, 60, 60, 2)
    result = [record(SIGNED, SOA, 2, soa), record(SIGNED, RRSIG, 2, signature(key, SIGNED, SOA, 2, [soa]))]
    if name in entries:
        selected = {name}
    else:
        closest = name
        while closest not in entries:
            closest = closest.partition(".")[2]
        selected = {closest}
        for target in (name, "*." + closest):
            earlier = [owner for owner in owners if canonical(owner) < canonical(target)]
            selected.add(earlier[-1] if earlier else owners[-1])
    for owner in sorted(selected, key=canonical):
        types = {NSEC, RRSIG, *(number for number, label in TYPES.items() if entries[owner].get(label))}
        if owner == SIGNED:
            types.update((SOA, NS, DNSKEY))
        bitmap = bytearray(max(types) // 8 + 1)
        for number in types:
            bitmap[number // 8] |= 0x80 >> (number % 8)
        data = encode_name(owners[(owners.index(owner) + 1) % len(owners)])
        data += bytes([0, len(bitmap)]) + bitmap
        result.extend((record(owner, NSEC, 2, data), record(owner, RRSIG, 2, signature(key, owner, NSEC, 2, [data]))))
    return result


def answer(query: bytes, zone_file: Path, key: Path, log: Path, *, tcp: bool = False) -> bytes:
    offset, labels = 12, []
    while offset < len(query) and query[offset]:
        labels.append(query[offset + 1 : offset + 1 + query[offset]].decode("ascii", "replace"))
        offset += 1 + query[offset]
    if offset + 5 > len(query):
        return b""
    name = ".".join(labels).lower()
    kind = struct.unpack("!H", query[offset + 1 : offset + 3])[0]
    with log.open("a") as stream:
        stream.write(f"{name or '.'} {kind}\n")
    with log.with_name("transport.log").open("a") as stream:
        stream.write(f"{'tcp' if tcp else 'udp'} {name or '.'} {kind}\n")
    zone = json.loads(zone_file.read_text())
    entry = zone["records"].get(name or ".")
    ttl = entry.get("ttl", 300) if entry else 300
    values = []
    for value in entry.get(TYPES.get(kind, ""), []) if entry else []:
        if kind == MX and isinstance(value, dict):
            values.append(struct.pack("!H", value["priority"]) + encode_name(value["name"]))
        else:
            values.append(rdata(kind, value))
    if name == SIGNED and kind == DNSKEY:
        values = [dnskey(key)]
    records = [record(name, kind, ttl, value) for value in values]
    if values and not (entry and entry.get("unsigned")) and (name == SIGNED or name.endswith("." + SIGNED)):
        signed = signature(key, name, kind, ttl, values)
        if entry and entry.get("bogus"):
            signed = signed[:-1] + bytes([signed[-1] ^ 1])
        records.append(record(name, RRSIG, ttl, signed))
    authority = []
    if not records:
        if name == SIGNED or name.endswith("." + SIGNED):
            authority = denial(name, zone, key)
        else:
            soa = encode_name("a.root-servers.test") + encode_name("hostmaster.test")
            soa += struct.pack("!5I", 1, 60, 60, 60, 2)
            authority = [record("", SOA, 2, soa)]
    code = 0 if entry or records or any(other.endswith("." + name) for other in zone["records"]) else 3
    header = query[:2] + struct.pack("!HHHHH", 0x8400 | code, 1, len(records), len(authority), 1)
    opt = b"\0" + struct.pack("!HHIH", 41, UDP_PAYLOAD_SIZE, 0x8000, 0)
    response = header + query[12 : offset + 5] + b"".join(records + authority) + opt
    if not tcp and ((entry and entry.get("truncate") and values) or len(response) > UDP_PAYLOAD_SIZE):
        return query[:2] + struct.pack("!HHHHH", 0x8600 | code, 1, 0, 0, 0) + query[12 : offset + 5]
    return response


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="holds zone.json, key.pem and queries.log")
    parser.add_argument("--anchor", action="store_true", help="print the trust anchor of the signed zone and exit")
    args = parser.parse_args()
    zone, key, log = (args.directory / name for name in ("zone.json", "key.pem", "queries.log"))
    if args.anchor:
        encoded = base64.b64encode(public_key(key)).decode()
        sys.stdout.write(f"{SIGNED}. 300 IN DNSKEY 257 3 {ALGORITHM} {encoded}\n")
        return

    class Datagram(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            data, server = self.request
            server.sendto(answer(data, zone, key, log), self.client_address)

    class Stream(socketserver.StreamRequestHandler):
        def handle(self) -> None:
            self.request.settimeout(5)
            size = self.rfile.read(2)
            if len(size) == LENGTH_PREFIX:
                reply = answer(self.rfile.read(int.from_bytes(size)), zone, key, log, tcp=True)
                self.wfile.write(len(reply).to_bytes(2) + reply)

    socketserver.ThreadingTCPServer.allow_reuse_address = True
    with socketserver.ThreadingTCPServer((ADDRESS, 53), Stream) as tcp:
        threading.Thread(target=tcp.serve_forever, daemon=True).start()
        with socketserver.UDPServer((ADDRESS, 53), Datagram) as udp:
            (args.directory / "pid").write_text(str(os.getpid()))
            udp.serve_forever()


if __name__ == "__main__":
    main()
