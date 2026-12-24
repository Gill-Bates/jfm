#!/usr/bin/env python3
#
# tests/filter_core/dns_fixture.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Loopback UDP DNS responder for synthetic zones; unknown names are NXDOMAIN."""

import argparse
import json
import socket
import struct
from pathlib import Path

A, PTR, MX, TXT = 1, 12, 15, 16
TYPES = {A: "A", PTR: "PTR", MX: "MX", TXT: "TXT"}
HEADER_SIZE = 12
MAX_LABEL_SIZE = 63
RSPAMD_OPTIONS = Path("/etc/jfm/rspamd/options.inc")
PRODUCT_SETTING = 'nameserver = ["127.0.0.1:5335"];'


def encode_name(name: str) -> bytes:
    return b"".join(bytes([len(label)]) + label.encode() for label in name.split(".") if label) + b"\0"


def rdata(kind: int, value: str) -> bytes:
    if kind == A:
        return socket.inet_aton(value)
    if kind == TXT:
        raw = value.encode()
        return b"".join(bytes([len(raw[i : i + 255])]) + raw[i : i + 255] for i in range(0, len(raw), 255))
    if kind == MX:
        return struct.pack("!H", 10) + encode_name(value)
    return encode_name(value)


def answer(query: bytes, zone_file: Path) -> bytes:
    if len(query) < HEADER_SIZE or struct.unpack("!H", query[4:6])[0] != 1:
        return b""
    offset, labels = HEADER_SIZE, []
    while offset < len(query) and query[offset]:
        size = query[offset]
        if size > MAX_LABEL_SIZE or offset + size + 1 >= len(query):
            return b""
        labels.append(query[offset + 1 : offset + 1 + size].decode("ascii", "replace"))
        offset += 1 + size
    if offset + 5 > len(query):
        return b""
    kind = struct.unpack("!H", query[offset + 1 : offset + 3])[0]
    question = query[12 : offset + 5]
    name = ".".join(labels).lower()
    zone = json.loads(zone_file.read_text())
    with zone_file.with_suffix(".log").open("a") as queries:
        queries.write(f"{name}\n")
    if any(name == gone or name.endswith("." + gone) for gone in zone.get("drop", [])):
        return b""
    code, records = 0, []
    if any(name == bad or name.endswith("." + bad) for bad in zone["servfail"]):
        code = 2
    elif name in zone["records"]:
        records = zone["records"][name].get(TYPES.get(kind, ""), [])
    else:
        code = 3
    header = query[:2] + struct.pack("!HHHHH", 0x8580 | code, 1, len(records), 0, 0)
    body = b""
    for value in records:
        data = rdata(kind, value)
        body += b"\xc0\x0c" + struct.pack("!HHIH", kind, 1, 1, len(data)) + data
    return header + question + body


def wait_ready() -> None:
    query = struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + encode_name("ready.example.test") + struct.pack("!HH", A, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(1)
        for _ in range(30):
            client.sendto(query, ("127.0.0.1", 53))
            try:
                reply, _ = client.recvfrom(4096)
            except TimeoutError:
                continue
            if len(reply) >= HEADER_SIZE and reply[:2] == query[:2] and reply[2] & 0x80:
                return
    message = "Synthetic DNS responder did not become ready on 127.0.0.1:53"
    raise AssertionError(message)


def point_rspamd(options: Path) -> None:
    """Send Rspamd to this responder instead of the product resolver; refuse to change nothing."""
    text = options.read_text()
    if PRODUCT_SETTING not in text:
        message = f"Error: product resolver setting not found in {options}"
        raise SystemExit(message)
    options.write_text(text.replace(PRODUCT_SETTING, 'nameserver = ["127.0.0.1:53"];'))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zone_file", type=Path)
    parser.add_argument("--ready", action="store_true")
    parser.add_argument("--point-rspamd", action="store_true")
    args = parser.parse_args()
    if args.point_rspamd:
        point_rspamd(RSPAMD_OPTIONS)
        return
    if args.ready:
        wait_ready()
        return
    zone_file = args.zone_file
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
        server.bind(("127.0.0.1", 53))
        while True:
            query, peer = server.recvfrom(4096)
            response = answer(query, zone_file)
            if response:
                server.sendto(response, peer)


if __name__ == "__main__":
    main()
