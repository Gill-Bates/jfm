#!/usr/bin/env python3
#
# tests/filter_core/dns_fixture.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Loopback UDP DNS responder for synthetic zones; unknown names are NXDOMAIN."""

import json
import socket
import struct
import sys
from pathlib import Path

A, PTR, MX, TXT = 1, 12, 15, 16
TYPES = {A: "A", PTR: "PTR", MX: "MX", TXT: "TXT"}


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
    offset, labels = 12, []
    while query[offset]:
        labels.append(query[offset + 1 : offset + 1 + query[offset]].decode("ascii", "replace"))
        offset += 1 + query[offset]
    kind = struct.unpack("!H", query[offset + 1 : offset + 3])[0]
    question = query[12 : offset + 5]
    name = ".".join(labels).lower()
    zone = json.loads(zone_file.read_text())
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


def main() -> None:
    zone_file = Path(sys.argv[1])
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
        server.bind(("127.0.0.1", 53))
        while True:
            query, peer = server.recvfrom(4096)
            server.sendto(answer(query, zone_file), peer)


if __name__ == "__main__":
    main()
