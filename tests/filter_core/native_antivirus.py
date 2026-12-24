#!/usr/bin/env python3
#
# tests/filter_core/native_antivirus.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Selected-image ClamAV off, on and unavailable observations through the Rspamd scan."""

import argparse
import logging
from pathlib import Path

from native_filter import check, request_scan

log = logging.getLogger("native_antivirus")
# Assembled at run time so that no host scanner flags this source file.
EICAR = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
MARKER = b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE"


def scan(payload: str) -> dict:
    body = (
        "From: a@sender.example.test\r\nTo: m@mail.example.test\r\nSubject: synthetic attachment\r\n"
        "MIME-Version: 1.0\r\nContent-Type: application/octet-stream\r\n"
        f'Content-Disposition: attachment; filename="t.bin"\r\n\r\n{payload}\r\n'
    ).encode()
    status, reply = request_scan(body, {"Jfm-Tenant": "tenant1", "IP": "192.0.2.1"})
    check.assertEqual(status, 200)
    return reply


def clam_symbols(reply: dict) -> set[str]:
    return {name for name in reply["symbols"] if name.startswith("CLAM")}


def signature() -> None:
    Path("/var/lib/jfm/clamav/jfm.ndb").write_text(f"Jfm.Test.Eicar:0:*:{MARKER.hex()}\n")


def off() -> None:
    check.assertFalse(Path("/run/jfm/clamd/clamd.sock").exists())
    check.assertFalse(clam_symbols(scan(EICAR)))
    log.info("ClamAV off: no socket and no antivirus symbol")


def on() -> None:
    reply = scan(EICAR)
    check.assertEqual(clam_symbols(reply), {"CLAM_VIRUS", "CLAM_VIRUS_PART"}, reply["symbols"])
    check.assertEqual(reply["action"], "reject")
    check.assertFalse(clam_symbols(scan("harmless synthetic content")))
    log.info("ClamAV on: synthetic signature detects EICAR with action reject, clean content has no symbol")


def unavailable() -> None:
    reply = scan("harmless synthetic content")
    check.assertEqual(clam_symbols(reply), {"CLAM_VIRUS_FAIL", "CLAM_VIRUS_PART_FAIL"}, reply["symbols"])
    log.info("Enabled scanner unavailable: CLAM_VIRUS_FAIL with action %s", reply["action"])


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    modes = {"signature": signature, "off": off, "on": on, "unavailable": unavailable}
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=modes)
    modes[parser.parse_args().mode]()
