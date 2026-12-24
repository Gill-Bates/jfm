#!/usr/bin/env python3
#
# tests/filter_core/native_auth.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Selected-image mail authentication observations against the loopback DNS fixture."""

import argparse
import json
import logging
import tempfile
from pathlib import Path

from native_filter import check, request_scan

log = logging.getLogger("native_auth")
WORK = Path(tempfile.gettempdir()) / "jfm-auth"
DOMAIN = "pass.example.test"
FOREIGN_IP = "198.51.100.7"


def message(domain: str, extra: str = "") -> bytes:
    return (
        f"From: a@{domain}\r\nTo: m@mail.example.test\r\nDate: Wed, 23 Dec 2026 12:00:00 +0000\r\n"
        f"Subject: synthetic agenda\r\nMessage-ID: <auth@{domain}>\r\nMIME-Version: 1.0\r\n"
        f"Content-Type: text/html; charset=utf-8\r\n\r\n<p>{'agenda planning review ' * 10}</p>{extra}\r\n"
    ).encode()


def scan(body: bytes, *, domain: str = DOMAIN, ip: str = "192.0.2.10", user: str | None = None) -> dict:
    headers = {"From": f"a@{domain}", "Rcpt": "m@mail.example.test", "IP": ip, "Helo": "mx.pass.example.test"}
    headers["Jfm-Tenant"] = "tenant1"
    if user:
        headers["User"] = user
    status, reply = request_scan(body, headers)
    check.assertEqual(status, 200)
    return reply


def expect(reply: dict, *present: str, absent: tuple[str, ...] = ()) -> None:
    observed = set(reply["symbols"])
    check.assertLessEqual(set(present), observed, sorted(observed))
    check.assertFalse(observed & set(absent), sorted(observed))


def write_zone() -> None:
    records = {
        DOMAIN: {"TXT": ["v=spf1 ip4:192.0.2.0/24 -all"], "A": ["192.0.2.10"], "MX": [f"mx.{DOMAIN}"]},
        f"mx.{DOMAIN}": {"A": ["192.0.2.10"]},
        f"_dmarc.{DOMAIN}": {"TXT": ["v=DMARC1; p=reject"]},
        "fail.example.test": {"TXT": ["v=spf1 -all"], "A": ["192.0.2.11"]},
        "_dmarc.fail.example.test": {"TXT": ["v=DMARC1; p=reject"]},
        "66.2.0.192.bl.example.test": {"A": ["127.0.0.2"]},
    }
    for selector in ("sel", "arcsel"):
        # rspamadm prints the record as quoted chunks in zone file syntax.
        chunks = (WORK / f"{selector}.txt").read_text().split('"')[1::2]
        records[f"{selector}._domainkey.{DOMAIN}"] = {"TXT": ["".join(chunks)]}
    zone = {"servfail": ["temp.example.test", "bl-down.example.test"], "records": records}
    (WORK / "zone.json").write_text(json.dumps(zone))


def spf_dmarc_rbl() -> None:
    expect(scan(message(DOMAIN)), "R_SPF_ALLOW", "DMARC_POLICY_ALLOW", absent=("JFM_BL_TEST_LISTED",))
    expect(scan(message(DOMAIN), ip="192.0.2.66"), "JFM_BL_TEST_LISTED")
    expect(scan(message("fail.example.test"), domain="fail.example.test"), "R_SPF_FAIL", "DMARC_POLICY_REJECT")
    expect(
        scan(message("temp.example.test"), domain="temp.example.test"),
        "R_SPF_DNSFAIL",
        "DMARC_DNSFAIL",
        "JFM_BL_DOWN_FAIL",
    )
    log.info("SPF, DMARC and DNSBL verdicts and their DNS failure symbols observed")


def tenant_is_not_authentication() -> None:
    reply = scan(message("fail.example.test"), domain="fail.example.test", user="a@fail.example.test")
    expect(reply, "LOCAL_OUTBOUND", absent=("R_SPF_FAIL", "DMARC_POLICY_REJECT"))
    log.info("A User header marks mail authenticated and skips SPF/DMARC; the tenant must not travel in it")


def header_text(value: object) -> str:
    item = value[0] if isinstance(value, list) else value
    text = item["value"] if isinstance(item, dict) else item
    return text.replace("\r\n", "\n").replace("\n", "\r\n")


def signing() -> None:
    original = message(DOMAIN)
    tampered = original.replace(b"agenda planning", b"agenda tampered")
    signed = scan(original, user=f"a@{DOMAIN}")
    check.assertIn("dkim-signature", signed, signed)
    signature = f"DKIM-Signature: {header_text(signed['dkim-signature'])}\r\n".encode()
    expect(scan(signature + original, ip=FOREIGN_IP), "R_DKIM_ALLOW", "DMARC_POLICY_ALLOW", absent=("R_SPF_ALLOW",))
    expect(scan(signature + tampered, ip=FOREIGN_IP), "R_DKIM_REJECT")
    log.info("Native DKIM signature verifies on the delivered bytes and rejects a modified body")

    added = signed.get("milter", {}).get("add_headers", {})
    seal = b""
    for name in ("ARC-Seal", "ARC-Message-Signature", "ARC-Authentication-Results"):
        check.assertIn(name, added, signed)
        seal += f"{name}: {header_text(added[name])}\r\n".encode()
    expect(scan(seal + original, ip=FOREIGN_IP), "ARC_ALLOW")
    expect(scan(seal + tampered, ip=FOREIGN_IP), "ARC_REJECT")
    log.info("Native ARC seal verifies and rejects a modified body")


def phishing() -> None:
    link = '<a href="http://login.evil-example.net/x">http://www.paypal.com/login</a>'
    expect(scan(message(DOMAIN, link)), "PHISHING")
    log.info("Displayed-domain mismatch raises the native phishing symbol")


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    modes = {
        "zone": write_zone,
        "verdicts": spf_dmarc_rbl,
        "identity": tenant_is_not_authentication,
        "signing": signing,
        "phishing": phishing,
    }
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=modes)
    modes[parser.parse_args().mode]()
