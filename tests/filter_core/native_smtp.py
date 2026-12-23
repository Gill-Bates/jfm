#!/usr/bin/env python3
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0

"""Final SMTP DATA reply of the inbound scan module in an isolated KumoMTA fixture."""

import argparse
import logging
import smtplib
import sqlite3
from pathlib import Path

from native_filter import HAM, check

log = logging.getLogger("native_smtp")
PROJECTION = Path("/var/lib/jfm/projections/kumomta")


def projection() -> None:
    target = PROJECTION / "fixture"
    target.mkdir(parents=True)
    database = sqlite3.connect(target / "policy.sqlite")
    with database:
        database.execute("CREATE TABLE recipients (address TEXT PRIMARY KEY, tenant_id TEXT, target TEXT)")
        for address, tenant in (("m@one.example.test", "one"), ("m@two.example.test", "two")):
            database.execute("INSERT INTO recipients VALUES (?, ?, ?)", (address, tenant, address))
    database.close()
    for path in (target, target / "policy.sqlite"):
        path.chmod(0o755)
    (PROJECTION / "current").symlink_to(target)


def send(expected: int, recipients: list[str]) -> None:
    with smtplib.SMTP("127.0.0.1", 2525, timeout=60, local_hostname="mx.sender.example.test") as client:
        client.ehlo()
        check.assertEqual(client.mail("a@sender.example.test")[0], 250)
        for recipient in recipients:
            check.assertEqual(client.rcpt(recipient)[0], 250)
        code, text = client.data(HAM.replace(b"agenda ", b"agenda\r\n"))
    log.info("DATA reply for %s: %s %s", recipients, code, text.decode(errors="replace")[:90])
    check.assertEqual(code, expected)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("expected", help="expected DATA code, or 'projection' to create the synthetic table")
    parser.add_argument("recipients", nargs="*", default=["m@one.example.test"])
    arguments = parser.parse_args()
    if arguments.expected == "projection":
        projection()
    else:
        send(int(arguments.expected), arguments.recipients or ["m@one.example.test"])
