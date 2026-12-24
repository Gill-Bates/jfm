#!/usr/bin/env python3
#
# tests/mail_core/dialup_probe.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Show the shipped Rspamd's verdict for a client address on a block list; runs in a disposable full container."""

import http.client
import json
import logging
import pathlib
import socket
import subprocess
import sys
import time

ADDRESS, ZONES = "192.0.2.10", ("bl-a.example.test", "bl-b.example.test")
MESSAGE = b"From: box@one.example.test\r\nTo: x@remote.example.test\r\nSubject: s\r\n\r\nbody\r\n"
log = logging.getLogger("dialup_probe")
# The runner copies the DNS fixture beside this file.
HERE = pathlib.Path(__file__).parent


class Scan(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(30)
        self.sock.connect("/run/jfm/scan/rspamd.sock")


def scan(user):
    connection = Scan("localhost")
    headers = {"IP": ADDRESS, "From": "box@one.example.test", "Rcpt": "x@remote.example.test", "Jfm-Tenant": "1"}
    connection.request("POST", "/checkv2", MESSAGE, {**headers, "User": "box@one.example.test"} if user else headers)
    reply = json.loads(connection.getresponse().read())
    listed = {name: item for name, item in reply.get("symbols", {}).items() if name.startswith("JFM_")}
    log.info("signed-in=%s action=%s score=%s", user, reply.get("action"), reply.get("score"))
    for name, item in sorted(listed.items()):
        log.info("  %s score=%s options=%s", name, item.get("score"), item.get("options"))
    return reply.get("action")


def main():
    lists = "".join(
        f'  l{index} {{ zone = "{zone}"; codes = ["127.0.0.2"]; ipv6 = true; }}\n' for index, zone in enumerate(ZONES)
    )
    pathlib.Path("/etc/rspamd/jfm-dnsbl.inc").write_text("lists {\n" + lists + "}\n")
    reversed_address = ".".join(reversed(ADDRESS.split(".")))
    records = {f"{reversed_address}.{zone}": {"A": ["127.0.0.2"]} for zone in ZONES}
    (HERE / "zone.json").write_text(json.dumps({"records": records, "servfail": []}))
    subprocess.run(["/usr/local/bin/supervisorctl", "-c", "/etc/jfm/supervisord.conf", "stop", "unbound"], check=True)
    with subprocess.Popen(["/usr/local/bin/python3", "-I", "dns_fixture.py", "zone.json"], cwd=HERE) as dns:
        try:
            subprocess.run(
                ["/usr/local/bin/python3", "-I", "dns_fixture.py", "zone.json", "--point-rspamd"], cwd=HERE, check=True
            )
            subprocess.run(
                ["/usr/local/bin/supervisorctl", "-c", "/etc/jfm/supervisord.conf", "restart", "rspamd"], check=True
            )
            time.sleep(8)
            # Today's verdict for a listed address; a change of it has to be decided, not slip in.
            verdicts = (scan(user=False), scan(user=True))
            if verdicts != ("reject", "add header"):
                log.info("FAIL verdicts changed: %s", verdicts)
                raise SystemExit(1)
        finally:
            dns.terminate()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stdout)
    main()
