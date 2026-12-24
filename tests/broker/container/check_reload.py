#!/usr/bin/env python3
#
# tests/broker/container/check_reload.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Gate for a Dovecot reload, with IMAP enabled for this fixture only; run by run-projection.sh as root."""

import imaplib
import os
import re
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

CONF = Path("/etc/jfm/dovecot/dovecot.conf")
PID = Path("/run/jfm/dovecot/master.pid")
DISABLED, OTHER = "user@one.test", "user@two.test"
RELOAD_SECONDS = 15


def expect(label, expected, actual):
    sys.stdout.write(f"{label}: {actual}\n")
    sys.stdout.flush()
    if actual != expected:
        sys.exit(f"FAIL {label}: expected {expected}")


def enable_imap():
    """A new protocol needs its runtime directories, which only a start creates; Supervisor restarts it."""
    CONF.write_text(CONF.read_text().replace("protocols = lmtp", "protocols = imap lmtp"))
    old = PID.read_text().strip()
    os.kill(int(old), signal.SIGTERM)
    deadline = time.monotonic() + 30
    while not (PID.exists() and PID.read_text().strip() not in {"", old}):
        if time.monotonic() > deadline:
            sys.exit("FAIL Dovecot did not restart")
        time.sleep(0.2)
    time.sleep(3)


def enabled(value):
    """Switch tenant one's mailbox through check_projection.py, as the manager identity."""
    if value:
        subprocess.run(
            [
                "/usr/bin/setpriv",
                "--reuid=jfm-manager",
                "--regid=jfm-manager",
                "--init-groups",
                "/usr/bin/env",
                "python3",
                "-I",
                "-B",
                "/opt/jfm-test/check_projection.py",
                "enabled",
                "1",
            ],
            check=True,
            timeout=150,
        )
    else:
        subprocess.run(
            [
                "/usr/bin/setpriv",
                "--reuid=jfm-manager",
                "--regid=jfm-manager",
                "--init-groups",
                "/usr/bin/env",
                "python3",
                "-I",
                "-B",
                "/opt/jfm-test/check_projection.py",
                "enabled",
                "0",
            ],
            check=True,
            timeout=150,
        )


def session(user, password):
    client = imaplib.IMAP4("127.0.0.1", 143, timeout=15)
    client.login(user, password)
    client.select()
    return client


def login(user, password):
    """ "accepted", "rejected" for refused credentials only, otherwise the error."""
    try:
        client = session(user, password)
    except (OSError, imaplib.IMAP4.error) as error:
        return "rejected" if "AUTHENTICATIONFAILED" in str(error) else f"error: {error}"
    client.shutdown()
    return "accepted"


class Lmtp:
    def __init__(self):
        self.socket = socket.socket(socket.AF_UNIX)
        self.socket.settimeout(15)
        self.socket.connect("/run/jfm/lmtp/lmtp")
        self.stream = self.socket.makefile("rb")
        self.reply()
        self.command("LHLO probe.test")
        self.command("MAIL FROM:<probe@probe.test>")

    def reply(self):
        """The status code of the next final reply line."""
        while True:
            line = self.stream.readline().decode(errors="replace")
            if not line or re.match(r"\d{3} ", line):
                return line[:3]

    def command(self, text):
        self.socket.sendall(f"{text}\r\n".encode())
        return self.reply()


def delivery_across_reload():
    line = Lmtp()
    expect("RCPT before DATA", "250", line.command(f"RCPT TO:<{OTHER}>"))
    expect("DATA", "354", line.command("DATA"))
    line.socket.sendall(b"Subject: probe\r\nX-Probe: reload\r\n\r\nfirst half\r\n")
    os.kill(int(PID.read_text()), signal.SIGHUP)
    time.sleep(2)
    expect("delivery with a reload during DATA", "250", line.command("second half\r\n."))
    found = subprocess.run(
        [
            "/usr/bin/doveadm",
            "-c",
            "/etc/jfm/dovecot/dovecot.conf",
            "search",
            "-u",
            "user@two.test",
            "mailbox",
            "INBOX",
            "header",
            "X-Probe",
            "reload",
        ],
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    expect("delivered copies", 1, len(found.stdout.splitlines()))


def main(password):
    enable_imap()
    enabled(True)
    time.sleep(2)
    other = session(OTHER, password)
    delivery_across_reload()
    expect("login before disable", "accepted", login(DISABLED, password))
    enabled(False)
    # The reload signal is asynchronous; a login still accepted after this bound is a failure.
    deadline = time.monotonic() + RELOAD_SECONDS
    while login(DISABLED, password) != "rejected" and time.monotonic() < deadline:
        time.sleep(0.2)
    expect("new login of the disabled user", "rejected", login(DISABLED, password))
    expect("new login of another user", "accepted", login(OTHER, password))
    expect("new RCPT for the disabled user", "550", Lmtp().command(f"RCPT TO:<{DISABLED}>"))
    expect("open session of another user", "OK", other.noop()[0])


if __name__ == "__main__":
    main(sys.argv[1])
