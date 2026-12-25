#!/usr/bin/env python3
#
# tests/mail_core/public_listener_native.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Native checks of the public SMTP listener; runs as root inside a throwaway container."""

import fcntl
import itertools
import json
import logging
import os
import pathlib
import secrets
import shutil
import smtplib
import socket
import sqlite3
import ssl
import struct
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DB = pathlib.Path("/var/lib/jfm/projections/kumomta/current/policy.sqlite")
WORK = pathlib.Path("/run/jfm-public")
LOG = WORK / "kumo.log"
USER, SENDER = "m@one.example.test", "s@remote.example.test"
OTHER = "192.0.2.10"
SERVICE_READY, SMTP_OK, SMTP_CLOSING = 220, 250, 421
SPLIT_DEFER, RECEIVE_SECONDS = 452, 300
SCAN_DEFER, COMMAND_ERRORS, SMTP_REJECT, TOO_BIG = 451, 500, 550, 552
MIB = 1048576
DEFAULT_SIZE = 25 * MIB
TOTAL_LIMIT = 200
SERVE_SECONDS = 120
# A refused mail must be accepted within this time by a client that doubles its wait up to the cap.
RETRY_SECONDS, FIRST_WAIT, LONGEST_WAIT = 300, 1.0, 30.0
DELIVERY_SECONDS = 180
DELIVERED = WORK / "delivered.log"
PEAK = WORK / "working-set.peak"
SMALL_IDS = [f"small-{index}" for index in range(50)]
LARGE_BATCHES = {name: [f"{name}-{index}" for index in range(count)] for name, count in (("ten", 10), ("forty", 40))}
NO_RECIPIENT = 503
SOURCE_LIMIT = 10
# The 8 GiB functional container: (6144 MiB soft limit - 1356 services - 512 reserve) / 2.
BUDGET = 2138 * MIB
# An alias of 10 targets must fit once: (10 + 12) copies.
CEILING = BUDGET // 22
SHARE_SESSIONS = 8
SECOND_USER = "n@two.example.test"
# The settings page offers at most this size; an alias of this many targets must still take it.
OFFERED_SIZE, ALIAS_TARGETS, ALIAS, ALIAS_ID = 50 * 1048576, 10, "ten@one.example.test", "alias-at-largest"
IDLE_SECONDS, HELD_MAX_SECONDS, SHIPPED_HELD_SECONDS = 90, 5, 300
HANDSHAKE_SECONDS = 30 * 60
LEDGER = WORK / "ledger.sqlite"
# Documentation addresses in one /48 with a /64 each; SITE_SESSIONS receptions at the default size fill its share.
SITE, SITE_SESSIONS = [f"2001:db8:0:{index:x}::1" for index in range(1, 121)], 17
SOURCES = (f"127.{high}.{low}.1" for high, low in itertools.product(range(1, 250), range(1, 250)))
ADMIN_PORT = 8000
log = logging.getLogger("public_listener_native")
POLICY = """
local kumo = require 'kumo'
-- The engine allows one init handler: run the base policy's, then open the listener, as activation will.
local on, base_init = kumo.on, nil
kumo.on = function(name, handler)
  if name == 'init' then base_init = handler else on(name, handler) end
end
dofile '/etc/jfm/kumo/init.lua'
kumo.on = on
local listener = dofile '/etc/jfm/kumo/public_listener.lua'
listener.limits.held_max_seconds = {held}
local open = listener.activate {{ listen = {{ {listen} }}, hostname = 'mx.example.test',
  tls_certificate = '{cert}', tls_private_key = '/run/jfm-public/key.pem',
  scan_url = 'http://127.0.0.1:11333/checkv2',
  ledger_path = '/run/jfm-public/ledger.sqlite' }}
kumo.on('init', function()
  base_init()
  open()
end)
"""
FAILED = []


SCANNED_PEERS = []


class Scanner(BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        SCANNED_PEERS.append(self.headers["IP"])
        symbols = {"JFM_DNSBL_STATUS": {"options": ["configured=2", "answered=2", "failed=0"]}}
        symbols["JFM_BAYES_BACKEND_OK"] = {}
        body = json.dumps({"is_skipped": False, "action": "no action", "symbols": symbols})
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *args):
        pass


def check(label, ok, detail=""):
    log.info("%s %s %s", "PASS" if ok else "FAIL", label, "" if ok else detail)
    if not ok:
        FAILED.append(label)


def set_limit(value):
    with sqlite3.connect(DB) as db:
        db.execute("UPDATE policy_settings SET max_message_bytes = ?", (value,))


def write_limits():
    """The shipped calculation, from this container's real memory limit."""
    subprocess.run(
        ["/usr/bin/bash", "-c", "source <(head -n -1 /tmp/jfm-start); write_limits /run/jfm/limits"], check=True
    )


def prepare():
    write_limits()
    DB.parent.mkdir(parents=True, exist_ok=True)
    DB.unlink(missing_ok=True)
    with sqlite3.connect(DB) as db:
        db.executescript("""
            CREATE TABLE domains(tenant_id TEXT, name TEXT, enabled INTEGER);
            CREATE TABLE recipients(tenant_id TEXT, address TEXT, target TEXT);
            CREATE TABLE occupied(tenant_id TEXT, address TEXT PRIMARY KEY, kind TEXT, receive_state TEXT);
            CREATE TABLE senders(tenant_id TEXT, address TEXT PRIMARY KEY, mailbox TEXT);
            CREATE TABLE catchalls(tenant_id TEXT, domain TEXT PRIMARY KEY, target TEXT);
            CREATE TABLE policy_settings(max_message_bytes);
        """)
        db.execute("INSERT INTO domains VALUES (1, 'one.example.test', 1)")
        rows = [(USER, USER), ("team@one.example.test", USER)]
        db.executemany("INSERT INTO recipients VALUES (1, ?, ?)", rows)
        db.execute("INSERT INTO policy_settings VALUES (?)", (MIB,))
        boxes = [f"box{index}@one.example.test" for index in range(ALIAS_TARGETS)]
        db.executemany("INSERT INTO recipients VALUES (1, ?, ?)", [(box, box) for box in boxes])
        db.executemany("INSERT INTO recipients VALUES (1, ?, ?)", [(ALIAS, box) for box in boxes])
        db.execute("INSERT INTO domains VALUES (2, 'two.example.test', 1)")
        db.execute("INSERT INTO recipients VALUES (2, ?, ?)", (SECOND_USER, SECOND_USER))
        db.execute(
            "INSERT INTO occupied SELECT DISTINCT tenant_id, address,"
            " CASE WHEN address = target THEN 'mailbox' ELSE 'alias' END, 'ready' FROM recipients"
        )
        db.execute(
            "INSERT INTO senders SELECT tenant_id, address, target FROM recipients"
            " WHERE address NOT IN (SELECT address FROM recipients GROUP BY address HAVING count(*) > 1)"
        )
        db.execute("INSERT INTO domains VALUES ('1', 'disabled.example.test', 0)")
        for address, kind, state in (
            ("send@one.example.test", "mailbox", "receive_blocked"),
            ("nopw@one.example.test", "mailbox", "no_password"),
            ("paused@one.example.test", "mailbox", "mailbox_disabled"),
            ("dead@one.example.test", "alias", "no_live_target"),
        ):
            db.execute("INSERT INTO occupied VALUES ('1', ?, ?, ?)", (address, kind, state))
        db.execute("INSERT INTO senders VALUES ('1', 'send@one.example.test', 'send@one.example.test')")
    DB.chmod(0o644)
    WORK.mkdir(exist_ok=True)
    subprocess.run(
        [
            "/usr/bin/openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=mx.example.test",
            "-addext",
            "subjectAltName=IP:127.0.0.1,DNS:mx.example.test",
            "-keyout",
            "/run/jfm-public/key.pem",
            "-out",
            "/run/jfm-public/cert.pem",
        ],
        check=True,
        capture_output=True,
    )
    for root in ("/var/spool/kumomta", "/var/log/kumomta", str(WORK)):
        for directory, _, files in os.walk(root):
            for path in (directory, *(pathlib.Path(directory, name) for name in files)):
                shutil.chown(path, "kumod")
    with socket.socket() as sock:
        for request, value in ((0x8916, OTHER), (0x891C, "255.255.255.255")):  # SIOCSIFADDR, SIOCSIFNETMASK
            fcntl.ioctl(sock, request, struct.pack("16sH2s4s8x", b"lo:1", socket.AF_INET, b"", socket.inet_aton(value)))
    with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as sock:
        loopback = socket.if_nametoindex("lo")
        for address in SITE:  # SIOCSIFADDR with in6_ifreq
            fcntl.ioctl(sock, 0x8916, struct.pack("16sIi", socket.inet_pton(socket.AF_INET6, address), 128, loopback))


def start(cert="cert.pem", held=HELD_MAX_SECONDS, listen="'0.0.0.0:2525', '[::1]:2525'"):
    (WORK / "policy.lua").write_text(POLICY.format(cert=WORK / cert, held=held, listen=listen))
    with LOG.open("a") as output:
        return subprocess.Popen(
            ["/opt/kumomta/sbin/kumod", "--user", "kumod", "--policy", "/run/jfm-public/policy.lua"],
            stdout=output,
            stderr=output,
        )


def listening():
    try:
        socket.create_connection(("127.0.0.1", 2525), 1).close()
    except OSError:
        return False
    return True


def held_bytes():
    with sqlite3.connect(LEDGER) as db:
        return db.execute("SELECT COALESCE(SUM(bytes), 0) FROM held").fetchone()[0]


def settled():
    for _ in range(20):
        if not held_bytes():
            return True
        time.sleep(0.25)
    return False


def fill(amount):
    with sqlite3.connect(LEDGER) as db:
        db.execute("INSERT OR REPLACE INTO held VALUES ('fill', '', ?, ?)", (amount, int(time.time()) + 600))
    if not amount:
        with sqlite3.connect(LEDGER) as db:
            db.execute("DELETE FROM held WHERE id = 'fill'")


def client(host="127.0.0.1", source=None):
    # A distinct loopback source per client keeps the per-source limits out of unrelated checks.
    if source is None and host == "127.0.0.1":
        source = next(SOURCES)
    smtp = smtplib.SMTP(timeout=30, source_address=(source, 0) if source else None)
    code, text = smtp.connect(host, 2525)
    if code != SERVICE_READY:
        raise smtplib.SMTPConnectError(code, text)
    smtp.ehlo("remote.example.test")
    return smtp


def data(smtp, payload, recipient=USER):
    """Return the code that decided the transaction: the first refusal or the DATA reply."""
    for code, _ in (smtp.mail(SENDER), smtp.rcpt(recipient)):
        if code != SMTP_OK:
            smtp.rset()
            return code
    return smtp.data(payload)[0]


def raw(payload):
    """Send one DATA payload byte for byte and return every reply that follows it."""
    with socket.create_connection(("127.0.0.1", 2525), 30) as sock:
        stream = sock.makefile("rb")
        stream.readline()
        for command in ("EHLO x.example.test", f"MAIL FROM:<{SENDER}>", f"RCPT TO:<{USER}>", "DATA"):
            sock.sendall(command.encode() + b"\r\n")
            while stream.readline()[3:4] == b"-":
                pass
        sock.sendall(payload + b"QUIT\r\n")
        return stream.read()


def mail(size, ident="t"):
    line = b"x" * 70 + b"\r\n"
    return f"Subject: {ident}\r\n\r\n".encode() + line * (size // len(line))


def every_line(_line):
    return True


def lmtp_capture(delivered, keep=every_line):
    """Minimal LMTP sink that keeps the delivered messages."""
    path = pathlib.Path("/run/jfm/lmtp/lmtp")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.unlink(missing_ok=True)
    server = socket.socket(socket.AF_UNIX)
    server.bind(str(path))
    path.chmod(0o666)
    server.listen()

    def serve(connection):
        with connection, connection.makefile("rb") as stream:
            connection.sendall(b"220 sink\r\n")
            for line in stream:
                verb = line[:4].upper()
                if verb == b"DATA":
                    connection.sendall(b"354 go\r\n")
                    body = []
                    for part in stream:
                        if part == b".\r\n":
                            break
                        if keep(part):
                            body.append(part)
                    delivered.append(b"".join(body))
                connection.sendall(b"221 bye\r\n" if verb == b"QUIT" else b"250 2.0.0 ok\r\n")

    def accept():
        while True:
            threading.Thread(target=serve, args=(server.accept()[0],), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()


def check_trace(delivered):
    smtp = client()
    smtp.mail(SENDER)
    smtp.rcpt("team@one.example.test")
    accepted = smtp.data(b"Subject: trace\r\n\r\nbody\r\n")[0] == SMTP_OK
    smtp.close()
    for _ in range(60):
        found = [item for item in delivered if b"Subject: trace" in item]
        if found:
            break
        time.sleep(0.5)
    head = found[0].split(b"\r\n\r\n")[0] if found else b""
    hidden = USER.encode() not in head and b"X-KumoRef" not in head
    check("trace-hides-target", accepted and b"Received: from remote.example.test" in head and hidden, head)


def check_recipients():
    for label, host, source in (("loopback", "127.0.0.1", None), ("ipv6", "::1", None), ("other", OTHER, OTHER)):
        smtp = client(host, source)
        smtp.mail(SENDER)
        check(f"no-relay-{label}", smtp.rcpt("x@remote.example.test")[0] == SMTP_REJECT)
        check(f"unknown-recipient-{label}", smtp.rcpt("no@one.example.test")[0] == SMTP_REJECT)
        smtp.close()
    with sqlite3.connect(DB) as db:
        db.execute("INSERT INTO catchalls VALUES ('1', 'one.example.test', ?)", (USER,))
    try:
        smtp = client()
        smtp.mail(SENDER)
        check("catchall-unknown", smtp.rcpt("unknown@one.example.test")[0] == SMTP_OK)
        for local in ("send", "nopw", "paused", "dead"):
            check(f"catchall-does-not-open-{local}", smtp.rcpt(f"{local}@one.example.test")[0] == SMTP_REJECT)
        check("disabled-domain-no-relay", smtp.rcpt("unknown@disabled.example.test")[0] == SMTP_REJECT)
        check("catchall-data", smtp.data(b"Subject: catchall\r\n\r\nbody\r\n")[0] == SMTP_OK)
        smtp.close()
    finally:
        with sqlite3.connect(DB) as db:
            db.execute("DELETE FROM catchalls")


def check_session():
    smtp = client()
    features = smtp.esmtp_features
    check("size-advertised", features.get("size") == str(MIB), features)
    check("starttls-no-auth", "starttls" in features and "auth" not in features, features)
    replies = [smtp.docmd("VRFY", USER), smtp.docmd("EXPN", "team")]
    silent = all(code >= COMMAND_ERRORS and USER.encode() not in text for code, text in replies)
    check("vrfy-expn-disclose-nothing", silent, replies)
    check("auth-refused", smtp.docmd("AUTH", "PLAIN AGEAYg==")[0] >= COMMAND_ERRORS)
    check("plain-accept", data(smtp, mail(1000)) == SMTP_OK)
    smtp.starttls(context=ssl.create_default_context(cafile=WORK / "cert.pem"))
    smtp.ehlo("remote.example.test")
    check("tls-no-auth", "auth" not in smtp.esmtp_features, smtp.esmtp_features)
    check("tls-auth-refused", smtp.docmd("AUTH", "PLAIN AGEAYg==")[0] >= COMMAND_ERRORS)
    check("tls-accept", data(smtp, mail(1000)) == SMTP_OK)
    smtp.close()


def check_sizes():
    smtp = client()
    code = data(smtp, mail(2 * MIB))
    check("oversize-without-size", code == TOO_BIG, code)
    # The pinned engine keeps the transaction open after this refusal.
    smtp.rset()
    code = data(smtp, mail(MIB + 20000))
    check("oversize-just-above", code == TOO_BIG, code)
    smtp.mail(SENDER, [f"SIZE={4 * MIB}"])
    smtp.rcpt(USER)
    check("oversize-declared", smtp.data(mail(2 * MIB))[0] == TOO_BIG)
    set_limit(4 * MIB)
    smtp.close()
    smtp = client()
    reloaded = smtp.esmtp_features.get("size") == str(4 * MIB) and data(smtp, mail(2 * MIB)) == SMTP_OK
    check("size-reloaded", reloaded)
    set_limit(512 * MIB)
    smtp.close()
    smtp = client()
    check("size-capped", smtp.esmtp_features.get("size") == str(CEILING), smtp.esmtp_features)
    smtp.close()
    set_limit(40 * MIB)
    smtp = client()
    check("size-above-default-advertised", smtp.esmtp_features.get("size") == str(40 * MIB), smtp.esmtp_features)
    check("size-above-default-accepted", data(smtp, mail(30 * MIB)) == SMTP_OK)
    check("size-above-default-enforced", data(smtp, mail(41 * MIB)) == TOO_BIG)
    smtp.quit()


def forget_reservations():
    """Entries that earlier checks left to expire would hide what the next one releases."""
    with sqlite3.connect(LEDGER) as db:
        db.execute("DELETE FROM held WHERE bytes > 0")


def check_budget():
    set_limit(MIB)
    forget_reservations()
    smtp = client()
    check("release-after-accept", data(smtp, mail(1000)) == SMTP_OK and settled())
    kept = data(smtp, mail(2 * MIB)) == TOO_BIG and held_bytes() > 0
    check("oversize-keeps-the-reservation", kept, held_bytes())
    fill(BUDGET - held_bytes())
    check("data-again-is-still-reserved", smtp.data(mail(1000))[0] == SMTP_OK)
    fill(0)
    check("release-after-data-without-rcpt", settled())
    kept = data(smtp, mail(2 * MIB)) == TOO_BIG
    smtp.rset()
    check("release-after-oversize-and-rset", kept and settled())
    fill(BUDGET)
    smtp.mail(SENDER)
    refused = smtp.rcpt(USER)
    check("budget-used-up-before-body", refused[0] == SPLIT_DEFER and b"4.3.1" in refused[1], refused)
    smtp.rset()
    size = 2 * int(client_size())
    fill(BUDGET - size)
    smtp = client()
    check("budget-used-up-at-split", data(smtp, mail(MIB // 2)) == SPLIT_DEFER)
    fill(0)
    check("release-after-split-refusal", data(smtp, mail(1000)) == SMTP_OK and settled())
    smtp.mail(SENDER)
    smtp.rcpt(USER)
    smtp.rset()
    check("release-after-rset", settled())
    smtp.mail(SENDER)
    smtp.rcpt(USER)
    smtp.putcmd("data")
    smtp.getreply()
    taken = held_bytes()
    smtp.close()
    check("client-gone-keeps-expiring-entry", taken > 0 and held_bytes() == taken, (taken, held_bytes()))
    with sqlite3.connect(LEDGER) as db:
        remaining = db.execute("SELECT MAX(expires) FROM held WHERE bytes > 0").fetchone()[0] - time.time()
        db.execute("DELETE FROM held")
    check("abandoned-entry-expires", 0 < remaining <= RECEIVE_SECONDS, remaining)
    LEDGER.rename(WORK / "ledger.saved")
    LEDGER.mkdir()
    try:
        client()
        unavailable = 0
    except smtplib.SMTPException as error:
        unavailable = getattr(error, "smtp_code", 0)
    check("ledger-unavailable-refuses", unavailable == SMTP_CLOSING, unavailable)
    LEDGER.rmdir()
    (WORK / "ledger.saved").rename(LEDGER)


def remaining(kind):
    with sqlite3.connect(LEDGER) as db:
        newest = db.execute("SELECT MAX(expires) FROM held WHERE substr(id, 1, 1) = ?", (kind,)).fetchone()[0]
    return (newest or 0) - time.time()


def check_abandoned():
    """Before DATA: QUIT releases at once, a silent disconnect only leaves the short lifetime."""
    smtp = client()
    smtp.mail(SENDER)
    smtp.rcpt(USER)
    smtp.quit()
    check("rcpt-quit-releases", settled(), held_bytes())
    smtp = client()
    smtp.mail(SENDER)
    smtp.rcpt(USER)
    smtp.close()
    check("rcpt-close-expires-soon", held_bytes() > 0 and remaining("b") <= IDLE_SECONDS, remaining("b"))
    with sqlite3.connect(LEDGER) as db:
        db.execute("DELETE FROM held")
    # The policy under test lowers the total age of a held reservation to a few seconds.
    smtp = client()
    smtp.mail(SENDER)
    smtp.rcpt(USER)
    time.sleep(HELD_MAX_SECONDS + 1)
    code = smtp.noop()[0]
    check("held-too-long-421", code == SMTP_CLOSING and settled(), code)


def check_held_starttls(engine):
    """An expired transaction must not turn the STARTTLS reply into a refusal: the engine would crash."""
    smtp = client()
    smtp.mail(SENDER)
    smtp.rcpt(USER)
    time.sleep(HELD_MAX_SECONDS + 1)
    try:
        smtp.starttls(context=ssl.create_default_context(cafile=WORK / "cert.pem"))
        code = smtp.ehlo("remote.example.test")[0]
    except (smtplib.SMTPException, OSError) as error:
        code = repr(error)
    smtp.close()
    time.sleep(2)
    served = engine.poll() is None and refusal() == SERVICE_READY
    check("held-starttls-engine-survives", served, engine.poll())
    check("held-starttls-next-reply-closes", code == SMTP_CLOSING and settled(), code)


def check_tenants():
    smtp = client()
    smtp.mail(SENDER)
    codes = [smtp.rcpt(USER)[0], smtp.rcpt(SECOND_USER)[0], smtp.data(mail(1000))[0]]
    check("second-tenant-452", codes == [SMTP_OK, SPLIT_DEFER, SMTP_OK], codes)
    smtp.mail(SENDER)
    codes = [smtp.rcpt(SECOND_USER)[0], smtp.data(mail(1000))[0]]
    check("next-transaction-takes-the-other-tenant", codes == [SMTP_OK, SMTP_OK], codes)
    code = data(smtp, mail(1000), ALIAS)
    check("alias-with-several-targets", code == SMTP_OK, code)
    smtp.quit()


def check_handshake():
    smtp = client(OTHER, OTHER)
    smtp.docmd("STARTTLS")
    kept = remaining("s")
    check("silent-handshake-keeps-its-slot", IDLE_SECONDS < kept <= HANDSHAKE_SECONDS, kept)
    smtp.close()
    with sqlite3.connect(LEDGER) as db:
        db.execute("DELETE FROM held")


def client_size():
    smtp = client()
    size = smtp.esmtp_features["size"]
    smtp.quit()
    return size


def send_with_backoff(ident, size, codes):
    """Send one mail, retrying refusals with exponential backoff; return the seconds it took or None."""
    payload, began, wait = mail(size, ident), time.monotonic(), FIRST_WAIT
    while time.monotonic() - began < RETRY_SECONDS:
        try:
            smtp = client()
            code = data(smtp, payload)
            smtp.quit()
        except smtplib.SMTPException as error:
            code = getattr(error, "smtp_code", 0)
            log.info("REFUSED %s", getattr(error, "smtp_error", error))
        codes.append(code)
        if code == SMTP_OK:
            return time.monotonic() - began
        time.sleep(wait * (500 + secrets.randbelow(1000)) / 1000)
        wait = min(wait * 2, LONGEST_WAIT)
    return None


def send_parallel(idents, size):
    codes, seconds = [], []
    threads = [
        threading.Thread(target=lambda ident=ident: seconds.append(send_with_backoff(ident, size, codes)))
        for ident in idents
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    accepted = sorted(value for value in seconds if value is not None)
    label = f"{len(idents)}x{size}"
    check(f"{label}-only-250-and-452", set(codes) <= {SMTP_OK, SPLIT_DEFER}, sorted(set(codes)))
    check(f"{label}-all-accepted-on-retry", len(accepted) == len(idents), f"{len(accepted)} of {len(idents)}")
    refused = codes.count(SPLIT_DEFER)
    if accepted:
        median, last = accepted[len(accepted) // 2], accepted[-1]
        log.info("MEASURE %s: %d refusals, median %.2f s, last accepted %.1f s", label, refused, median, last)


def check_load():
    send_parallel(SMALL_IDS, 2000)
    for idents in LARGE_BATCHES.values():
        send_parallel(idents, 24 * MIB)
    began = time.monotonic()
    check("serves-again-after-load", refusal() == SERVICE_READY and time.monotonic() - began < SERVE_SECONDS)


def verify_delivery():
    """Every accepted mail of the load arrives exactly once; also reports the container's memory peak."""
    expected = sorted([*SMALL_IDS, *(ident for idents in LARGE_BATCHES.values() for ident in idents)])
    deadline = time.monotonic() + DELIVERY_SECONDS
    found = []
    while time.monotonic() < deadline:
        found = sorted(DELIVERED.read_text().split()) if DELIVERED.exists() else []
        if len(found) >= len(expected):
            break
        time.sleep(2)
    missing, extra = set(expected) - set(found), len(found) - len(set(found))
    check("delivered-exactly-once", found == expected, f"missing {sorted(missing)[:5]}, duplicates {extra}")
    peak = int(pathlib.Path("/sys/fs/cgroup/memory.peak").read_text())
    working = int(PEAK.read_text())
    log.info("MEASURE peak: working set %d MiB, with inactive cache %d MiB", working // MIB, peak // MIB)
    return int(bool(FAILED))


def check_source_share():
    set_limit(DEFAULT_SIZE)
    held = []
    for _ in range(SHARE_SESSIONS + 1):
        smtp = client(OTHER, OTHER)
        smtp.mail(SENDER)
        held.append((smtp, smtp.rcpt(USER)[0]))
    codes = [code for _, code in held]
    check("source-share-452", codes == [SMTP_OK] * SHARE_SESSIONS + [SPLIT_DEFER], codes)
    other = client()
    other.mail(SENDER)
    check("other-source-keeps-its-share", other.rcpt(USER)[0] == SMTP_OK)
    for smtp in (other, *(smtp for smtp, _ in held)):
        smtp.rset()
        smtp.quit()
    set_limit(MIB)


def check_site_share():
    set_limit(DEFAULT_SIZE)
    held, codes = [], []
    for index in range(SITE_SESSIONS + 1):
        source = SITE[index // SHARE_SESSIONS]
        smtp = client("::1", source)
        smtp.mail(SENDER)
        codes.append(smtp.rcpt(USER)[0])
        held.append(smtp)
    check("site-share-452", codes == [SMTP_OK] * SITE_SESSIONS + [SPLIT_DEFER], codes)
    other = client()
    other.mail(SENDER)
    check("other-site-keeps-its-share", other.rcpt(USER)[0] == SMTP_OK)
    for smtp in (other, *held):
        smtp.rset()
        smtp.quit()
    set_limit(MIB)


def check_abuse():
    refused = str(TOO_BIG).encode()
    reply = raw(b"Subject: a\r\n\r\nbody\n.\nMAIL FROM:<evil@remote.example.test>\r\n.\r\n")
    check("smuggling-bare-lf", reply.startswith(refused), reply)
    reply = raw(b"Subject: a\r\n\r\nbody\r.\r\nmore\r\n.\r\n")
    check("smuggling-bare-cr", reply.startswith(refused), reply)
    smtp = client()
    smtp.mail(SENDER)
    codes = [smtp.rcpt(f"n{i}@one.example.test")[0] for i in range(10)]
    check("invalid-recipient-limit", codes == [SMTP_REJECT] * 9 + [SMTP_CLOSING], codes)


def check_scan_down(scanner):
    scanner.shutdown()
    scanner.server_close()
    smtp = client()
    check("scan-down", data(smtp, mail(1000)) == SCAN_DEFER)
    smtp.close()
    check("scan-failure-logged", "inbound scan failed for " in LOG.read_text())


def refusal(source=None):
    try:
        client(source=source).quit()
    except smtplib.SMTPException as error:
        return getattr(error, "smtp_code", 0)
    return SERVICE_READY


def check_connections():
    held = [client(OTHER, OTHER) for _ in range(SOURCE_LIMIT)]
    check("source-session-limit-421", refusal(OTHER) == SMTP_CLOSING)
    check("other-source-served", refusal() == SERVICE_READY)
    held.pop().quit()
    check("quit-releases-session", refusal(OTHER) == SERVICE_READY)
    for smtp in held:
        smtp.quit()
    codes = [refusal("127.250.0.1") for _ in range(40)]
    check("source-rate-421", SMTP_CLOSING in codes, codes)
    held, refused = [], 0
    try:
        held.extend(client() for _ in range(TOTAL_LIMIT + 10))
    except smtplib.SMTPException as error:
        refused = getattr(error, "smtp_code", 0)
    check("total-limit-421", refused == SMTP_CLOSING and len(held) == TOTAL_LIMIT // 2, (refused, len(held)))
    other_family, refused = [], 0
    try:
        other_family.extend(client("::1", source) for source in SITE[10 : TOTAL_LIMIT // 2 + 20])
    except smtplib.SMTPException as error:
        refused = getattr(error, "smtp_code", 0)
    total = len(other_family) + len(held)
    check("second-listener-within-total", refused == SMTP_CLOSING and total == TOTAL_LIMIT, (refused, total))
    for smtp in (*held, *other_family):
        smtp.quit()


def check_dual_stack(delivered):
    """One [::] listener serves IPv4 peers as ::ffff:a.b.c.d: each address stays its own source."""
    process = start(listen="'[::]:2525'")
    try:
        for _ in range(60):
            if listening():
                break
            time.sleep(0.5)
        first, second = "127.251.0.1", "127.252.0.1"
        held = [client(source=first) for _ in range(SOURCE_LIMIT)]
        codes = (refusal(first), refusal(second))
        check("mapped-sources-counted-apart", codes == (SMTP_CLOSING, SERVICE_READY), codes)
        smtp = held.pop()
        smtp.mail(SENDER)
        smtp.rcpt(USER)
        accepted = smtp.data(b"Subject: mapped\r\n\r\nbody\r\n")[0] == SMTP_OK
        for session in (smtp, *held):
            session.quit()
        for _ in range(60):
            found = [item for item in delivered if b"Subject: mapped" in item]
            if found:
                break
            time.sleep(0.5)
        head = found[0].split(b"\r\n\r\n")[0] if found else b""
        check("mapped-peer-scanned-as-ipv4", SCANNED_PEERS[-1:] == [first], SCANNED_PEERS[-1:])
        check("mapped-peer-traced-as-ipv4", accepted and f"([{first}])".encode() in head, head)
    finally:
        process.kill()
        process.wait()


def checks(scanner, delivered, engine):
    check_recipients()
    check_session()
    check_sizes()
    check_abuse()
    check_trace(delivered)
    check_budget()
    check_abandoned()
    check_held_starttls(engine)
    check_tenants()
    check_handshake()
    check_source_share()
    check_site_share()
    check_connections()
    check_scan_down(scanner)


def check_closed_states():
    base = subprocess.Popen(
        ["/opt/kumomta/sbin/kumod", "--user", "kumod", "--policy", "/etc/jfm/kumo/init.lua"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(8)
    rows = [row for name in ("tcp", "tcp6") for row in pathlib.Path("/proc/net", name).read_text().splitlines()]
    listen = {int(row.split()[1].rsplit(":", 1)[1], 16) for row in rows if " 0A " in row}
    check("base-policy-no-port-25", base.poll() is None and ADMIN_PORT in listen and not listen & {25, 2525}, listen)
    base.kill()
    base.wait()

    budget = pathlib.Path("/run/jfm/limits/memory-budget-bytes")
    for label, content, reason in (
        ("missing-limit-file", None, "missing or invalid limit file"),
        ("invalid-limit-file", "lots\n", "missing or invalid limit file"),
        ("zero-budget", "0\n", "cannot hold one message"),
    ):
        budget.unlink()
        if content:
            budget.write_text(content)
        process = start()
        time.sleep(8)
        refused = reason in LOG.read_text()
        check(f"{label}-stays-closed", refused and not listening())
        process.kill()
        process.wait()
        LOG.write_text("")
        write_limits()

    process = start("missing.pem")
    time.sleep(8)
    check("missing-certificate-stays-closed", not listening() and "unreadable or invalid TLS" in LOG.read_text())
    process.kill()
    process.wait()


class Record(list):
    """Keeps only the subject of each delivered mail, so the sink adds little to the measured memory."""

    def append(self, item):
        with DELIVERED.open("a") as file:
            file.write(item.decode().partition(":")[2].strip() + "\n")


def sample_working_set():
    """Keep the peak of the value the engine compares with its limit: current - inactive_file, at least anon."""
    cgroup, peak = pathlib.Path("/sys/fs/cgroup"), 0
    while True:
        stat = dict(line.split() for line in (cgroup / "memory.stat").read_text().splitlines())
        current = int((cgroup / "memory.current").read_text()) - int(stat["inactive_file"])
        peak = max(peak, current, int(stat["anon"]))
        PEAK.write_text(str(peak))
        time.sleep(0.2)


def serve():
    """Engine side of the load check: the generator runs in a second container and is not measured."""
    prepare()
    set_limit(DEFAULT_SIZE)
    scanner = ThreadingHTTPServer(("127.0.0.1", 11333), Scanner)
    threading.Thread(target=scanner.serve_forever, daemon=True).start()
    lmtp_capture(Record(), keep=lambda line: line.startswith(b"Subject:"))
    threading.Thread(target=sample_working_set, daemon=True).start()
    start(held=SHIPPED_HELD_SECONDS).wait()


def alias_delivered():
    """One copy per target of the large alias mail reaches the sink."""
    for _ in range(DELIVERY_SECONDS):
        copies = DELIVERED.read_text().split().count(ALIAS_ID) if DELIVERED.exists() else 0
        if copies >= ALIAS_TARGETS:
            break
        time.sleep(1)
    check("large-alias-one-copy-per-target", copies == ALIAS_TARGETS, copies)
    return int(bool(FAILED))


def load_largest():
    for _ in range(60):
        if listening():
            break
        time.sleep(0.5)
    smtp = client()
    code = data(smtp, mail(OFFERED_SIZE - 4096, ALIAS_ID), ALIAS)
    check("alias-of-10-at-offered-size", code == SMTP_OK, code)
    smtp.quit()
    for count in (3, 10):
        send_parallel([f"large-{count}-{index}" for index in range(count)], 48 * MIB)
    check("serves-again-after-largest", refusal() == SERVICE_READY)
    log.info("load-largest exit %d: %d failed", bool(FAILED), len(FAILED))
    return int(bool(FAILED))


def load():
    for _ in range(60):
        if listening():
            break
        time.sleep(0.5)
    check_load()
    log.info("load exit %d: %d failed", bool(FAILED), len(FAILED))
    return int(bool(FAILED))


def check_restart():
    fill(BUDGET)
    process = start()
    for _ in range(60):
        if listening():
            break
        time.sleep(0.5)
    check("killed-engine-starts-empty", listening() and not held_bytes(), held_bytes())
    process.kill()
    process.wait()


def run_mode(mode):
    """One step of the two-container load check."""
    steps = {
        "serve": serve,
        "load": load,
        "load-largest": load_largest,
        "largest": lambda: set_limit(OFFERED_SIZE),
        "alias-delivered": alias_delivered,
        "settled": lambda: int(not settled()),
        "verify": verify_delivery,
    }
    return steps[mode]() or 0


def main():
    logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stdout)
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    if mode:
        return run_mode(mode)
    prepare()
    scanner = ThreadingHTTPServer(("127.0.0.1", 11333), Scanner)
    threading.Thread(target=scanner.serve_forever, daemon=True).start()
    check_closed_states()

    delivered = []
    lmtp_capture(delivered)
    check_dual_stack(delivered)
    delivered.clear()
    process = start()
    try:
        for _ in range(60):
            if listening():
                break
            time.sleep(0.5)
        if not listening():
            log.info(LOG.read_text().split("Caused by:")[-1][:1500])
        try:
            checks(scanner, delivered, process)
        except Exception:
            log.info(
                "\n".join(line for line in LOG.read_text().splitlines() if "rror" in line or "anic" in line)[-2500:]
            )
            raise
    finally:
        process.kill()
        process.wait()
    check_restart()
    if FAILED:
        log.info(LOG.read_text()[-4000:])
    log.info("exit %d: %d failed", bool(FAILED), len(FAILED))
    return int(bool(FAILED))


if __name__ == "__main__":
    sys.exit(main())
