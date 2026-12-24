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
TOTAL_LIMIT = 100
SERVE_SECONDS = 120
NO_RECIPIENT = 503
SOURCE_LIMIT = 10
# The 8 GiB functional container: (6144 MiB soft limit - 1456 services - 512 reserve) / 2.
BUDGET = 2088 * MIB
# An alias of 10 targets must fit once: (10 + 12) copies.
CEILING = BUDGET // 22
SHARE_SESSIONS = 8
LEDGER = WORK / "ledger.sqlite"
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
local open = listener.activate {{ listen = {{ '0.0.0.0:2525', '[::1]:2525' }}, hostname = 'mx.example.test',
  tls_certificate = '{cert}', tls_private_key = '/run/jfm-public/key.pem',
  scan_url = 'http://127.0.0.1:11333/checkv2',
  ledger_path = '/run/jfm-public/ledger.sqlite' }}
kumo.on('init', function()
  base_init()
  open()
end)
"""
FAILED = []


class Scanner(BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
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


def prepare():
    DB.parent.mkdir(parents=True, exist_ok=True)
    DB.unlink(missing_ok=True)
    with sqlite3.connect(DB) as db:
        db.executescript("""
            CREATE TABLE domains(tenant_id, name);
            CREATE TABLE recipients(tenant_id, address, target);
            CREATE TABLE policy_settings(max_message_bytes);
        """)
        db.execute("INSERT INTO domains VALUES (1, 'one.example.test')")
        rows = [(USER, USER), ("team@one.example.test", USER)]
        db.executemany("INSERT INTO recipients VALUES (1, ?, ?)", rows)
        db.execute("INSERT INTO policy_settings VALUES (?)", (MIB,))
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


def start(cert="cert.pem"):
    (WORK / "policy.lua").write_text(POLICY.format(cert=WORK / cert))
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


def data(smtp, payload):
    smtp.mail(SENDER)
    smtp.rcpt(USER)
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


def mail(size):
    line = b"x" * 70 + b"\r\n"
    return b"Subject: t\r\n\r\n" + line * (size // len(line))


def lmtp_capture(delivered):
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
    check("oversize-without-size", data(smtp, mail(2 * MIB)) == TOO_BIG)
    check("oversize-just-above", data(smtp, mail(MIB + 20000)) == TOO_BIG)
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


def check_budget():
    set_limit(MIB)
    smtp = client()
    check("release-after-accept", data(smtp, mail(1000)) == SMTP_OK and settled())
    check("release-after-reject", data(smtp, mail(2 * MIB)) == TOO_BIG and settled())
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


def client_size():
    smtp = client()
    size = smtp.esmtp_features["size"]
    smtp.quit()
    return size


def send_parallel(count, size):
    codes, seconds = [], []

    def one():
        began = time.monotonic()
        try:
            codes.append(data(client(), mail(size)))
        except smtplib.SMTPException as error:
            codes.append(getattr(error, "smtp_code", 0))
            log.info("REFUSED %s", getattr(error, "smtp_error", error))
        seconds.append(time.monotonic() - began)

    threads = [threading.Thread(target=one) for _ in range(count)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    return {code: codes.count(code) for code in set(codes)}, sorted(seconds)[len(seconds) // 2]


def check_large(counts, size):
    for count in counts:
        codes, median = send_parallel(count, size)
        label = f"large-{count}x{size // MIB}"
        check(f"{label}-only-budget-refusals", set(codes) <= {SMTP_OK, SPLIT_DEFER, NO_RECIPIENT}, codes)
        check(f"{label}-some-accepted", SMTP_OK in codes, codes)
        log.info("MEASURE %d x %d MiB: %s median %.1f s", count, size // MIB, codes, median)


def check_load():
    codes, median = send_parallel(50, 2000)
    check("small-mail-50-parallel", codes == {SMTP_OK: 50}, codes)
    log.info("MEASURE 50 small parallel: median %.3f s per session", median)
    check_large((10, 40), 24 * MIB)
    began = time.monotonic()
    check("serves-again-after-load", refusal() == SERVICE_READY and time.monotonic() - began < SERVE_SECONDS)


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
    check("total-limit-421", refused == SMTP_CLOSING and len(held) == TOTAL_LIMIT, (refused, len(held)))
    for smtp in held:
        smtp.quit()


def checks(scanner, delivered):
    check_recipients()
    check_session()
    check_sizes()
    check_abuse()
    check_trace(delivered)
    check_budget()
    check_source_share()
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

    process = start("missing.pem")
    time.sleep(8)
    check("missing-certificate-stays-closed", not listening() and "unreadable or invalid TLS" in LOG.read_text())
    process.kill()
    process.wait()


class Discard(list):
    def append(self, item):
        pass


def serve():
    """Engine side of the load check: the generator runs in a second container and is not measured."""
    prepare()
    set_limit(DEFAULT_SIZE)
    scanner = ThreadingHTTPServer(("127.0.0.1", 11333), Scanner)
    threading.Thread(target=scanner.serve_forever, daemon=True).start()
    lmtp_capture(Discard())
    start().wait()


def load_largest():
    check_large((3, 10), 48 * MIB)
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


def main():
    logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stdout)
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    if mode == "serve":
        serve()
        return 0
    if mode == "load":
        return load()
    if mode == "load-largest":
        return load_largest()
    if mode == "largest":
        set_limit(CEILING)
        return 0
    if mode == "settled":
        return int(not settled())
    prepare()
    scanner = ThreadingHTTPServer(("127.0.0.1", 11333), Scanner)
    threading.Thread(target=scanner.serve_forever, daemon=True).start()
    check_closed_states()

    delivered = []
    lmtp_capture(delivered)
    process = start()
    try:
        for _ in range(60):
            if listening():
                break
            time.sleep(0.5)
        if not listening():
            log.info(LOG.read_text().split("Caused by:")[-1][:1500])
        try:
            checks(scanner, delivered)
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
