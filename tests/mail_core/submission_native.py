#!/usr/bin/env python3
#
# tests/mail_core/submission_native.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Native checks of authenticated submission; runs as root inside a throwaway container, one group per run."""

import base64
import concurrent.futures
import fcntl
import importlib.util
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
from compression import zstd
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

spec = importlib.util.spec_from_file_location("harness", pathlib.Path(__file__).with_name("public_listener_native.py"))
harness = importlib.util.module_from_spec(spec)
spec.loader.exec_module(harness)
check, log = harness.check, harness.log

WORK = pathlib.Path("/run/jfm-submission")
LOG = WORK / "kumo.log"
PROJECTIONS = pathlib.Path("/var/lib/jfm/projections")
PUBLIC, STARTTLS, IMPLICIT = 2525, 2587, 2465
V4, V6, REMOTE4, REMOTE6 = "127.0.0.1", "::1", "192.0.2.10", "2001:db8::10"
BOX, ALIAS, SHARED, OTHER_BOX, FOREIGN = (
    "box@one.example.test",
    "alias@one.example.test",
    "shared@one.example.test",
    "box@two.example.test",
    "someone@[192.0.2.10]",
)
MATE = "mate@one.example.test"
EXTERNAL_FORMS = ("Mixed.Case@[192.0.2.10]", "o'brien@[192.0.2.10]", "a=b@[192.0.2.10]")
GOOD, BAD = "right-horse", "wrong-horse"
AUTH_OK, DENIED, TEMPORARY, AUTH_REQUIRED = 235, 535, 454, 530
OK, CLOSING, REFUSED, DEFERRED = 250, 421, 550, 451
PERMANENT, DENIALS = 500, 10
RECIPIENT_PROBE = 20
MAIL_RECIPIENTS, FULL = 40, 452
# Two mails on port 25 for each of the two address families.
PUBLIC_SCANS = 4
OTHER_NUMBER, CHANGED_NUMBER = 5, 6
SESSION_FAILURES = 3
NOPASS_USER = "nopass@one.example.test"
ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
START_AGE, FINISH_AGE = 4, 6
SCANNED = []
POLICY = """
local kumo = require 'kumo'
local on, base_init, real = kumo.on, nil, dofile
kumo.on = function(name, handler)
  if name == 'init' then base_init = handler else on(name, handler) end
end
real '/etc/jfm/kumo/init.lua'
kumo.on = on
function dofile(path)
  local loaded = real(path)
  if path:match 'submission%.lua$' then
    loaded.start_seconds, loaded.finish_seconds = {start}, {finish}
    if TEST_SEND_LIMITS then
      loaded.message_limits = TEST_SEND_LIMITS
      -- Stands in for the per-mailbox setting: one file per mailbox, readable at any time.
      loaded.mailbox_limits = function(mailbox)
        local file = io.open('/run/jfm-submission/limit-' .. mailbox, 'rb')
        local hour = file and file:read '*l'
        if file then file:close() end
        return {{ (hour or '3') .. '/h', '99/d' }}
      end
    end
    -- Without the bundle the bridge is untrusted; only the outbound comparison runs so, with a stubbed verdict.
    if {stub} then loaded.authenticate = function() return 'ok' end end
  end
  return loaded
end
local listener = real '/etc/jfm/kumo/public_listener.lua'
-- One dual-stack socket serves both families; a second IPv4 bind would collide with it.
local function on_both(port) return {{ '[::]:' .. port }} end
local open = listener.activate {{ listen = on_both({public}), hostname = 'mx.example.test',
  tls_certificate = '/run/jfm-submission/cert.pem', tls_private_key = '/run/jfm-submission/key.pem',
  scan_url = 'http://127.0.0.1:11333/checkv2', ledger_path = '/run/jfm-submission/ledger.sqlite',
  submission = {{ starttls = on_both({starttls}), implicit_tls = not WITHOUT_465 and on_both({implicit}) or nil,
    bridge_url = 'https://127.0.0.1:8643/check', credential_path = '/run/jfm/auth-bridge/credential' }} }}
kumo.on('init', function()
  base_init()
  open()
end)
"""


class Scanner(BaseHTTPRequestHandler):
    def do_POST(self):
        message = self.rfile.read(int(self.headers["Content-Length"]))
        user = self.headers["User"]
        SCANNED.append((user, self.headers["Jfm-Tenant"], self.headers["IP"]))
        symbols = '"JFM_BAYES_BACKEND_OK": {}'
        if b"no-list-status" not in message:
            symbols += ', "JFM_DNSBL_STATUS": {"options": ["configured=2", "answered=2", "failed=0"]}'
        body = f'{{"is_skipped": false, "action": "no action", "symbols": {{{symbols}}}}}'.encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def shell(script):
    """Run functions of the shipped bootstrap in this container."""
    source = "source <(head -n -1 /usr/local/sbin/jfm-start)\n" + script
    return subprocess.run(["/usr/bin/bash", "-s"], input=source, check=False, capture_output=True, text=True)


def publish(kind, filename, statements, rows):
    """Write one new generation and switch 'current' to it, as the broker does."""
    root = PROJECTIONS / kind
    generation = root / f"g{time.monotonic_ns()}"
    generation.mkdir(parents=True)
    with sqlite3.connect(generation / filename) as db:
        db.executescript(statements)
        for statement, values in rows:
            db.executemany(statement, values)
    for path in (root, generation, generation / filename):
        path.chmod(0o755)
    (root / "next").symlink_to(generation.name)
    (root / "next").replace(root / "current")


def projections(boxes, send_only=(), limits=None):
    pw = shell("doveadm -c /etc/jfm/dovecot/dovecot.conf pw -s ARGON2ID -p right-horse")
    hashed = pw.stdout.strip()
    check("password-hash", hashed.startswith("{ARGON2ID}"), pw.stderr)
    publish(
        "dovecot",
        "users.sqlite",
        "CREATE TABLE users(address, password_hash, tenant_id, mailbox_id, quota_bytes);",
        [
            ("INSERT INTO users VALUES (?, ?, 1, 1, 0)", [(box, hashed) for box in boxes]),
            ("INSERT INTO users VALUES (?, '', 1, 1, 0)", [(NOPASS_USER,)]),
        ],
    )
    tenants = {box: 2 if box == OTHER_BOX else 1 for box in boxes}
    recipients = [(tenant, box, box) for box, tenant in tenants.items() if box not in send_only]
    if BOX in boxes:
        recipients += [(1, ALIAS, BOX), (1, SHARED, BOX), (1, SHARED, MATE)]
    publish(
        "kumomta",
        "policy.sqlite",
        "CREATE TABLE domains(tenant_id TEXT, name TEXT, enabled INTEGER);"
        "CREATE TABLE recipients(tenant_id TEXT, address TEXT, target TEXT);"
        "CREATE TABLE occupied(tenant_id TEXT, address TEXT PRIMARY KEY, kind TEXT, receive_state TEXT);"
        "CREATE TABLE senders(tenant_id TEXT, address TEXT PRIMARY KEY, mailbox TEXT);"
        "CREATE TABLE catchalls(tenant_id TEXT, domain TEXT PRIMARY KEY, target TEXT);"
        "CREATE TABLE policy_settings(max_message_bytes);"
        + ("" if limits is None else "CREATE TABLE send_limits(mailbox, hour, hour_since, day, day_since);"),
        [
            *([] if limits is None else [("INSERT INTO send_limits VALUES (?, ?, ?, ?, ?)", limits)]),
            ("INSERT INTO domains VALUES (?, ?, 1)", [(1, "one.example.test"), (2, "two.example.test")]),
            ("INSERT INTO recipients VALUES (?, ?, ?)", recipients),
            (
                "INSERT INTO occupied VALUES (?, ?, ?, ?)",
                [
                    (tenant, box, "mailbox", "receive_blocked" if box in send_only else "ready")
                    for box, tenant in tenants.items()
                ]
                + ([(1, ALIAS, "alias", "ready"), (1, SHARED, "alias", "ready")] if BOX in boxes else []),
            ),
            (
                "INSERT INTO senders VALUES (?, ?, ?)",
                [(tenant, box, box) for box, tenant in tenants.items()] + ([(1, ALIAS, BOX)] if BOX in boxes else []),
            ),
            ("INSERT INTO policy_settings VALUES (?)", [(1048576,)]),
        ],
    )


KUMOD_ENV = {**os.environ, "SSL_CERT_FILE": "/run/jfm/auth-bridge/ca-bundle.pem"}


def start_kumod(output, env):
    return subprocess.Popen(
        ["/opt/kumomta/sbin/kumod", "--user", "kumod", "--policy", "/run/jfm-submission/policy.lua"],
        env=env, stdout=output, stderr=output,
    )  # fmt: skip


def add_addresses():
    """Documentation addresses on loopback: peers that are not the loopback address, in both families."""
    with socket.socket() as sock:
        for request, value in ((0x8916, REMOTE4), (0x891C, "255.255.255.255")):
            fcntl.ioctl(sock, request, struct.pack("16sH2s4s8x", b"lo:1", socket.AF_INET, b"", socket.inet_aton(value)))
    with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as sock:
        packed = socket.inet_pton(socket.AF_INET6, REMOTE6)
        fcntl.ioctl(sock, 0x8916, struct.pack("16sIi", packed, 128, socket.if_nametoindex("lo")))


def start(start_age=START_AGE * 60, finish_age=FINISH_AGE * 60, extra="", bundle=True, addresses=()):
    result = shell("create_directories; write_limits /run/jfm/limits; create_bridge_identity /run/jfm/auth-bridge")
    check("bootstrap", result.returncode == 0, result.stderr)
    if not addresses:
        add_addresses()
    projections([BOX, MATE, OTHER_BOX])
    WORK.mkdir(exist_ok=True)
    names = ",".join([f"IP:{a}" for a in (V4, V6, REMOTE4, REMOTE6, *addresses)] + ["DNS:mx.example.test"])
    made = shell(
        "openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=mx -addext subjectAltName="
        + names
        + " -keyout /run/jfm-submission/key.pem -out /run/jfm-submission/cert.pem"
    )
    check("listener-certificate", made.returncode == 0, made.stderr)
    policy = POLICY.format(
        stub="false" if bundle else "true",
        start=start_age,
        finish=finish_age,
        public=PUBLIC,
        starttls=STARTTLS,
        implicit=IMPLICIT,
    )
    (WORK / "policy.lua").write_text(extra + policy)
    for path in (WORK, *WORK.iterdir()):
        shutil.chown(path, "kumod")
    server = ThreadingHTTPServer((V4, 11333), Scanner)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    delivered = []
    output = LOG.open("a")
    # The server of the network run logs each failed check with the client address Dovecot was given.
    verbose = "auth_verbose = yes\n" if addresses else ""
    (WORK / "dovecot.conf").write_text(pathlib.Path("/etc/jfm/dovecot/dovecot.conf").read_text() + verbose)
    processes = [
        subprocess.Popen(["/usr/sbin/dovecot", "-F", "-c", "/run/jfm-submission/dovecot.conf"], stderr=output),
        subprocess.Popen(
            ["/usr/bin/setpriv", "--reuid=jfm-bridge", "--regid=jfm-bridge", "--init-groups",
             "/usr/local/bin/python3", "-I", "-u", "-B", "/opt/jfm/app/auth_bridge/main.py"],
            stdout=output, stderr=output,
        ),
        start_kumod(output, KUMOD_ENV if bundle else dict(os.environ)),
    ]  # fmt: skip
    # The sink takes over Dovecot's delivery socket, so it must come second.
    for _ in range(60):
        if pathlib.Path("/run/jfm/lmtp/lmtp").is_socket():
            break
        time.sleep(0.5)
    harness.lmtp_capture(delivered)
    for _ in range(60):
        try:
            socket.create_connection((V4, STARTTLS), 1).close()
            break
        except OSError:
            time.sleep(0.5)
    else:
        check("listening", False, LOG.read_text()[-3000:])
        raise SystemExit(1)
    return processes, delivered


def context():
    return ssl.create_default_context(cafile=WORK / "cert.pem")


def session(host=V4, port=STARTTLS):
    if port == IMPLICIT:
        smtp = smtplib.SMTP_SSL(host, port, timeout=30, context=context())
    else:
        smtp = smtplib.SMTP(host, port, timeout=30)
    smtp.ehlo("client.example.test")
    if port == STARTTLS:
        smtp.starttls(context=context())
        smtp.ehlo("client.example.test")
    return smtp


def auth(smtp, user=BOX, password=GOOD, mechanism="PLAIN", authz=""):
    def encode(text):
        return base64.b64encode(text.encode()).decode()

    if mechanism == "PLAIN":
        return smtp.docmd("AUTH", "PLAIN " + encode(f"{authz}\0{user}\0{password}"))[0]
    smtp.docmd("AUTH", "LOGIN")
    smtp.docmd(encode(user))
    return smtp.docmd(encode(password))[0]


def submit(smtp, sender=BOX, recipient=MATE, header=None):
    """Return the code that decided the transaction."""
    for code, _ in (smtp.mail(sender), smtp.rcpt(recipient)):
        if code != OK:
            smtp.rset()
            return code
    header = f"From: {sender}" if header is None else header
    return smtp.data(f"{header}\r\nSubject: s\r\n\r\nbody\r\n".encode())[0]


def group_policy(_delivered):
    for host in (V4, V6):
        for port in (STARTTLS, PUBLIC):
            smtp = smtplib.SMTP(host, port, timeout=30)
            smtp.ehlo("client.example.test")
            check(f"no-auth-before-tls-{port}-{host}", "auth" not in smtp.esmtp_features, smtp.esmtp_features)
            code = auth(smtp)
            check(f"auth-command-refused-{port}-{host}", code >= PERMANENT and code != DENIED, code)
            smtp.close()
        smtp = session(host)
        check(f"auth-after-starttls-{host}", smtp.esmtp_features.get("auth", "").split() == ["PLAIN", "LOGIN"])
        smtp.close()
        smtp = session(host, IMPLICIT)
        check(f"auth-on-implicit-tls-{host}", "auth" in smtp.esmtp_features, smtp.esmtp_features)
        smtp.close()
        smtp = smtplib.SMTP(host, PUBLIC, timeout=30)
        smtp.starttls(context=context())
        smtp.ehlo("client.example.test")
        check(f"public-never-offers-auth-{host}", "auth" not in smtp.esmtp_features, smtp.esmtp_features)
        code = auth(smtp)
        check(f"public-refuses-auth-{host}", code >= PERMANENT and code != DENIED, code)
        smtp.close()


def group_auth(_delivered, processes):
    for host in (V4, REMOTE4, V6, REMOTE6):
        for mechanism in ("PLAIN", "LOGIN"):
            smtp = session(host)
            code = auth(smtp, mechanism=mechanism)
            check(f"ok-{mechanism}-{host}", code == AUTH_OK, code)
            smtp.close()
    replies = set()
    for label, user, password, authz in (
        ("wrong", BOX, BAD, ""),
        ("unknown", "nobody@one.example.test", GOOD, ""),
        ("no-password-account", NOPASS_USER, GOOD, ""),
        ("empty-password", BOX, "", ""),
        ("oversized-name", "u" * 330, BAD, ""),
        ("other-authz", BOX, GOOD, OTHER_BOX),
        ("forged-name", "x] unknown[203.0.113.9,\r\nwarning: unknown[203.0.113.9]\t", BAD, ""),
    ):
        smtp = session(REMOTE6)
        blob = base64.b64encode(f"{authz}\0{user}\0{password}".encode()).decode()
        reply = smtp.docmd("AUTH", "PLAIN " + blob)
        replies.add(reply)
        check(f"denied-{label}", reply[0] == DENIED, reply)
        check(f"unauthenticated-mail-{label}", smtp.mail(BOX)[0] == AUTH_REQUIRED)
        smtp.close()
    check("one-reply-for-every-failure", len(replies) == 1, replies)
    smtp = session(REMOTE4)
    codes = [auth(smtp, password=BAD) for _ in range(SESSION_FAILURES)]
    check("session-failures-denied", codes == [DENIED] * SESSION_FAILURES, codes)
    code = auth(smtp)
    check("session-closed-after-failures", code == CLOSING, code)
    lines = [line for line in LOG.read_text().splitlines() if line.startswith("warning: unknown[")]
    check("one-line-per-535", len(lines) == DENIALS, lines)
    peers = (f"warning: unknown[{REMOTE6}]: SASL PLAIN", f"warning: unknown[{REMOTE4}]: SASL PLAIN")
    check("line-names-the-peer", all(line.startswith(peers) for line in lines), lines)
    check("forged-name-cleaned", "unknown[203.0.113.9" not in "".join(lines), lines)
    smtp = session()
    check("signed-in-mail", auth(smtp) == AUTH_OK and submit(smtp) == OK)
    smtp.close()
    time.sleep(10)
    # The engine writes its own records out when it ends.
    for process in reversed(processes):
        process.terminate()
        process.wait(timeout=30)
    check_no_password_stored()


def check_no_password_stored():
    """Search logs, spool and records for both test passwords and selected base64 credential forms."""
    forms = [form for text in (GOOD, BAD) for form in (text, f"\0{BOX}\0{text}")]
    secrets_sent = [GOOD.encode(), BAD.encode(), *(base64.b64encode(form.encode()) for form in forms)]
    corpus = b""
    roots = (WORK, pathlib.Path("/var/log/kumomta"), pathlib.Path("/var/spool/kumomta"))
    for path in (file for root in roots for file in root.rglob("*") if file.is_file()):
        data = path.read_bytes()
        if data.startswith(ZSTD_MAGIC):
            data = zstd.ZstdDecompressor().decompress(data)
        corpus += data
    check("search-sees-the-records", MATE.encode() in corpus and b"jfm-submission" in corpus, len(corpus))
    check("no-password-stored", not any(item in corpus for item in secrets_sent))


def accepted_until_limit(user):
    """Recipients the mailbox gets through before the first temporary refusal."""
    smtp = session()
    auth(smtp, user)
    smtp.mail(user)
    count = 0
    while count < RECIPIENT_PROBE and smtp.rcpt(f"n{count}@remote.example.test")[0] == OK:
        count += 1
    smtp.close()
    return count


def group_limits(_delivered):
    """Test numbers in place of the shipped ones: 3 recipients per mailbox unless its file says otherwise."""
    (WORK / f"limit-{OTHER_BOX}").write_text(str(OTHER_NUMBER))
    smtp = session()
    auth(smtp)
    check("mail-opens", smtp.mail(BOX)[0] == OK)
    check("unknown-recipient-refused", smtp.rcpt("nobody@one.example.test")[0] == REFUSED)
    codes = [smtp.rcpt(recipient)[0] for recipient in (MATE, "a@remote.example.test", "b@remote.example.test")]
    check("refused-recipient-not-counted", codes == [OK] * 3, codes)
    codes = [smtp.rcpt(f"{name}@remote.example.test")[0] for name in ("c", "d")]
    check("mailbox-limit-temporary", codes == [DEFERRED] * 2, codes)
    check("accepted-part-is-sent", smtp.data("From: box@one.example.test\r\n\r\nx")[0] == OK)
    smtp.close()
    lines = [line for line in LOG.read_text().splitlines() if "Sending limit reached" in line]
    check("one-line-at-the-limit", len(lines) == 1 and BOX in lines[0], lines)
    other = session()
    auth(other, MATE)
    other.close()
    number = accepted_until_limit(OTHER_BOX)
    check("second-mailbox-gets-its-own-number", number == OTHER_NUMBER, number)
    (WORK / f"limit-{BOX}").write_text(str(CHANGED_NUMBER))
    number = accepted_until_limit(BOX)
    check("changed-number-works-without-restart", number == CHANGED_NUMBER, number)
    # Three mails are counted so far and the server takes six.
    (WORK / f"limit-{MATE}").write_text("99")
    other = session()
    auth(other, MATE)
    codes = [submit(other, MATE, BOX) for _ in range(4)]
    check("mail-limit-over-all-mailboxes", codes == [OK, OK, OK, DEFERRED], codes)
    other.close()
    check("port-25-not-limited", submit(session(port=PUBLIC), "s@remote.example.test", BOX) == OK)


def accepted_over_mails(user, mails=8):
    """Recipients of up to `mails` mails until the limit refuses; a full mail answers 452."""
    smtp = session()
    auth(smtp, user)
    count = 0
    for _ in range(mails):
        smtp.rset()
        smtp.mail(user)
        for _ in range(MAIL_RECIPIENTS):
            code, reply = smtp.rcpt(f"n{count}@remote.example.test")
            if code == FULL:
                break
            if code != OK:
                check("refused-by-the-limit", code == DEFERRED and b"Sending limit" in reply, reply)
                smtp.close()
                return count
            count += 1
    smtp.close()
    return count


def expect_accepted(label, user, expected):
    number = accepted_over_mails(user)
    check(label, number == expected, number)


def group_send_limits(_delivered, processes):
    """The shipped lookup reads the numbers from the projection."""
    boxes = [BOX, MATE, OTHER_BOX]
    # A generation from before the table: the defaults, never unlimited.
    expect_accepted("older-generation-means-default", MATE, 100)
    projections(boxes, limits=[(BOX, 3, 0, 500, 0), (OTHER_BOX, 5, 0, 500, 0)])
    expect_accepted("first-mailbox-number", BOX, 3)
    expect_accepted("other-tenant-own-number", OTHER_BOX, 5)
    projections(boxes, limits=[(BOX, 2, 7, 500, 0), (OTHER_BOX, 5, 0, 500, 0)])
    expect_accepted("lowered-while-running-starts-a-new-count", BOX, 2)
    expect_accepted("unchanged-mailbox-keeps-its-count", OTHER_BOX, 0)
    projections(boxes, limits=[(BOX, 3, 9, 500, 0), (OTHER_BOX, 5, 0, 500, 0)])
    expect_accepted("earlier-number-again-starts-a-new-count", BOX, 3)
    projections(boxes, limits=[(BOX, 200, 11, 4, 0), (OTHER_BOX, 5, 0, 500, 0)])
    expect_accepted("day-number-limits", BOX, 4)
    processes[2].terminate()
    processes[2].wait()
    processes[2] = start_kumod(LOG.open("a"), KUMOD_ENV)
    for _ in range(60):
        try:
            session().close()
            break
        except OSError:
            time.sleep(0.5)
    expect_accepted("restart-reads-the-projected-number-again", OTHER_BOX, 5)


def group_unavailable(_delivered, processes):
    processes[1].terminate()
    processes[1].wait()
    smtp = session()
    check("bridge-down-is-temporary", auth(smtp) == TEMPORARY)
    check("nothing-accepted", smtp.mail(BOX)[0] == AUTH_REQUIRED)
    smtp.close()
    check("no-line-for-own-fault", "warning: unknown[" not in LOG.read_text())


def group_reception(_delivered):
    projections([BOX, MATE, OTHER_BOX], send_only=(OTHER_BOX,))
    smtp = session()
    check("send-only-auth", auth(smtp, OTHER_BOX) == AUTH_OK)
    check("send-only-send", submit(smtp, OTHER_BOX) == OK)
    check("send-only-unknown-sender-denied", smtp.mail("unknown@two.example.test")[0] == REFUSED)
    smtp.close()
    smtp = smtplib.SMTP(V4, PUBLIC, timeout=30)
    smtp.ehlo("client.example.test")
    smtp.mail("sender@remote.example.test")
    check("send-only-receive-refused", smtp.rcpt(OTHER_BOX)[0] == REFUSED)
    smtp.close()


def group_sender(delivered):
    for host, port in ((REMOTE4, STARTTLS), (REMOTE6, IMPLICIT)):
        smtp = session(host, port)
        check(f"signed-in-{host}", auth(smtp) == AUTH_OK)
        check(f"own-{host}", submit(smtp) == OK)
        check(f"alias-{host}", submit(smtp, ALIAS) == OK)
        for label, sender in (("shared-alias", SHARED), ("mate", MATE), ("foreign-tenant", OTHER_BOX), ("null", "")):
            check(f"envelope-{label}-{host}", submit(smtp, sender, header=f"From: {BOX}") == REFUSED)
        for label, header in (
            ("mate", f"From: {MATE}"),
            ("tenant", f"From: {OTHER_BOX}"),
            ("two", f"From: {BOX}\r\nFrom: {MATE}"),
            ("list", f"From: {BOX}, {MATE}"),
            ("none", "X-None: 1"),
        ):
            check(f"from-{label}-{host}", submit(smtp, header=header) == REFUSED)
        smtp.close()
    for _ in range(180):
        if delivered:
            break
        time.sleep(0.5)
    check("local-delivery", delivered, [line for line in LOG.read_text().splitlines() if "lmtp" in line.lower()][-5:])
    head = delivered[0].split(b"\r\n\r\n")[0] if delivered else b""
    check("trace-without-client-address", b"with ESMTPSA id" in head and REMOTE4.encode() not in head, head)
    check("scan-knows-user-and-tenant", SCANNED and all(item[:2] == (BOX, "1") for item in SCANNED), SCANNED)


def group_relay(_delivered):
    received, recipients = [], []

    def relay(connection):
        with connection, connection.makefile("rb") as stream:
            connection.sendall(b"220 sink\r\n")
            data = False
            for line in stream:
                if data:
                    received.append(line)
                    data = line != b".\r\n"
                    if not data:
                        connection.sendall(b"250 ok\r\n")
                    continue
                if line.upper().startswith(b"RCPT TO:"):
                    recipients.append(line.split(b"<", 1)[1].split(b">", 1)[0].decode())
                data = line[:4].upper() == b"DATA"
                connection.sendall(b"354 go\r\n" if data else b"250 ok\r\n")

    server = socket.create_server((REMOTE4, 25))

    def sink():
        while True:
            threading.Thread(target=relay, args=(server.accept()[0],), daemon=True).start()

    threading.Thread(target=sink, daemon=True).start()
    for port in (PUBLIC, STARTTLS):
        smtp = session(V4, port) if port == STARTTLS else smtplib.SMTP(V4, port, timeout=30)
        smtp.ehlo("client.example.test")
        smtp.mail(BOX)
        check(f"no-relay-without-sign-in-{port}", smtp.rcpt(FOREIGN)[0] >= PERMANENT)
        for address in EXTERNAL_FORMS:
            check(f"no-relay-{port}-{address}", smtp.rcpt(address)[0] >= PERMANENT)
        smtp.close()
    smtp = session()
    auth(smtp)
    check("relay-when-signed-in", submit(smtp, recipient=FOREIGN) == OK)
    for address in EXTERNAL_FORMS:
        check(f"relay-{address}", submit(smtp, recipient=address) == OK)
    check("unknown-local-stays-refused", submit(smtp, recipient="no@one.example.test") == REFUSED)
    smtp.close()
    for _ in range(60):
        if {FOREIGN, *EXTERNAL_FORMS} <= set(recipients):
            break
        time.sleep(0.5)
    check("reaches-the-remote-host", any(b"Subject: s" in line for line in received), LOG.read_text()[-2000:])
    check("local-parts-unchanged", set(recipients) == {FOREIGN, *EXTERNAL_FORMS}, recipients)


def group_age(_delivered):
    smtp = session()
    auth(smtp)
    check("fresh-session", submit(smtp) == OK)
    time.sleep(START_AGE + 1)
    check("old-session-starts-nothing", smtp.mail(BOX)[0] == CLOSING)
    smtp = session()
    auth(smtp)
    smtp.mail(BOX)
    smtp.rcpt(MATE)
    time.sleep(FINISH_AGE + 1)
    check("old-session-completes-nothing", smtp.data(f"From: {BOX}\r\n\r\nx\r\n".encode())[0] == DEFERRED)
    smtp.close()


def group_disabled(_delivered):
    open_session = session()
    auth(open_session)
    check("before", submit(open_session) == OK)
    projections([MATE, OTHER_BOX])
    subprocess.run(["/usr/bin/doveadm", "-c", "/etc/jfm/dovecot/dovecot.conf", "reload"], check=True)
    time.sleep(2)
    for host in (V4, REMOTE6):
        smtp = session(host)
        check(f"disabled-cannot-sign-in-{host}", auth(smtp) == DENIED)
        smtp.close()
    check("disabled-open-session-cannot-send", open_session.mail(BOX)[0] == REFUSED)
    smtp = session()
    check("other-mailbox-still-signs-in", auth(smtp, MATE) == AUTH_OK)
    smtp.close()


def group_lists(_delivered):
    """Only a session kumod signed in itself passes without the block-list status, whatever a message claims."""
    forged = f"User: {BOX}\r\nAuthentication-Results: mx.example.test; auth=pass smtp.auth={BOX}\r\n"
    forged += f"Received: from [192.0.2.1] (authenticated sender {BOX}) by mx.example.test with ESMTPSA\r\n"
    for host in (REMOTE4, REMOTE6):
        smtp = smtplib.SMTP(host, PUBLIC, timeout=30)
        smtp.ehlo("client.example.test")
        smtp.mail("s@remote.example.test")
        smtp.rcpt(BOX)
        code = smtp.data(f"{forged}From: {BOX}\r\nSubject: no-list-status\r\n\r\nx\r\n".encode())[0]
        check(f"public-without-list-status-defers-{host}", code == DEFERRED, code)
        smtp.close()
        smtp = session(host)
        auth(smtp)
        check(f"signed-in-with-list-status-passes-{host}", submit(smtp) == OK)
        missing = submit(smtp, header=f"From: {BOX}\r\nX-No: no-list-status")
        check(f"signed-in-without-list-status-passes-{host}", missing == OK, missing)
        smtp.close()
        failed = session(host)
        auth(failed, password=BAD)
        check(f"failed-sign-in-sends-nothing-{host}", failed.mail(BOX)[0] == AUTH_REQUIRED)
        failed.close()
        smtp = smtplib.SMTP(host, PUBLIC, timeout=30)
        smtp.ehlo("client.example.test")
        smtp.mail("s@remote.example.test")
        smtp.rcpt(BOX)
        code = smtp.data(f"{forged}From: {BOX}\r\nSubject: no-list-status\r\n\r\nx\r\n".encode())[0]
        check(f"earlier-sign-in-does-not-carry-over-{host}", code == DEFERRED, code)
        smtp.close()
    check(
        "public-scan-has-no-user",
        all(user in (None, BOX) for user, _, _ in SCANNED) and [u for u, _, _ in SCANNED].count(None) == PUBLIC_SCANS,
        SCANNED,
    )


def group_identity(_delivered):
    def can_read(user, name):
        identity = f"setpriv --reuid={user} --regid={user} --init-groups"
        return shell(f"{identity} cat /run/jfm/auth-bridge/{name} > /dev/null").returncode == 0

    for user, name, expected in (
        ("jfm-bridge", "key.pem", True),
        ("kumod", "key.pem", False),
        ("jfm-manager", "key.pem", False),
        ("kumod", "credential", True),
        ("jfm-bridge", "credential", True),
        ("jfm-manager", "credential", False),
        ("dovecot", "credential", False),
    ):
        check(f"read-{name}-as-{user}", can_read(user, name) == expected)
    members = shell("getent group g-auth").stdout
    check("g-auth-members", sorted(members.strip().split(":")[3].split(",")) == ["jfm-bridge", "kumod"], members)
    result = shell("openssl() { echo broken >&2; return 1; }; create_bridge_identity /run/jfm/broken; echo reached")
    stopped = result.returncode != 0 and "broken" in result.stderr and "reached" not in result.stdout
    check("failed-openssl-stops-the-start", stopped, result)
    trust = ssl.create_default_context(cafile="/run/jfm/auth-bridge/cert.pem")
    for name, expected in ((V4, True), ("localhost", False), ("127.0.0.2", False)):
        try:
            with socket.create_connection((V4, 8643), 5) as raw, trust.wrap_socket(raw, server_hostname=name):
                accepted = True
        except ssl.SSLCertVerificationError:
            accepted = False
        check(f"bridge-leaf-for-{name}", accepted == expected)


# Added before the policy: certificate validation must matter for the outbound cases.
REQUIRE_TLS = """
local kumo_tls = require 'kumo'
local make_path = kumo_tls.make_egress_path
kumo_tls.make_egress_path = function(options)
  if not options.use_lmtp then options.enable_tls = 'Required' end
  return make_path(options)
end
"""
# Stated bound for a legitimate sign-in beside an attack, including the 5 s delay of an attacked mailbox.
LEGITIMATE_SECONDS = 10.0
# Above the bridge's ten counted failures and below the listener's connections per minute.
BLOCKING_FAILURES = 12
# The listener's sessions per source, and the bounds for getting them back.
SOURCE_SESSIONS = 10
DROPPED_SECONDS, HANDSHAKE_SECONDS = 100, 30 * 60
SINKS = {"valid": "192.0.2.21", "unknown": "192.0.2.22", "expired": "192.0.2.23"}
MEMORY_LIMIT = 4 * 1024**3
BRIDGE_SINK = "192.0.2.24"
# A trusted certificate on a private address: only the destination rule keeps this delivery away.
PRIVATE_SINK = "10.99.0.25"


def attempt(user, password, source, leave=False, host=V4):
    """One sign-in from a given source address; the reply code, or CLOSING when the session is refused."""
    try:
        smtp = smtplib.SMTP(host, STARTTLS, timeout=60, source_address=(source, 0))
        smtp.starttls(context=context())
        smtp.ehlo("client.example.test")
        code = auth(smtp, user, password)
        # A dropped connection keeps its session slot, so a paced series has to say goodbye.
        smtp.quit() if leave else smtp.close()
    except smtplib.SMTPException, OSError:
        return CLOSING
    return code


def legitimate(label, source, user=BOX):
    began = time.monotonic()
    code = attempt(user, GOOD, source)
    taken = time.monotonic() - began
    log.info("%s: legitimate sign-in %s after %.1f s", label, code, taken)
    check(f"legitimate-{label}", code == AUTH_OK and taken <= LEGITIMATE_SECONDS, (code, taken))


def group_brute(_delivered):
    for label, sources, victim in (("one-source", 1, MATE), ("twenty-sources", 20, MATE), ("own-mailbox", 20, BOX)):
        addresses = [f"127.{50 + len(label)}.{index}.1" for index in range(sources)]
        with concurrent.futures.ThreadPoolExecutor(40) as pool:
            attack = [pool.submit(attempt, victim, BAD, addresses[index % sources]) for index in range(200)]
            time.sleep(1)
            legitimate(label, f"127.200.{len(label)}.1")
            codes = [item.result() for item in attack]
        log.info("%s: attacker replies %s", label, {code: codes.count(code) for code in set(codes)})
        check(f"never-accepted-{label}", AUTH_OK not in codes)
    # More sources than the bridge has places for two each: separate addresses, then many networks of one holder.
    networks = [f"2001:db8:a:{index:x}::1" for index in range(1, 41)]
    with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as sock:
        for address in networks:
            packed = socket.inet_pton(socket.AF_INET6, address)
            fcntl.ioctl(sock, 0x8916, struct.pack("16sIi", packed, 128, socket.if_nametoindex("lo")))
    for label, host, sources in (
        ("forty-addresses", V4, [f"127.70.{index}.1" for index in range(40)]),
        ("forty-networks", V6, networks),
    ):
        with concurrent.futures.ThreadPoolExecutor(80) as pool:
            attack = [pool.submit(attempt, MATE, BAD, sources[index % 40], host=host) for index in range(240)]
            time.sleep(1)
            legitimate(label, f"127.201.{len(label)}.1")
            codes = [item.result() for item in attack]
        log.info("%s: attacker replies %s", label, {code: codes.count(code) for code in set(codes)})
        check(f"never-accepted-{label}", AUTH_OK not in codes)
    # The bridge takes two checks of one source at a time, so only a paced series reaches the block.
    failures, source = 0, "127.90.0.1"
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        for _ in range(8):
            codes = list(pool.map(lambda _: attempt(MATE, BAD, source, leave=True), range(2)))
            failures += codes.count(DENIED)
            if failures >= BLOCKING_FAILURES:
                break
    code = attempt(MATE, GOOD, source)
    check("blocked-source-gets-temporary", code == TEMPORARY, (failures, code))


def group_tempfail(_delivered):
    current = PROJECTIONS / "dovecot" / "current"
    target = current.readlink()
    current.unlink()
    subprocess.run(["/usr/bin/doveadm", "-c", "/etc/jfm/dovecot/dovecot.conf", "reload"], check=True)
    time.sleep(2)
    check("broken-passdb-is-temporary", attempt(BOX, GOOD, "127.70.0.1") == TEMPORARY)
    check("no-line-for-temporary", "warning: unknown[" not in LOG.read_text())
    current.symlink_to(target)
    subprocess.run(["/usr/bin/doveadm", "-c", "/etc/jfm/dovecot/dovecot.conf", "reload"], check=True)
    time.sleep(2)
    check("recovered", attempt(BOX, GOOD, "127.70.0.2") == AUTH_OK)


def group_restart(_delivered, processes):
    codes, stop = [], threading.Event()

    def load(number):
        count = 0
        while not stop.is_set():
            count += 1
            codes.append(attempt(BOX, GOOD, f"127.{80 + number}.{count % 250}.1"))

    threads = [threading.Thread(target=load, args=(number,)) for number in range(10)]
    for thread in threads:
        thread.start()
    time.sleep(3)
    processes[0].terminate()
    processes[0].wait()
    check("dovecot-down-is-temporary", attempt(BOX, GOOD, "127.90.0.1") == TEMPORARY)
    pathlib.Path("/run/jfm/lmtp/lmtp").unlink(missing_ok=True)
    with LOG.open("a") as output:
        processes[0] = subprocess.Popen(
            ["/usr/sbin/dovecot", "-F", "-c", "/etc/jfm/dovecot/dovecot.conf"], stderr=output
        )
    time.sleep(5)
    stop.set()
    for thread in threads:
        thread.join()
    log.info("replies under load: %s", {code: codes.count(code) for code in set(codes)})
    check("correct-password-never-denied", DENIED not in codes)
    check("no-line-during-outage", "warning: unknown[" not in LOG.read_text())
    check("recovered", attempt(BOX, GOOD, "127.90.0.2") == AUTH_OK)


def resident():
    """MiB per program name."""
    found = {}
    for status in pathlib.Path("/proc").glob("[0-9]*/status"):
        try:
            fields = dict(line.split(":", 1) for line in status.read_text().splitlines())
            command = status.with_name("cmdline").read_bytes().replace(b"\0", b" ").decode()
        except OSError:
            continue
        name = "bridge" if "auth_bridge" in command else command.split(" ")[0]
        if "VmRSS" in fields:
            found[name] = found.get(name, 0) + int(fields["VmRSS"].split()[0]) // 1024
    return found


def group_memory(_delivered):
    cgroup = pathlib.Path("/sys/fs/cgroup")
    log.info("at rest: %s MiB, %s", int((cgroup / "memory.current").read_text()) // 1048576, resident())
    peaks, stop = {}, threading.Event()

    def sample():
        while not stop.wait(0.1):
            for name, size in resident().items():
                peaks[name] = max(size, peaks.get(name, 0))

    sampler = threading.Thread(target=sample)
    sampler.start()
    with concurrent.futures.ThreadPoolExecutor(64) as pool:
        # Both ports, because one listener takes only half of submission's connections.
        ports = (STARTTLS, IMPLICIT)
        codes = list(pool.map(lambda n: sign_in_on(ports[n % 2], f"127.100.{n % 250}.1", context()), range(400)))
    stop.set()
    sampler.join()
    peak = int((cgroup / "memory.peak").read_text())
    log.info("cgroup peak %s MiB; per program peak MiB %s", peak // 1048576, peaks)
    log.info("replies %s", {code: codes.count(code) for code in set(codes)})
    check("signed-in-under-load", codes.count(AUTH_OK) == len(codes), {code: codes.count(code) for code in set(codes)})
    check("peak-inside-limit", peak < MEMORY_LIMIT, peak)
    events = dict(line.split() for line in (cgroup / "memory.events").read_text().splitlines())
    log.info("memory events %s", events)
    check("no-oom-kill", events.get("oom_kill") == "0", events)


def sign_in_on(port, source, trust):
    """One sign-in on either submission port; CLOSING when the listener refuses the session."""
    try:
        if port == IMPLICIT:
            smtp = smtplib.SMTP_SSL(V4, port, timeout=30, source_address=(source, 0), context=trust)
        else:
            smtp = smtplib.SMTP(V4, port, timeout=30, source_address=(source, 0))
            smtp.ehlo("client.example.test")
            smtp.starttls(context=trust)
        smtp.ehlo("client.example.test")
        code = auth(smtp)
        smtp.quit()
    except ssl.SSLCertVerificationError:
        return "certificate-rejected"
    except smtplib.SMTPException, OSError:
        return CLOSING
    return code


def group_without_465(_delivered):
    """The default: submission on 587 only, with all of submission's connections."""
    smtp = session()
    check("sign-in-on-587", auth(smtp) == AUTH_OK and submit(smtp) == OK)
    smtp.close()
    try:
        socket.create_connection((V4, IMPLICIT), 5).close()
        refused = False
    except ConnectionRefusedError:
        refused = True
    check("nothing-listens-on-465", refused)
    held = [smtplib.SMTP(V4, STARTTLS, timeout=10, source_address=(f"127.140.{n}.1", 0)) for n in range(1, 81)]
    check("all-connections-go-to-587", all(item.noop()[0] == OK for item in held), len(held))
    for item in held:
        item.close()


def group_dropped(_delivered):
    source = "127.110.0.1"
    codes = [attempt(BOX, GOOD, source) for _ in range(SOURCE_SESSIONS)]
    last = time.monotonic()
    check("dropped-sessions-signed-in", codes == [AUTH_OK] * SOURCE_SESSIONS, codes)
    code = attempt(BOX, GOOD, source)
    check("next-session-refused", code == CLOSING, code)
    while code != AUTH_OK and time.monotonic() - last < DROPPED_SECONDS:
        time.sleep(10)
        code = attempt(BOX, GOOD, source)
    taken = time.monotonic() - last
    log.info("dropped clients: sign-in %s again after %.0f s", code, taken)
    check("source-free-again", code == AUTH_OK and taken <= DROPPED_SECONDS, (code, taken))


def group_handshake(_delivered):
    failed_handshakes(STARTTLS, "127.120.0.1")


def group_handshake_465(_delivered):
    """Known limit of 465, off by default: red until the engine is fixed.

    The pinned engine (73ab3827) runs the implicit TLS handshake before any hook and without a deadline,
    so failed handshakes are not counted against their source.
    """
    failed_handshakes(IMPLICIT, "127.121.0.1")


def failed_handshakes(port, source):
    """The blocking time is read from the ledger and then expired there instead of being waited for."""
    refusals = [sign_in_on(port, source, ssl.create_default_context()) for _ in range(SOURCE_SESSIONS)]
    check(f"handshake-failures-{port}", refusals == ["certificate-rejected"] * SOURCE_SESSIONS, refusals)
    time.sleep(1)
    with sqlite3.connect(WORK / "ledger.sqlite", timeout=10) as db:
        held = db.execute("SELECT source, expires FROM held WHERE source LIKE ?", (f"%{source}%",)).fetchall()
    left = sorted(round(expires - time.time()) for _, expires in held)
    log.info("port %s: %d entries held for %s s", port, len(left), left)
    detail = (left, "known engine limit: 465 handshakes are not counted" if port == IMPLICIT else "")
    check(f"handshake-entries-{port}", len(left) == SOURCE_SESSIONS and left[0] > HANDSHAKE_SECONDS - 60, detail)
    code = sign_in_on(port, source, context())
    check(f"handshake-next-refused-{port}", code == CLOSING, code)
    with sqlite3.connect(WORK / "ledger.sqlite", timeout=10) as db:
        db.execute("UPDATE held SET expires = ? WHERE source LIKE ?", (int(time.time()) - 1, f"%{source}%"))
    code = sign_in_on(port, source, context())
    check(f"handshake-source-free-{port}", code == AUTH_OK, code)


def make_certificates():
    """One test CA in the system bundle, and a sink certificate per case."""
    steps = [
        "cd /run/jfm-tls",
        "openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=ca -keyout ca.key -out ca.pem",
        "openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=other -keyout other.key -out other.pem",
    ]
    for name, address in {**SINKS, "private": PRIVATE_SINK}.items():
        issuer = "other" if name == "unknown" else "ca"
        dates = "-not_before 20200101000000Z -not_after 20200102000000Z" if name == "expired" else "-days 1"
        steps.append(
            f"openssl req -x509 -newkey rsa:2048 -nodes {dates} -subj /CN={name} -CA {issuer}.pem"
            f" -CAkey {issuer}.key -addext subjectAltName=IP:{address} -addext basicConstraints=CA:FALSE"
            f" -keyout {name}.key -out {name}.pem"
        )
    steps.append("cat ca.pem >> /etc/ssl/certs/ca-certificates.crt")
    result = shell("set -e; mkdir -p /run/jfm-tls; " + "; ".join(steps))
    check("certificates", result.returncode == 0, result.stderr)


def tls_sink(name, address, delivered):
    server = socket.create_server((address, 25))
    secure = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    secure.load_cert_chain(f"/run/jfm-tls/{name}.pem", f"/run/jfm-tls/{name}.key")

    def serve(connection):
        stream = connection.makefile("rb")
        connection.sendall(b"220 sink\r\n")
        data = False
        while line := stream.readline():
            verb = line[:4].upper()
            if data:
                data = line != b".\r\n"
                if not data:
                    delivered.add(name)
                    connection.sendall(b"250 ok\r\n")
            elif verb == b"STAR":
                connection.sendall(b"220 go\r\n")
                connection = secure.wrap_socket(connection, server_side=True)
                stream = connection.makefile("rb")
            elif verb == b"EHLO":
                offer = b"" if isinstance(connection, ssl.SSLSocket) else b"250-STARTTLS\r\n"
                connection.sendall(b"250-sink\r\n" + offer + b"250 OK\r\n")
            else:
                data = verb == b"DATA"
                connection.sendall(b"354 go\r\n" if data else b"250 ok\r\n")

    def accept():
        while True:
            threading.Thread(target=serve, args=(server.accept()[0],), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()


def outbound():
    """The same five delivery cases with and without the bundle must end alike."""
    reached = set()
    # A certificate signed with the bridge's own key must not be trusted for any destination.
    made = shell(
        "mkdir -p /run/jfm-tls; cd /run/jfm-tls; openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=bridge"
        " -CA /run/jfm/auth-bridge/cert.pem -CAkey /run/jfm/auth-bridge/key.pem -keyout bridge.key -out bridge.pem"
        f" -addext subjectAltName=IP:{BRIDGE_SINK} -addext basicConstraints=CA:FALSE"
        " && cat /run/jfm/auth-bridge/cert.pem >> bridge.pem"
    )
    check("bridge-signed-certificate", made.returncode == 0, made.stderr)
    sinks = {**SINKS, "bridge": BRIDGE_SINK, "private": PRIVATE_SINK}
    for name, address in sinks.items():
        with socket.socket() as sock:
            label = f"lo:{address.rsplit('.', 1)[1]}".encode()
            for request, value in ((0x8916, address), (0x891C, "255.255.255.255")):
                fcntl.ioctl(
                    sock, request, struct.pack("16sH2s4s8x", label, socket.AF_INET, b"", socket.inet_aton(value))
                )
        tls_sink(name, address, reached)
    smtp = session()
    auth(smtp)
    for address in sinks.values():
        check(f"accepted-for-{address}", submit(smtp, recipient=f"a@[{address}]") == OK)
    smtp.close()
    time.sleep(20)
    check("only-the-valid-certificate-delivers", reached == {"valid"}, (reached, LOG.read_text()[-3000:]))


def group_outbound(_delivered):
    outbound()


def group_outbound_without_bundle(_delivered):
    outbound()


GROUPS = {
    name: globals()["group_" + name.replace("-", "_")]
    for name in (
        "dropped",
        "handshake",
        "handshake-465",
        "without-465",
        "policy",
        "auth",
        "limits",
        "send-limits",
        "unavailable",
        "sender",
        "reception",
        "relay",
        "age",
        "disabled",
        "lists",
        "identity",
        "brute",
        "tempfail",
        "restart",
        "memory",
        "outbound",
        "outbound-without-bundle",
    )
}


def serve(addresses):
    """Server side of the IPv6 network run; the runner stops the container."""
    start(addresses=addresses)
    pathlib.Path("/run/jfm-submission/ready").touch()
    time.sleep(150)


def remote(hosts):
    """Client side, in a second container: real addresses of both families."""
    for host in hosts:
        for port in (STARTTLS, IMPLICIT):
            smtp = session(host, port)
            check(f"sign-in-{host}-{port}", auth(smtp) == AUTH_OK)
            check(f"own-sender-{host}-{port}", submit(smtp) == OK)
            check(f"foreign-sender-{host}-{port}", submit(smtp, OTHER_BOX) == REFUSED)
            smtp.close()
        smtp = session(host)
        check(f"wrong-{host}", auth(smtp, password=BAD) == DENIED)
        smtp.close()
        smtp = smtplib.SMTP(host, PUBLIC, timeout=30)
        smtp.ehlo("client.example.test")
        check(f"public-no-auth-{host}", "auth" not in smtp.esmtp_features)
        smtp.close()


def verify_remote(clients):
    """The server saw each client's own address, not a gateway's."""
    text = LOG.read_text()
    for address in clients:
        check(f"crowdsec-line-{address}", f"warning: unknown[{address}]: SASL PLAIN" in text)
        check(f"dovecot-rip-{address}", f",{address})" in text)


def main():
    name = sys.argv[1]
    if name == "serve":
        serve(sys.argv[2:])
        return
    if name == "remote":
        WORK.mkdir(exist_ok=True)
        remote(sys.argv[2:])
    elif name == "verify-remote":
        verify_remote(sys.argv[2:])
    else:
        if name.startswith("outbound"):
            make_certificates()
        ages = (START_AGE, FINISH_AGE) if name == "age" else (START_AGE * 60, FINISH_AGE * 60)
        options = {"extra": REQUIRE_TLS, "bundle": name == "outbound"} if name.startswith("outbound") else {}
        if name == "limits":
            options["extra"] = "TEST_SEND_LIMITS = { '6/h', '99/s' }\n"
        if name == "without-465":
            options["extra"] = "WITHOUT_465 = true\n"
        processes, delivered = start(*ages, **options)
        try:
            needs_processes = name in ("auth", "unavailable", "restart", "send-limits")
            arguments = (delivered, processes) if needs_processes else (delivered,)
            GROUPS[name](*arguments)
        finally:
            for process in processes:
                process.terminate()
    if harness.FAILED and LOG.exists():
        problems = "\n".join(line for line in LOG.read_text().splitlines() if " INFO" not in line)
        log.info("engine log without INFO lines:\n%s", problems[-6000:])
    raise SystemExit(1 if harness.FAILED else 0)


if __name__ == "__main__":
    harness.logging.basicConfig(level=harness.logging.INFO, format="%(message)s")
    main()
