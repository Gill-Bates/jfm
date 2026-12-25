import argparse
import imaplib
import smtplib
import socket
import ssl
import sys
import time
from email.message import EmailMessage
from pathlib import Path
from unittest import TestCase

HOST = "mail.fixture.jfmfixture"
DOMAIN = "fixture.jfmfixture"
CREDENTIAL = "Closed-fixture-pass-42"
SUBJECT = "JFM closed product image acceptance"
check = TestCase()


def closed_ports():
    for port in (25, 587, 993):
        with check.assertRaises(ConnectionRefusedError), socket.create_connection(("127.0.0.1", port), timeout=2):
            pass
    sys.stdout.write("PASS mail ports closed before setup\n")


def ready_ports():
    deadline = time.monotonic() + 30
    for port in (25, 587, 993):
        while True:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=2):
                    break
            except ConnectionRefusedError:
                check.assertLess(time.monotonic(), deadline, f"Mail port {port} did not open after activation")
                time.sleep(0.2)  # Reconciliation restarts Kumo after the GUI stores the final mailbox projection.


def scanner_down(context):
    with smtplib.SMTP(HOST, 587, timeout=20) as smtp:
        smtp.ehlo()
        smtp.starttls(context=context)
        smtp.ehlo()
        sys.stdout.write(f"Submission extensions after TLS: {smtp.esmtp_features}\n")
        smtp.login(f"reader@{DOMAIN}", CREDENTIAL)
        smtp.mail(f"reader@{DOMAIN}")
        check.assertEqual(smtp.rcpt(f"postmaster@{DOMAIN}")[0], 250)
        message = f"From: reader@{DOMAIN}\r\nTo: postmaster@{DOMAIN}\r\nSubject: refused scan\r\n\r\nsynthetic\r\n"
        check.assertEqual(smtp.data(message)[0], 451)
    sys.stdout.write("PASS scanner outage defers submission\n")


def submit(context):
    with smtplib.SMTP(HOST, 25, timeout=10) as smtp:
        check.assertEqual(smtp.mail(f"reader@{DOMAIN}")[0], 250)
        check.assertEqual(smtp.rcpt(f"unknown@{DOMAIN}")[0], 550)
        check.assertEqual(smtp.rcpt("recipient@foreign.jfmfixture")[0], 550)
    with smtplib.SMTP(HOST, 587, timeout=20) as smtp:
        smtp.ehlo()
        check.assertTrue(smtp.has_extn("starttls"))
        check.assertFalse(smtp.has_extn("auth"))
        smtp.starttls(context=context)
        smtp.ehlo()
        sys.stdout.write(f"Submission extensions after TLS: {smtp.esmtp_features}\n")
        smtp.login(f"reader@{DOMAIN}", CREDENTIAL)
        message = EmailMessage()
        message["From"] = f"reader@{DOMAIN}"
        message["To"] = f"postmaster@{DOMAIN}"
        message["Subject"] = SUBJECT
        message.set_content("Synthetic product-image mail, not sent to the Internet.")
        check.assertEqual(smtp.send_message(message), {})


def read_mail(context):
    deadline = time.monotonic() + 30
    while True:
        with imaplib.IMAP4_SSL(HOST, 993, ssl_context=context, timeout=10) as mailbox:
            check.assertEqual(mailbox.login(f"postmaster@{DOMAIN}", CREDENTIAL)[0], "OK")
            check.assertEqual(mailbox.select("INBOX")[0], "OK")
            status, found = mailbox.search(None, "HEADER", "Subject", f'"{SUBJECT}"')
            check.assertEqual(status, "OK")
            if found[0]:
                status, messages = mailbox.fetch(found[0].split()[-1], "(BODY.PEEK[])")
                check.assertEqual(status, "OK")
                check.assertTrue(any(isinstance(item, tuple) and SUBJECT.encode() in item[1] for item in messages))
                Path("/run/jfm/closed-message.eml").write_bytes(
                    next(item[1] for item in messages if isinstance(item, tuple))
                )
                return
        check.assertLess(time.monotonic(), deadline, "Submitted mail did not arrive in IMAPS")
        time.sleep(0.2)  # Poll the native mailbox until the bounded delivery signal appears.


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("closed", "delivery", "persisted", "scanner-down"))
    parser.add_argument("--ca", default="/etc/ssl/certs/ca-certificates.crt")
    args = parser.parse_args()
    resolve = socket.getaddrinfo

    def local(host, *values, **options):
        return resolve("127.0.0.1" if host == HOST else host, *values, **options)

    socket.getaddrinfo = local
    if args.mode == "closed":
        closed_ports()
        return
    context = ssl.create_default_context(cafile=args.ca)
    ready_ports()
    if args.mode == "scanner-down":
        scanner_down(context)
        return
    if args.mode == "delivery":
        submit(context)
    read_mail(context)
    sys.stdout.write(f"PASS {args.mode}: trusted TLS submission, unknown-recipient refusal and IMAPS message\n")


if __name__ == "__main__":
    main()
