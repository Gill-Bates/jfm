#!/usr/bin/env python3
#
# tests/certificates/proof_worker.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Test entry point for container proofs against a local CA; never part of the image.

Reads, next to itself, `directory` (ACME directory URL), `ca.pem` and the optional clock offset `offset`.
"""

import logging
import signal
import sys
import time
from pathlib import Path

sys.path.insert(0, "/opt/jfm")
sys.path.insert(1, "/opt/jfm/cert-lib")

from app.certificates.backoff import Backoff
from app.certificates.broker import Broker
from app.certificates.challenge import Responder, receive
from app.certificates.issuer import Issuer
from app.certificates.store import Store
from app.certificates.worker import Timing, Worker, run

PROOF = Path(__file__).resolve().parent


def clock() -> float:
    offset = PROOF / "offset"
    return time.time() + (float(offset.read_text()) if offset.exists() else 0)


def main() -> None:
    logging.basicConfig(stream=sys.stdout, level=logging.INFO, format="%(name)s %(levelname)s %(message)s")
    logging.getLogger("acme").setLevel(logging.WARNING)
    logging.getLogger("urllib3").setLevel(logging.WARNING)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    url = (PROOF / "directory").read_text().strip()
    store = Store()
    responder = Responder(receive())
    responder.start()
    broker = Broker()
    broker.clear_staging()
    directories = {"letsencrypt": url, "letsencrypt-staging": url}
    issuer = Issuer(store, responder, directories, str(PROOF / "ca.pem"))
    run(Worker(broker, store, issuer, responder, Timing(orders=Backoff(20, 1, 20), clock=clock)), poll=1)


if __name__ == "__main__":
    main()
