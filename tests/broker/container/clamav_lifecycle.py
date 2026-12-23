#!/usr/bin/env python3
#
# tests/broker/container/clamav_lifecycle.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Real broker/Supervisor/native clamd lifecycle; the offline updater is an explicit fixture stand-in."""

import argparse
import configparser
import json
import logging
import os
import time
import unittest
from pathlib import Path

from check_image import MANAGER, call, set_clamav

check = unittest.TestCase()
log = logging.getLogger("clamav_lifecycle")


def observe() -> dict:
    return call(MANAGER, "service.observe", {"service": "clamav"})["result"]


def wait_for(predicate, description: str) -> None:
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.2)  # Real broker and native clamd readiness polling, not elapsed-time success.
    raise AssertionError(description)


def enable() -> None:
    wait_for(lambda: Path("/run/jfm/broker/broker.sock").is_socket(), "Broker not ready")
    config = configparser.ConfigParser()
    config.read("/run/jfm/supervisor.d/clamav.conf")
    check.assertFalse(config.getboolean("program:clamd", "autostart"))
    check.assertFalse(config.getboolean("program:freshclam", "autostart"))
    check.assertEqual(observe()["state"], "disabled")
    reply = set_clamav("enabled", 1)
    check.assertEqual(reply["status"], "accepted", reply)
    check.assertEqual(reply["result"]["state"], "pending_enable")
    signature = Path("/var/lib/jfm/clamav/jfm.ndb")
    signature.write_text("Jfm.Lifecycle:0:*:" + b"synthetic clamav lifecycle marker".hex() + "\n")
    os.chown(signature, 10040, 10040)
    signature.chmod(0o600)
    wait_for(lambda: observe()["state"] == "running", "Native clamd never became ready")
    result = call(MANAGER, "operation.get", {"operation_id": reply["operation_id"]})
    check.assertEqual(result["status"], "succeeded", result)
    Path("/var/lib/jfm/broker/lifecycle-operation.json").write_text(json.dumps({"id": reply["operation_id"]}))
    log.info("PASS enabled after delayed native signature load; accepted became succeeded; one persisted intent")


def restore() -> None:
    wait_for(
        lambda: call(MANAGER, "service.observe", {"service": "clamav"}).get("status") == "succeeded",
        "Broker did not become responsive after restart",
    )
    wait_for(lambda: observe()["state"] == "running", "Persisted ClamAV intent not restored")
    check.assertEqual(observe()["revision"], 1)
    operation = json.loads(Path("/var/lib/jfm/broker/lifecycle-operation.json").read_text())
    check.assertEqual(call(MANAGER, "operation.get", {"operation_id": operation["id"]})["status"], "succeeded")
    reply = set_clamav("disabled", 2)
    check.assertIn(reply["status"], ("accepted", "succeeded"), reply)
    wait_for(lambda: observe()["state"] == "disabled", "ClamAV did not stop")
    log.info("PASS whole-container restart restores enabled native clamd; broker disable stops service")


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("enable", "restore"))
    {"enable": enable, "restore": restore}[parser.parse_args().mode]()
