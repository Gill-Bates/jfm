#!/usr/bin/env python3
#
# tests/certificates/test_broker.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""The worker's broker client: what it accepts as a reply, and its staging directory."""

import json
import os
import socket
import struct
import threading
import unittest

import pytest

from app.certificates.broker import Broker, BrokerUnavailableError

check = unittest.TestCase()
ERROR = {"code": "busy", "message": "x", "retry": "same_key"}


def exchange(tmp_path, change):
    path = tmp_path / "broker.sock"
    with socket.socket(socket.AF_UNIX) as server:
        server.bind(str(path))
        server.listen()

        def answer():
            connection, _ = server.accept()
            with connection, connection.makefile("rb") as stream:
                request = json.loads(stream.read(struct.unpack("!I", stream.read(4))[0]))
                reply = {"protocol": 1, "request_id": request["request_id"], "status": "succeeded", "result": {}}
                data = json.dumps(reply | change).encode()
                connection.sendall(struct.pack("!I", len(data)) + data)

        thread = threading.Thread(target=answer)
        thread.start()
        try:
            return Broker(path, tmp_path, os.getuid()).call("setup.observe", {})
        finally:
            thread.join(timeout=5)


def test_a_well_formed_reply_is_accepted(tmp_path):
    check.assertTrue(exchange(tmp_path, {}).succeeded)


@pytest.mark.parametrize(
    "change",
    [
        {"protocol": 2},
        {"protocol": True},
        {"extra": 1},
        {"status": "done"},
        {"result": None},
        {"result": []},
        {"error": ERROR},
        {"status": "failed"},
        {"status": "failed", "error": {"code": "busy"}},
        {"status": "failed", "error": ERROR | {"code": "nonsense"}},
        {"operation_id": 5},
    ],
)
def test_any_other_reply_is_an_unknown_outcome(tmp_path, change):
    with pytest.raises(BrokerUnavailableError):
        exchange(tmp_path, change)


def test_staging_is_cleared_of_anything_without_following_links(tmp_path):
    staging, outside = tmp_path / "staging", tmp_path / "outside"
    (staging / "artifact").mkdir(parents=True)
    outside.mkdir()
    (outside / "kept").touch()
    (staging / "file").touch()
    (staging / "link").symlink_to(outside)
    Broker(staging=staging).clear_staging()
    check.assertEqual(list(staging.iterdir()), [])
    check.assertTrue((outside / "kept").exists())
