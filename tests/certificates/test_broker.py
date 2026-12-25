#!/usr/bin/env python3
#
# tests/certificates/test_broker.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""The worker's broker client: what it accepts as a reply, and its staging directory."""

import json
import os
import shutil
import socket
import struct
import threading
import unittest

import pytest

from app.certificates.broker import Broker, BrokerUnavailableError, Reply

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


@pytest.mark.parametrize("outcome", ["success", "unavailable", "termination"])
@pytest.mark.parametrize("cleanup_fails", [False, True])
def test_publish_preserves_primary_failure_and_reports_cleanup_failure(
    tmp_path, monkeypatch, caplog, outcome, cleanup_fails
):
    chain, key = b"synthetic-chain", b"synthetic-private-key"
    primary = {"success": None, "unavailable": BrokerUnavailableError(), "termination": SystemExit(0)}[outcome]
    cleanup_error = OSError(f"Synthetic cleanup failure: {key.decode()}")
    reply = Reply("succeeded", {})
    artifacts = []
    rmtree = shutil.rmtree

    def call(_broker, operation, params, idempotency_key):
        check.assertEqual(operation, "certificate.publish")
        artifact = tmp_path / params["certificate"]["artifact_id"]
        artifacts.append(artifact)
        check.assertEqual(artifact.name, idempotency_key)
        check.assertEqual((artifact / "fullchain.pem").read_bytes(), chain)
        check.assertEqual((artifact / "privkey.pem").read_bytes(), key)
        if primary is not None:
            raise primary
        return reply

    def remove(directory):
        check.assertEqual(directory, artifacts[0])
        if cleanup_fails:
            raise cleanup_error
        rmtree(directory)

    monkeypatch.setattr(Broker, "call", call)
    monkeypatch.setattr(shutil, "rmtree", remove)
    if primary is not None or cleanup_fails:
        expected = primary if primary is not None else cleanup_error
        with pytest.raises(type(expected)) as error:
            Broker(staging=tmp_path).publish(chain, key, 1)
        check.assertIs(error.value, expected)
    else:
        check.assertIs(Broker(staging=tmp_path).publish(chain, key, 1), reply)
    check.assertEqual(artifacts[0].exists(), cleanup_fails)
    check.assertEqual(
        [record.getMessage() for record in caplog.records],
        ["event=certificate_staging_not_removed"] if primary is not None and cleanup_fails else [],
    )
    check.assertNotIn(key.decode(), caplog.text)


def test_publish_cleanup_failure_is_visible_inside_a_handled_exception(tmp_path, monkeypatch, caplog):
    cleanup_error = OSError("Synthetic staging removal failure")

    def call(*_args):
        return Reply("succeeded", {})

    def remove(_directory):
        raise cleanup_error

    def unavailable():
        raise BrokerUnavailableError

    monkeypatch.setattr(Broker, "call", call)
    monkeypatch.setattr(shutil, "rmtree", remove)
    try:
        unavailable()
    except BrokerUnavailableError:
        with pytest.raises(OSError) as error:
            Broker(staging=tmp_path).publish(b"synthetic-chain", b"synthetic-private-key", 1)
        check.assertIs(error.value, cleanup_error)
    check.assertEqual(caplog.records, [])
