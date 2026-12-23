#!/usr/bin/env python3
#
# tests/mail_core/test_native_records.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Native disposition observation must not fabricate success from truncated/compressed logs."""

import json
import unittest
from compression import zstd
from io import BytesIO
from unittest.mock import Mock

import native_delivery
import pytest
from native_delivery import SinkHandler, decode_records, quota_storage, recipients

check = unittest.TestCase()


def test_concatenated_native_log_frames_keep_each_record():
    first = {"type": "Reception", "recipient": ["a@example.test", "b@example.test"]}
    second = {"type": "TransientFailure", "recipient": "b@example.test"}
    data = zstd.compress((json.dumps(first) + "\n").encode()) + zstd.compress((json.dumps(second) + "\n").encode())
    check.assertEqual(decode_records(data), [first, second])
    check.assertEqual(recipients(first), {"a@example.test", "b@example.test"})
    check.assertEqual(recipients(second), {"b@example.test"})


def test_partial_json_line_is_not_a_delivery_observation():
    first = {"type": "TransientFailure", "recipient": "a@example.test"}
    data = (json.dumps(first) + '\n{"type":"Delivery"').encode()
    check.assertEqual(decode_records(zstd.compress(data)), [first])


def test_corrupt_compressed_log_is_not_silently_ignored():
    with pytest.raises(zstd.ZstdError):
        decode_records(b"not a native zstd frame")


def test_log_read_and_decompression_are_bounded(monkeypatch):
    monkeypatch.setattr("native_delivery.MAX_LOG_BYTES", 64)
    with pytest.raises(AssertionError):
        decode_records(zstd.compress(b"x" * 1000))


def test_imap_quota_reports_observed_usage_and_limit():
    check.assertEqual(quota_storage([[b"INBOX user"], [b"user (STORAGE 4 1)"]]), (4, 1))
    check.assertEqual(quota_storage([[b"INBOX user"], [b"user (STORAGE 5 1024 MESSAGE 6 0)"]]), (5, 1024))


@pytest.mark.parametrize("response", [[[b"INBOX user"], [None]], [[b"user (MESSAGE 2 0)"]], [[b"malformed quota"]]])
def test_missing_storage_quota_cannot_be_fabricated(response):
    with pytest.raises(AssertionError):
        quota_storage(response)


@pytest.mark.parametrize("terminated", [True, False])
def test_smtp_sink_preserves_dot_stuffing_and_never_records_truncated_data(tmp_path, monkeypatch, terminated):
    monkeypatch.setattr(native_delivery, "FIXTURE_STATE", tmp_path)
    target = tmp_path / "sink"
    target.mkdir()
    data = b"MAIL FROM:<>\r\nDATA\r\n..stuffed\r\n.single\r\nbody\r\n"
    if terminated:
        data += b".\r\nQUIT\r\n"
    fixture = type("Fixture", (), {})()
    fixture.rfile, fixture.wfile = BytesIO(data), BytesIO()
    SinkHandler.handle(fixture)
    files = list(target.iterdir())
    if terminated:
        check.assertEqual(len(files), 1)
        check.assertEqual(files[0].read_bytes(), b"MAIL FROM:<>\n.stuffed\r\n.single\r\nbody\r\n")
    else:
        check.assertEqual(files, [])
        check.assertTrue(fixture.wfile.getvalue().endswith(b"354 go\r\n"))


@pytest.mark.parametrize(
    ("mode", "handler", "arguments"),
    [
        ("kumo-boundary", "check_kumo_boundary", ()),
        ("quota-limit", "change_quota", (True,)),
        ("quota-increase", "change_quota", (False,)),
        ("spool-full", "spool_full", ()),
    ],
)
def test_delivery_dispatch_preserves_parameterized_and_former_fallback_modes(monkeypatch, mode, handler, arguments):
    called = Mock()
    monkeypatch.setattr(native_delivery, handler, called)
    native_delivery.main([mode])
    called.assert_called_once_with(*arguments)
