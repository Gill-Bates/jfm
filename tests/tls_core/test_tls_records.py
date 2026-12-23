#!/usr/bin/env python3
#
# tests/tls_core/test_tls_records.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Keep native TLS evidence bounded and distinguish incomplete from malformed records."""

import json
import unittest
from compression import zstd

import native_tls
import pytest
from native_tls import MAX_BYTES, decode_records


def test_concatenated_native_frames_keep_complete_records() -> None:
    first = {"type": "Reception", "id": "accepted"}
    second = {"type": "TransientFailure", "id": "accepted"}
    frames = zstd.compress((json.dumps(first) + "\n").encode())
    frames += zstd.compress((json.dumps(second) + '\n{"type":').encode())
    unittest.TestCase().assertEqual(decode_records(frames), [first, second])


def test_compressed_evidence_cannot_exceed_read_budget() -> None:
    with pytest.raises(AssertionError, match="Compressed log read limit"):
        decode_records(b"x" * (MAX_BYTES + 1))


def test_decompression_cannot_expand_beyond_evidence_budget() -> None:
    with pytest.raises(AssertionError, match="Decompressed log read limit"):
        decode_records(zstd.compress(b"x" * (MAX_BYTES + 1)))


def test_malformed_complete_native_record_is_not_silently_ignored() -> None:
    with pytest.raises(json.JSONDecodeError):
        decode_records(zstd.compress(b"{invalid}\n"))


@pytest.mark.parametrize("encrypted,body", [(False, "payload\r\n"), (True, "wrong payload\r\n")])
def test_delivery_log_does_not_override_sink_transport_or_body(monkeypatch, encrypted, body) -> None:
    message_id = "<oracle@tls.example.test>"
    monkeypatch.setattr(native_tls, "records", lambda _mid: [{"type": "Delivery", "id": "accepted"}])
    with native_tls.Sink(0, "plain") as sink:
        sink.record("data", encrypted=encrypted, body=f"Message-ID: {message_id}\r\n\r\n{body}")
        with pytest.raises(AssertionError):
            native_tls.assert_delivery(sink, message_id, b"payload\r\n", encrypted=True)
