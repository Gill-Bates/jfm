# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0

"""Keep native TLS evidence bounded and distinguish incomplete from malformed records."""

import json
import unittest
from compression import zstd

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
