#!/usr/bin/env python3
#
# tests/broker_security_contracts/test_input_boundaries.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Additional parser and transport boundaries, independent of the broker owner's fixtures."""

import json
import math
import os
import socket
import struct
import unittest
from unittest.mock import Mock, patch

from app.broker.errors import BrokerError, Code
from app.broker.protocol import parse_request, read_frame
from app.broker.server import peer_uid
from app.broker.strictjson import StrictJsonError, loads


class StrictInputTests(unittest.TestCase):
    def test_overflowing_json_numbers_are_not_finite_json(self):
        for payload in (b"1e400", b"-1e400", b'{"score":1e400}', b"[1e400]"):
            with self.subTest(payload=payload), self.assertRaises(StrictJsonError):
                loads(payload)

    def test_large_finite_numbers_remain_valid(self):
        self.assertTrue(math.isfinite(loads(b"1e300")))

    def test_duplicate_nested_operation_fields_cannot_change_target(self):
        payload = (
            b'{"protocol":1,"request_id":"r1","deadline_ms":1000,'
            b'"operation":"generation.observe",'
            b'"params":{"engine":"dovecot","engine":"rspamd"}}'
        )
        with self.assertRaises(BrokerError) as caught:
            parse_request(payload)
        self.assertEqual(caught.exception.code, Code.INVALID_REQUEST)

    def test_invalid_protocol_request_does_not_echo_untrusted_data(self):
        marker = "DO_NOT_LOG_this_synthetic_secret"
        payload = json.dumps(
            {
                "protocol": 1,
                "request_id": "r1",
                "operation": "generation.observe",
                "deadline_ms": 1000,
                "params": {"engine": "dovecot", "caller_uid": marker},
            }
        ).encode()
        with self.assertRaises(BrokerError) as caught:
            parse_request(payload)
        self.assertNotIn(marker, str(caught.exception))
        self.assertNotIn(marker, caught.exception.message)

    def test_total_deadline_is_not_reset_after_length_prefix(self):
        connection = Mock(spec=socket.socket)
        connection.recv.return_value = struct.pack("!I", 2)
        with (
            patch("app.broker.protocol.time.monotonic", side_effect=[10.0, 10.25, 11.01]),
            self.assertRaises(BrokerError) as caught,
        ):
            read_frame(connection, timeout=1.0)
        self.assertEqual(caught.exception.code, Code.INVALID_REQUEST)
        connection.recv.assert_called_once_with(4)
        connection.settimeout.assert_called_once_with(0.75)

    def test_zero_frame_rejected_without_body_read(self):
        connection = Mock(spec=socket.socket)
        connection.recv.return_value = struct.pack("!I", 0)
        with self.assertRaises(BrokerError) as caught:
            read_frame(connection, timeout=1.0)
        self.assertEqual(caught.exception.code, Code.INVALID_REQUEST)
        connection.recv.assert_called_once_with(4)

    def test_real_peer_identity_comes_from_kernel_not_a_payload(self):
        client, server = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        with client, server:
            client.sendall(b'{"caller_uid":99999}')
            self.assertEqual(peer_uid(server), os.getuid())

    def test_setup_rejects_an_empty_acme_contact_local_part_or_domain(self):
        for contact in (
            "@",
            "@example.test",
            "admin@",
            "admin\x00@example.test",
            "admin\x7f@example.test",
            "admin\r\n@example.test",
            "admin name@example.test",
            "admin@@example.test",
            "admin@" + "a" * 254,
        ):
            with self.subTest(contact=contact):
                payload = json.dumps(
                    {
                        "protocol": 1,
                        "request_id": "setup1",
                        "operation": "setup.install",
                        "deadline_ms": 1000,
                        "idempotency_key": "setup-key",
                        "params": {
                            "host_name": "mail.example.test",
                            "mail_domain": "example.test",
                            "tls_mode": "acme-http-01",
                            "expected_revision": 0,
                            "acme": {"directory": "letsencrypt-staging", "contact": contact, "terms_agreed": True},
                        },
                    }
                ).encode()
                with self.assertRaises(BrokerError) as caught:
                    parse_request(payload)
                self.assertEqual(caught.exception.code, Code.INVALID_REQUEST)

    def test_printable_contact_and_tagged_local_part_are_preserved(self):
        contact = "admin+acme@example.test"
        payload = json.dumps(
            {
                "protocol": 1,
                "request_id": "setup1",
                "operation": "setup.install",
                "deadline_ms": 1000,
                "idempotency_key": "setup-key",
                "params": {
                    "host_name": "mail.example.test",
                    "mail_domain": "example.test",
                    "tls_mode": "acme-http-01",
                    "expected_revision": 0,
                    "acme": {"directory": "letsencrypt-staging", "contact": contact, "terms_agreed": True},
                },
            }
        ).encode()
        self.assertEqual(parse_request(payload).params["acme"]["contact"], contact)


if __name__ == "__main__":
    unittest.main()
