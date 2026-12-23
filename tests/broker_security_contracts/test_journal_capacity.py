#!/usr/bin/env python3
#
# tests/broker_security_contracts/test_journal_capacity.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Pending operation evidence must survive capacity pressure and broker restart."""

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from jfm_broker.errors import BrokerError, Code, Status
from jfm_broker.journal import Journal
from jfm_broker.protocol import Operation, Request


class JournalCapacityTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="jfm-journal-test-")
        self.addCleanup(self.temporary.cleanup)
        self.state = Path(self.temporary.name)
        self.uid = os.getuid()

    @staticmethod
    def request(key):
        return Request(
            "r1", Operation.SERVICE_SET_STATE, 1000, {"service": "clamav", "state": "disabled", "revision": 1}, key
        )

    def test_unfinished_operation_cannot_be_evicted_at_capacity(self):
        journal = Journal(self.state)
        with patch("jfm_broker.journal.MAX_RECORDS_PER_UID", 2):
            first = journal.start(self.uid, self.request("first"))
            # Ensure the oldest record is the unfinished operation, independently of filesystem resolution.
            for path in (self.state / "operations").rglob("*.json"):
                os.utime(path, ns=(1, 1))
            second = journal.start(self.uid, self.request("second"))
            with self.assertRaises(BrokerError) as caught:
                journal.start(self.uid, self.request("third"))
            self.assertEqual(caught.exception.code, Code.BUSY)
        restarted = Journal(self.state)
        self.assertEqual(restarted.find(self.uid, first.operation_id).operation_id, first.operation_id)
        self.assertEqual(restarted.find(self.uid, second.operation_id).operation_id, second.operation_id)

    def test_pending_intent_remains_scoped_after_reopen(self):
        journal = Journal(self.state)
        record = journal.start(self.uid, self.request("same-key"))
        restarted = Journal(self.state)
        self.assertEqual(restarted.lookup(self.uid, self.request("same-key")).operation_id, record.operation_id)
        with self.assertRaises(BrokerError) as caught:
            restarted.find(self.uid + 1, record.operation_id)
        self.assertEqual(caught.exception.code, Code.NOT_FOUND)

    def test_capacity_preserves_pending_uncertain_and_completed_records(self):
        for status in (None, Status.ACCEPTED, Status.UNCERTAIN, Status.FAILED, Status.SUCCEEDED):
            with self.subTest(status=status), tempfile.TemporaryDirectory(prefix="jfm-capacity-test-") as directory:
                state = Path(directory)
                journal = Journal(state)
                request = self.request("retained")
                record = journal.start(self.uid, request)
                record.status = status
                journal.save(self.uid, record)
                before = {p.name: p.read_bytes() for p in (state / "operations").rglob("*.json")}
                with patch("jfm_broker.journal.MAX_RECORDS_PER_UID", 1), self.assertRaises(BrokerError) as caught:
                    journal.start(self.uid, self.request("new-key"))
                self.assertEqual(caught.exception.code, Code.BUSY)
                self.assertEqual(caught.exception.retry, "after_observe")
                after = {p.name: p.read_bytes() for p in (state / "operations").rglob("*.json")}
                self.assertEqual(before, after)
                reopened = Journal(state)
                self.assertEqual(reopened.lookup(self.uid, request).operation_id, record.operation_id)
                self.assertEqual(reopened.find(self.uid, record.operation_id).status, status)

    def test_full_caller_journal_does_not_consume_another_callers_capacity(self):
        journal = Journal(self.state)
        with patch("jfm_broker.journal.MAX_RECORDS_PER_UID", 1):
            first = journal.start(self.uid, self.request("same-key"))
            second = journal.start(self.uid + 1, self.request("same-key"))
        self.assertNotEqual(first.operation_id, second.operation_id)


if __name__ == "__main__":
    unittest.main()
