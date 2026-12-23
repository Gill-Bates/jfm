"""Pending operation evidence must survive capacity pressure and broker restart."""

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from jfm_broker.errors import BrokerError, Code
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
            journal.start(self.uid, self.request("second"))
            try:
                journal.start(self.uid, self.request("third"))
            except BrokerError as error:
                self.assertEqual(error.code, Code.BUSY)
        restarted = Journal(self.state)
        self.assertEqual(restarted.find(self.uid, first.operation_id).operation_id, first.operation_id)

    def test_pending_intent_remains_scoped_after_reopen(self):
        journal = Journal(self.state)
        record = journal.start(self.uid, self.request("same-key"))
        restarted = Journal(self.state)
        self.assertEqual(restarted.lookup(self.uid, self.request("same-key")).operation_id, record.operation_id)
        with self.assertRaises(BrokerError) as caught:
            restarted.find(self.uid + 1, record.operation_id)
        self.assertEqual(caught.exception.code, Code.NOT_FOUND)


if __name__ == "__main__":
    unittest.main()
