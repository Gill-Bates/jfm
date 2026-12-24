#!/usr/bin/env python3
#
# tests/broker_security_contracts/test_journal_capacity.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Journal retention: unresolved records survive capacity pressure; completed records make room."""

import errno
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app.broker.errors import BrokerError, Code, Status
from app.broker.journal import Journal
from app.broker.protocol import Operation, Request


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

    def finish(self, journal, record, status=Status.SUCCEEDED):
        record.status = status
        journal.save(self.uid, record)

    def keys(self, journal):
        return sorted(record.key for _, record in journal.records(self.uid))

    def test_unfinished_operation_cannot_be_evicted_at_capacity(self):
        journal = Journal(self.state)
        with patch("app.broker.journal.MAX_RECORDS_PER_UID", 2):
            journal.start(self.uid, self.request("first"))
            self.finish(journal, journal.start(self.uid, self.request("second")))
            journal.start(self.uid, self.request("third"))
        self.assertEqual(self.keys(Journal(self.state)), ["first", "third"])

    def test_eviction_follows_creation_order_after_recovery_rewrites(self):
        journal = Journal(self.state)
        with patch("app.broker.journal.MAX_RECORDS_PER_UID", 2):
            old = journal.start(self.uid, self.request("old"))
            self.finish(journal, journal.start(self.uid, self.request("newer")))
            restarted = Journal(self.state)
            # Recovery writes the old record last, so its file is the newest.
            self.finish(restarted, old, Status.UNCERTAIN)
            restarted.start(self.uid, self.request("third"))
        self.assertEqual(self.keys(restarted), ["old", "third"])

    def test_unwritable_new_record_costs_no_old_one(self):
        journal = Journal(self.state)
        with patch("app.broker.journal.MAX_RECORDS_PER_UID", 1):
            self.finish(journal, journal.start(self.uid, self.request("kept")))
            full = OSError(errno.ENOSPC, "full")
            with patch("app.broker.journal.write_atomic", side_effect=full), self.assertRaises(OSError):
                journal.start(self.uid, self.request("new"))
        self.assertEqual(self.keys(Journal(self.state)), ["kept"])

    def test_surplus_left_by_a_crash_is_removed_on_the_next_start(self):
        journal = Journal(self.state)
        for key in ("a", "b", "c"):
            self.finish(journal, journal.start(self.uid, self.request(key)))
        with patch("app.broker.journal.MAX_RECORDS_PER_UID", 2):
            Journal(self.state).start(self.uid, self.request("d"))
        self.assertEqual(self.keys(journal), ["c", "d"])

    def test_pending_intent_remains_scoped_after_reopen(self):
        journal = Journal(self.state)
        record = journal.start(self.uid, self.request("same-key"))
        restarted = Journal(self.state)
        self.assertEqual(restarted.lookup(self.uid, self.request("same-key")).operation_id, record.operation_id)
        with self.assertRaises(BrokerError) as caught:
            restarted.find(self.uid + 1, record.operation_id)
        self.assertEqual(caught.exception.code, Code.NOT_FOUND)

    def test_only_pending_records_refuse_a_new_operation(self):
        for status in (None, Status.ACCEPTED, Status.UNCERTAIN):
            with self.subTest(status=status), tempfile.TemporaryDirectory(prefix="jfm-capacity-test-") as directory:
                state = Path(directory)
                journal = Journal(state)
                record = journal.start(self.uid, self.request("retained"))
                self.finish(journal, record, status)
                before = {p.name: p.read_bytes() for p in (state / "operations").rglob("*.json")}
                with patch("app.broker.journal.MAX_RECORDS_PER_UID", 1), self.assertRaises(BrokerError) as caught:
                    Journal(state).start(self.uid, self.request("new-key"))
                self.assertEqual((caught.exception.code, caught.exception.retry), (Code.BUSY, "after_observe"))
                self.assertEqual({p.name: p.read_bytes() for p in (state / "operations").rglob("*.json")}, before)

    def test_a_recorded_key_keeps_its_slot_in_a_full_journal(self):
        journal = Journal(self.state)
        with patch("app.broker.journal.MAX_RECORDS_PER_UID", 1):
            self.finish(journal, journal.start(self.uid, self.request("retained")), Status.UNCERTAIN)
            again = Journal(self.state).start(self.uid, self.request("retained"))
        self.assertEqual(self.keys(journal), ["retained"])
        self.assertEqual(Journal(self.state).lookup(self.uid, self.request("retained")), again)

    def test_every_finished_status_makes_room(self):
        journal = Journal(self.state)
        with patch("app.broker.journal.MAX_RECORDS_PER_UID", 1):
            for status in (Status.FAILED, Status.SUCCEEDED, Status.REJECTED):
                self.finish(journal, journal.start(self.uid, self.request(status)), status)
                self.assertEqual(self.keys(journal), [status])

    def test_full_caller_journal_does_not_consume_another_callers_capacity(self):
        journal = Journal(self.state)
        with patch("app.broker.journal.MAX_RECORDS_PER_UID", 1):
            first = journal.start(self.uid, self.request("same-key"))
            second = journal.start(self.uid + 1, self.request("same-key"))
        self.assertNotEqual(first.operation_id, second.operation_id)

    def test_uncertain_result_survives_eviction_and_replays_after_reopen(self):
        journal = Journal(self.state)
        with patch("app.broker.journal.MAX_RECORDS_PER_UID", 2):
            record = journal.start(self.uid, self.request("uncertain"))
            self.finish(journal, record, Status.UNCERTAIN)
            self.finish(journal, journal.start(self.uid, self.request("completed")))
            journal.start(self.uid, self.request("new"))
        restarted = Journal(self.state)
        self.assertEqual(self.keys(restarted), ["new", "uncertain"])
        self.assertEqual(restarted.lookup(self.uid, self.request("uncertain")).operation_id, record.operation_id)
        self.assertEqual(restarted.find(self.uid, record.operation_id).status, Status.UNCERTAIN)


if __name__ == "__main__":
    unittest.main()
