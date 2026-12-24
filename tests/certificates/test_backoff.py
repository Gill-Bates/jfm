#!/usr/bin/env python3
#
# tests/certificates/test_backoff.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Invariants of the retry waits."""

import itertools
import unittest

import pytest

from app.certificates import worker
from app.certificates.backoff import JITTER

check = unittest.TestCase()
HOUR = 3600
CURVES = [
    worker.ORDERS,
    worker.REFUSALS,
    worker.RATE_LIMITS,
    worker.RENEWAL_INFO,
    worker.BROKER_RETRIES,
    worker.STEP_FAILURES,
]


@pytest.mark.parametrize("curve", CURVES)
def test_a_wait_stays_between_base_and_cap(curve):
    for failures in (0, 1, 2, 5, 50, 10_000):
        delay = curve.delay(failures)
        check.assertTrue(curve.base <= delay <= curve.cap * (1 + JITTER), (failures, delay))
    check.assertLessEqual(curve.delay(1), curve.base * (1 + JITTER))


def test_orders_leave_at_most_three_failed_validations_in_an_hour():
    curve = worker.ORDERS
    moments = [0.0, *itertools.accumulate(curve.base * curve.factor**n for n in range(5))]
    check.assertEqual(curve.cap, 24 * HOUR)
    check.assertTrue(all(later - first >= HOUR for first, later in zip(moments, moments[3:], strict=False)), moments)
