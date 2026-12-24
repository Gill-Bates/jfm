#
# app/certificates/backoff.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Waits that grow with consecutive failures; the caller resets its count on success."""

import secrets
from dataclasses import dataclass

JITTER = 0.1
_random = secrets.SystemRandom()


@dataclass(frozen=True)
class Backoff:
    base: float
    factor: float
    cap: float

    def delay(self, failures: int) -> float:
        """The wait after the `failures`th failure in a row, up to JITTER longer than the curve."""
        grown = self.base * self.factor ** min(max(failures, 1) - 1, 32)
        return min(grown, self.cap) * _random.uniform(1.0, 1.0 + JITTER)
