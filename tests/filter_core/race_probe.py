#!/usr/bin/env python3
#
# tests/filter_core/race_probe.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Count scans of a trained tenant that carry the backend signal without a Bayes verdict."""

import collections
import logging
import time

from native_filter import SPAM, request

log = logging.getLogger("race_probe")


def main() -> None:
    counts: collections.Counter = collections.Counter()
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        _, reply = request("/checkv2", SPAM)
        names = reply.get("symbols", {})
        signal, verdict = "JFM_BAYES_BACKEND_OK" in names, "BAYES_SPAM" in names
        counts[f"signal={int(signal)} bayes={int(verdict)}"] += 1
    log.info("RACE %s", dict(sorted(counts.items())))


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    main()
