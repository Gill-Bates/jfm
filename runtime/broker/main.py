#!/usr/bin/env python3
#
# runtime/broker/main.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Entry point; `python -I` adds no script directory to the path, so it is added here."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from jfm_broker.service import main

if __name__ == "__main__":
    main()
