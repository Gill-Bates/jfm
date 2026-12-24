#!/usr/bin/env python3
#
# app/auth_bridge/main.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Root-owned image entrypoint, including when invoked with Python isolation."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app.auth_bridge.service import main

if __name__ == "__main__":
    main()
