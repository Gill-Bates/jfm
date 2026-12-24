#!/usr/bin/env python3
#
# app/certificates/main.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Root-owned image entrypoint, including when invoked with Python isolation."""

import sys
from pathlib import Path

# cert-lib holds the ACME client, which only this process may import.
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(1, str(Path(__file__).resolve().parents[2] / "cert-lib"))

from app.certificates.worker import main

if __name__ == "__main__":
    main()
