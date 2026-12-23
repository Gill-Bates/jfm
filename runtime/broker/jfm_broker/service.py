#!/usr/bin/env python3
#
# runtime/broker/jfm_broker/service.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Process start: production configuration, signal handling and clean shutdown."""

import grp
import logging
import os
import signal
import sys
import threading
from dataclasses import replace
from pathlib import Path

from .config import CERT_UID, MANAGER_UID, Config
from .protocol import ENGINES
from .server import BrokerServer


def image_config() -> Config:
    config = Config()
    return replace(
        config,
        socket_path=Path("/run/jfm/broker/broker.sock"),
        state_dir=Path("/var/lib/jfm/broker"),
        projection_root=Path("/var/lib/jfm/projections"),
        staging_anchor=Path("/var/lib/jfm/staging"),
        staging_roots={MANAGER_UID: "manager", CERT_UID: "cert"},
        supervisor_socket=Path("/run/jfm/supervisor.sock"),
        service_readiness_sockets={"clamav": Path("/run/jfm/clamd/clamd.sock")},
        socket_gid=grp.getgrnam("g-broker").gr_gid,
        projection_gids={engine: grp.getgrnam(f"g-proj-{_group(engine)}").gr_gid for engine in ENGINES},
    )


def _group(engine: str) -> str:
    return "kumo" if engine == "kumomta" else engine


def main() -> None:
    logging.basicConfig(stream=sys.stderr, level=logging.INFO, format="%(levelname)s %(name)s %(message)s")
    config = image_config()
    config.socket_path.parent.mkdir(mode=0o750, exist_ok=True)
    os.chown(config.socket_path.parent, -1, config.socket_gid)
    config.socket_path.parent.chmod(0o750)
    config.state_dir.mkdir(mode=0o700, exist_ok=True)
    with BrokerServer(config) as server:
        worker = threading.Thread(target=server.serve_forever, name="accept")
        stop = threading.Event()
        for number in (signal.SIGTERM, signal.SIGINT):
            signal.signal(number, lambda *_: stop.set())
        worker.start()
        logging.getLogger("jfm_broker").info("event=ready")
        stop.wait()
        server.shutdown()
        worker.join()
