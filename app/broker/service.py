#!/usr/bin/env python3
#
# app/broker/service.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Process start: production configuration, signal handling and clean shutdown."""

import grp
import json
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

# The lock the image was built from, copied there root-owned by the Dockerfile.
ENGINE_ARTIFACTS = Path("/usr/share/jfm/engine-artifacts.json")


class EngineVersionsError(RuntimeError):
    """The image does not say which engine versions it contains."""


def engine_versions(artifacts: Path) -> dict[str, str]:
    try:
        engines = json.loads(artifacts.read_bytes())["engines"]
        versions = {engine: engines[engine]["version"] for engine in ENGINES}
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise EngineVersionsError(artifacts) from exc
    if not all(isinstance(version, str) and version for version in versions.values()):
        raise EngineVersionsError(artifacts)
    return versions


def image_config(artifacts: Path = ENGINE_ARTIFACTS) -> Config:
    config = Config()
    return replace(
        config,
        engine_versions=engine_versions(artifacts),
        reload_programs={"dovecot": "dovecot"},
        socket_path=Path("/run/jfm/broker/broker.sock"),
        state_dir=Path("/var/lib/jfm/broker"),
        projection_root=Path("/var/lib/jfm/projections"),
        staging_anchor=Path("/var/lib/jfm/staging"),
        staging_roots={MANAGER_UID: "manager", CERT_UID: "cert"},
        supervisor_socket=Path("/run/jfm/supervisor.sock"),
        dkim_root=Path("/var/lib/jfm/dkim"),
        dkim_gid=grp.getgrnam("g-dkim").gr_gid,
        tls_root=Path("/var/lib/jfm/tls"),
        tls_gids={"kumomta": grp.getgrnam("g-tls-smtp").gr_gid, "dovecot": grp.getgrnam("g-tls-imap").gr_gid},
        service_readiness_sockets={"clamav": Path("/run/jfm/clamd/clamd.sock")},
        scanner_dir=Path("/var/lib/jfm/scanner"),
        database_dir=Path("/var/lib/jfm/clamav"),
        clamav_gid=grp.getgrnam("clamav").gr_gid,
        rule_dir=Path("/var/lib/jfm/scanner-rule"),
        rule_gid=grp.getgrnam("g-clamd").gr_gid,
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
