#!/usr/bin/env python3
#
# app/broker/config.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Fixed identities, paths and limits of the image; no caller can change them."""

from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

from .protocol import ENGINES

ROOT_UID = 0
MANAGER_UID = 10001
CERT_UID = 10002
BUILD_UID = 10006


@dataclass(frozen=True)
class Config:
    socket_path: Path = Path("/run/jfm-broker/broker.sock")
    state_dir: Path = Path("/var/lib/jfm-broker")
    projection_root: Path = Path("/var/lib/jfm-projections")
    # Ownership and mode checks of staging paths start below this directory.
    staging_anchor: Path = Path("/")
    staging_roots: Mapping[int, str] = field(
        default_factory=lambda: {MANAGER_UID: "var/lib/jfm-staging/manager", CERT_UID: "var/lib/jfm-staging/cert"}
    )
    supervisor_socket: Path = Path("/run/supervisor/supervisor.sock")
    dkim_root: Path = Path("/var/lib/jfm-dkim")
    # The group of the signing engine; -1 keeps the broker's own group.
    dkim_gid: int = -1
    openssl: str = "/usr/bin/openssl"
    tls_root: Path = Path("/var/lib/jfm-tls")
    # The roots a mail certificate must chain to; only the image's configuration sets it, never a request.
    trust_store: Path = Path("/etc/ssl/certs/ca-certificates.crt")
    tls_gids: Mapping[str, int] = field(default_factory=lambda: {"kumomta": -1, "dovecot": -1})
    # managesieve and pop3 stay absent until the image provides their configuration variants.
    service_programs: Mapping[str, tuple[str, ...]] = field(default_factory=lambda: {"clamav": ("freshclam", "clamd")})
    service_readiness_sockets: Mapping[str, Path] = field(default_factory=dict)
    # Both stay None where the image has no virus scanner.
    scanner_dir: Path | None = None
    database_dir: Path | None = None
    clamav_uid: int = 10040
    clamav_gid: int = -1
    # The antivirus rule Rspamd loads; None where no engine is wired to the scanner.
    rule_dir: Path | None = None
    rule_gid: int = -1
    rule_source: Path = Path("/etc/jfm/clamav/rspamd-antivirus.conf")
    # Where each core engine is asked for a sign of life: a Unix socket or a loopback address.
    engine_endpoints: Mapping[str, Path | tuple[str, int]] = field(
        default_factory=lambda: {
            "kumod": ("127.0.0.1", 8000),
            "dovecot": Path("/run/jfm/auth/client"),
            "rspamd": Path("/run/jfm/scan/rspamd.sock"),
            "valkey": Path("/run/jfm/valkey/valkey.sock"),
            "unbound": ("127.0.0.1", 5335),
        }
    )
    engine_versions: Mapping[str, str] = field(default_factory=dict)
    # Engines that keep a projection file open and must be told to reload after activation.
    reload_programs: Mapping[str, str] = field(default_factory=dict)
    manager_uid: int = MANAGER_UID
    cert_uid: int = CERT_UID
    admin_uid: int = ROOT_UID
    # None runs the SQLite builder under the broker's own UID, which only unprivileged tests use.
    build_uid: int | None = BUILD_UID
    socket_gid: int | None = None
    projection_gids: Mapping[str, int] = field(default_factory=lambda: dict.fromkeys(ENGINES, -1))
    read_timeout: float = 5.0
    max_connections: int = 32
    max_connections_per_uid: int = 8
