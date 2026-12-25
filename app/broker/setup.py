#!/usr/bin/env python3
#
# app/broker/setup.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Root-owned setup state, installed identity and marker: setup.install, setup.observe and setup.seal."""

import hashlib
import json
import logging
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from . import projections, strictjson
from .certificates import Certificates, Target
from .config import Config
from .errors import BrokerError, Reason
from .fields import DOMAIN, closed, integer, is_digest, one_of
from .fsutil import UnsafePathError, fsync_dir, make_dir, open_trusted_dir, read_file, write_atomic, write_new
from .generations import DATABASES
from .protocol import CORE_ENGINES, Operation
from .services import Services

if TYPE_CHECKING:
    from .ownership import Ownership  # ownership imports this module for the bootstrap

DIRECTORY = "setup"
STATE = "state.json"
IDENTITY = "identity.json"
MARKER = "marker.json"
FILE_LIMIT = 4096
LINK_PARTS = 2
RUNTIME_FILE_MODE = 0o640
RUNTIME_DIR_MODE = 0o750
HOST_LABELS = 3
MAX_LOCAL_PART = 64
# Special-use names, corp/home/mail (ICANN defers them for name collisions), private and documentation suffixes.
NON_PUBLIC_SUFFIXES = (
    "alt", "arpa", "corp", "example", "example.com", "example.net", "example.org", "home", "intern", "internal",
    "invalid", "lan", "local", "localdomain", "localhost", "mail", "onion", "test",
)  # fmt: skip
_CONTACT_LOCAL = re.compile(r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*")

log = logging.getLogger("jfm_broker")


def _text(value: Any) -> bool:
    return isinstance(value, str)


_revision = integer(1)
_identity = closed(
    {
        "revision": _revision,
        "host_name": _text,
        "mail_domain": _text,
        "tls_mode": one_of("acme-http-01", "manual"),
        "acme": lambda v: v is None or isinstance(v, dict),
    }
)
_identities = closed({"current": _identity, "previous": lambda v: v is None or _identity(v)})
_marker = closed({"revision": _revision})
_open = closed({"state": one_of("open")})
_sealed = closed({"state": one_of("sealed")}, {"revision": _revision})
_SCHEMAS = {STATE: lambda v: _open(v) or _sealed(v), IDENTITY: _identities, MARKER: _marker}


@dataclass(frozen=True)
class PublishedCertificate:
    revision: int
    host_name: str
    staging: bool


def public_name(name: str, labels: int = 2) -> bool:
    parts = name.split(".")
    return (
        DOMAIN.fullmatch(name) is not None
        and len(parts) >= labels
        and not parts[-1].isdigit()
        and not any(name == suffix or name.endswith(f".{suffix}") for suffix in NON_PUBLIC_SUFFIXES)
    )


def public_contact(value: str) -> bool:
    local, _, domain = value.partition("@")
    return len(local) <= MAX_LOCAL_PART and _CONTACT_LOCAL.fullmatch(local) is not None and public_name(domain)


def initialize(state_dir: Path) -> None:
    """Write the explicit `open` state; only the first bootstrap of an empty volume may call this."""
    directory = state_dir / DIRECTORY
    make_dir(directory, 0o700)
    write_new(directory / STATE, b'{"state":"open"}', 0o600)
    fsync_dir(directory)
    fsync_dir(state_dir)


class Setup:
    """Changing methods rely on the dispatcher's lock; every file is replaced atomically."""

    def __init__(
        self,
        state_dir: Path,
        ownership: Ownership,
        services: Services,
        certificates: Certificates,
        config: Config | None = None,
    ) -> None:
        self._certificates = certificates
        self._state_dir = state_dir
        self._directory = state_dir / DIRECTORY
        self._ownership = ownership
        self._services = services
        self._config = config
        # The revision whose readiness the last seal check proved; seal() writes no other one.
        self._cleared: int | None = None

    def _read(self, name: str) -> tuple[dict[str, Any] | None, bool]:
        """The record, and False if it exists but cannot be trusted. A missing state is never trusted."""
        try:
            directory = open_trusted_dir(self._state_dir, DIRECTORY, os.geteuid())
            try:
                record = json.loads(read_file(directory, name, os.geteuid(), FILE_LIMIT))
            finally:
                os.close(directory)
        except FileNotFoundError:
            return None, name != STATE
        except OSError, UnsafePathError, ValueError, RecursionError:
            return None, False
        return (record, True) if _SCHEMAS[name](record) else (None, False)

    def _write(self, name: str, record: dict[str, Any]) -> None:
        write_atomic(self._directory / name, json.dumps(record).encode())

    def _state(self) -> dict[str, Any] | None:
        return self._read(STATE)[0]

    def _current(self) -> dict[str, Any] | None:
        identities = self._read(IDENTITY)[0]
        return identities["current"] if identities else None

    def _marked(self) -> int | None:
        marker = self._read(MARKER)[0]
        return marker["revision"] if marker else None

    def _installation(self) -> tuple[dict[str, Any] | None, int | None, bool]:
        """Identities, marked revision, and False if either is damaged or the marker names an unknown revision."""
        identities, identity_sound = self._read(IDENTITY)
        marker, marker_sound = self._read(MARKER)
        marked = marker["revision"] if marker else None
        covered = marked is None or (identities is not None and marked <= identities["current"]["revision"])
        return identities, marked, identity_sound and marker_sound and covered

    def complete_marker(self) -> None:
        """Name an installed revision whose marker a crash or a failed write left behind."""
        state, current = self._state(), self._current()
        marker, sound = self._read(MARKER)
        if not (state and state["state"] == "open" and current and sound):
            return
        if marker is None or marker["revision"] < current["revision"]:
            fsync_dir(self._directory)
            self._write(MARKER, {"revision": current["revision"]})
            log.info("event=setup_marker_completed revision=%d", current["revision"])

    def published_certificate(self) -> PublishedCertificate | None:
        """The unexpired certificate published for the installed revision."""
        target = self.target()
        if target is None or self._certificates.published(target) is None:
            return None
        # Only publicly trusted chains are ever stored, so none is a staging certificate.
        return PublishedCertificate(target.revision, target.host_name, staging=False)

    def target(self) -> Target | None:
        """The installed identity certificates belong to, if the installation can be verified."""
        identities, _, sound = self._installation()
        if not sound or not identities:
            return None
        current = identities["current"]
        return Target(current["revision"], current["host_name"])

    def tls_mode(self) -> str | None:
        current = self._current()
        return current["tls_mode"] if current else None

    def acme(self) -> dict[str, Any] | None:
        """The ACME settings for the certificate worker."""
        current = self._current() if self.target() else None
        return current["acme"] if current else None

    def require_target(self, tls_mode: str) -> Target:
        target = self.target()
        if target is None:
            raise BrokerError(Reason.NO_HOST_NAME_IS_INSTALLED, retry="after_observe")
        if self.tls_mode() != tls_mode:
            raise BrokerError(Reason.CERTIFICATE_IS_NOT_EXPECTED_IN_THIS_TLS_MODE, retry="after_observe")
        return target

    def publish_certificate(self, uid: int, params: dict[str, Any], deadline: float) -> dict[str, Any]:
        mode = "manual" if self._config and uid == self._config.manager_uid else "acme-http-01"
        if mode == "manual":
            expected = params.get("expected_revision")
            if type(expected) is not int:
                raise BrokerError(Reason.SETUP_REVISION_DIFFERS_FROM_THE_EXPECTATION, retry="after_observe")
            self._require_revision(expected)
        return self._certificates.publish(uid, params, self.require_target(mode), deadline)

    def report_certificate(self, params: dict[str, Any]) -> dict[str, Any]:
        target = self.require_target("acme-http-01")
        if params["revision"] != target.revision:
            raise BrokerError(Reason.SETUP_REVISION_DIFFERS_FROM_THE_EXPECTATION, retry="after_observe")
        if params["state"] == "staging_issued" and (self.acme() or {}).get("directory") != "letsencrypt-staging":
            raise BrokerError(Reason.CERTIFICATE_REPORT_IS_NOT_CONSISTENT)
        return self._certificates.report(params, target)

    def refresh_manual_certificate(self, deadline: float) -> None:
        target = self.target()
        if target is not None and self.tls_mode() == "manual":
            self._certificates.refresh_manual(target, deadline)

    def applied_revision(self) -> int | None:
        """Prepared revision, not a claim that the public listeners already run it."""
        current, target = self._current(), self.target()
        if not self._config or not current or not target or self._state() is None or self._marked() != target.revision:
            return None
        if not public_name(target.host_name, HOST_LABELS):
            return None
        if self._certificates.runtime_paths(target) is None or not self._projection_inputs():
            return None
        try:
            root = self._config.projection_root / "mail-runtime"
            if os.path.lexists(root):
                self._runtime_dir(root, 0o755, -1)
                for engine, name in (("kumomta", "listener.json"), ("dovecot", "mail.conf")):
                    directory = root / engine
                    gid = self._config.projection_gids[engine]
                    self._runtime_dir(directory, RUNTIME_DIR_MODE, gid)
                    descriptor = open_trusted_dir(directory, "", os.geteuid())
                    try:
                        read_file(descriptor, name, os.geteuid(), FILE_LIMIT)
                        info = (directory / name).lstat()
                        if stat.S_IMODE(info.st_mode) != RUNTIME_FILE_MODE or gid not in (-1, info.st_gid):
                            return None
                    finally:
                        os.close(descriptor)
        except OSError, UnsafePathError:
            return None
        return target.revision

    def _projection_inputs(self) -> dict[str, int] | None:
        config = self._config
        if config is None:
            return None
        generations = {}
        try:
            for engine, schemas in projections.SCHEMAS.items():
                root = config.projection_root / engine
                directory = open_trusted_dir(config.projection_root, engine, os.geteuid())
                os.close(directory)
                link = (root / "current").readlink()
                if len(link.parts) != LINK_PARTS or link.parts[0] != "generations" or not link.parts[1].isdigit():
                    return None
                number = int(link.parts[1])
                if number < 1 or link.parts[1] != str(number):
                    return None
                directory = open_trusted_dir(root, str(link), os.geteuid())
                try:
                    info = os.fstat(directory)
                    if stat.S_IMODE(info.st_mode) != RUNTIME_DIR_MODE or config.projection_gids[engine] not in (
                        -1,
                        info.st_gid,
                    ):
                        raise UnsafePathError
                    record = strictjson.loads(
                        read_file(directory, "installed.json", os.geteuid(), projections.MAX_MANIFEST)
                    )
                    names = {*schemas, "manifest.json"} | ({DATABASES[engine]} if engine in DATABASES else set())
                    if (
                        not isinstance(record, dict)
                        or not isinstance(record.get("files"), dict)
                        or set(record["files"]) != names
                    ):
                        raise UnsafePathError
                    for name, expected in record["files"].items():
                        info = os.stat(name, dir_fd=directory, follow_symlinks=False)
                        if stat.S_IMODE(info.st_mode) != RUNTIME_FILE_MODE or config.projection_gids[engine] not in (
                            -1,
                            info.st_gid,
                        ):
                            raise UnsafePathError
                        data = read_file(directory, name, os.geteuid(), 32 * 1024 * 1024)
                        if (
                            not is_digest(expected)
                            or "sha256:" + hashlib.sha256(data).hexdigest() != expected
                            or (name in schemas and projections.validate_data(engine, name, data) is None)
                        ):
                            raise UnsafePathError
                    if not is_digest(record.get("manifest_digest")) or type(record.get("desired_revision")) is not int:
                        raise UnsafePathError
                    generations[engine] = number
                finally:
                    os.close(directory)
        except OSError, UnsafePathError, ValueError, TypeError, RecursionError:
            return None
        return generations

    def reconcile(self) -> None:
        """Publish only sealed, currently usable inputs; never loosen protected setup permissions."""
        config = self._config
        if config is None:
            return
        target = self.target()
        paths = self._certificates.runtime_paths(target) if target else None
        generations = self._projection_inputs()
        ready = (
            self.listeners_may_open()
            and self.applied_revision() is not None
            and paths is not None
            and generations is not None
        )
        root = config.projection_root / "mail-runtime"
        if not ready and not os.path.lexists(root):
            self._services.reconcile_mail(set(), ready=False)
            return
        directory = open_trusted_dir(config.projection_root, "", os.geteuid())
        os.close(directory)
        self._runtime_dir(root, 0o755, -1)
        changed = set()
        for engine, name in (("kumomta", "listener.json"), ("dovecot", "mail.conf")):
            gid = config.projection_gids[engine]
            self._runtime_dir(root / engine, 0o750, gid)
            if engine == "kumomta":
                record: dict[str, Any] = {"enabled": False}
                if ready:
                    record = {
                        "enabled": True,
                        "revision": target.revision,
                        "generations": generations,
                        "tls_version": self._certificates.published(target)[0],
                        "options": {
                            "listen": ["0.0.0.0:25"],
                            "hostname": target.host_name,
                            "tls_certificate": paths[engine]["fullchain.pem"],
                            "tls_private_key": paths[engine]["privkey.pem"],
                            "scan_url": "https://127.0.0.1:11333/checkv2",
                            "ledger_path": "/run/jfm/kumo-ledger/smtp.sqlite",
                            "submission": {
                                "starttls": ["0.0.0.0:587"],
                                "bridge_url": "https://127.0.0.1:8643/check",
                                "credential_path": "/run/jfm/auth-bridge/credential",
                            },
                        },
                    }
                content = json.dumps(record, sort_keys=True).encode()
            else:
                content = b"protocols = lmtp\nssl = no\n"
                if ready:
                    content = (
                        f"# Setup revision {target.revision}, TLS version {self._certificates.published(target)[0]}\n"
                        f"protocols = lmtp imap\nssl = required\n"
                        f"ssl_server_cert_file = {paths[engine]['fullchain.pem']}\n"
                        f"ssl_server_key_file = {paths[engine]['privkey.pem']}\n"
                        "service imap-login {\n  inet_listener imap {\n    port = 0\n  }\n"
                        "  inet_listener imaps {\n    port = 993\n    ssl = yes\n  }\n}\n"
                    ).encode()
            if self._runtime_file(root / engine / name, content, gid):
                changed.add("kumod" if engine == "kumomta" else engine)
        self._services.reconcile_mail(changed, ready=ready)

    @staticmethod
    def _runtime_dir(path: Path, mode: int, gid: int) -> None:
        if not os.path.lexists(path):
            make_dir(path, mode, gid)
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != mode:
            raise UnsafePathError
        if gid not in (-1, info.st_gid):
            raise UnsafePathError

    @staticmethod
    def _runtime_file(path: Path, content: bytes, gid: int) -> bool:
        directory = open_trusted_dir(path.parent, "", os.geteuid())
        try:
            try:
                old = read_file(directory, path.name, os.geteuid(), FILE_LIMIT)
                info = path.lstat()
                if stat.S_IMODE(info.st_mode) != RUNTIME_FILE_MODE or gid not in (-1, info.st_gid):
                    raise UnsafePathError
                if path.suffix == ".json":
                    previous, updated = strictjson.loads(old), json.loads(content)
                    if isinstance(previous, dict):
                        content = json.dumps(previous | updated, sort_keys=True).encode()
                if old == content:
                    return False
            except FileNotFoundError:
                pass
            temporary = path.with_name(f".{path.name}.tmp")
            temporary.unlink(missing_ok=True)
            try:
                write_new(temporary, content, RUNTIME_FILE_MODE, gid)
                temporary.replace(path)
                fsync_dir(path.parent)
            finally:
                temporary.unlink(missing_ok=True)
            return True
        finally:
            os.close(directory)

    def observe(self) -> dict[str, Any]:
        claim = self._ownership.observe()
        state, state_sound = self._read(STATE)
        identities, marked, installation_sound = self._installation()
        current = identities["current"] if identities else {}
        return (
            claim
            | {
                "setup": state["state"] if state else "sealed",
                "setup_available": state_sound and installation_sound,
                "revision": current.get("revision"),
                "ready_revision": self.applied_revision() if self._ready() else None,
                "marker": marked,
                "host_name": current.get("host_name"),
                "mail_domain": current.get("mail_domain"),
                "tls_mode": current.get("tls_mode"),
            }
            | self._certificates.observe(self.target())
        )

    def listeners_may_open(self) -> bool:
        """For the listener slice: only an explicit seal of the marked, installed revision opens them."""
        state, current = self._state(), self._current()
        return bool(
            state
            and current
            and self._installation()[2]
            and state["state"] == "sealed"
            and state.get("revision") == current["revision"] == self._marked()
        )

    def check(self, operation: Operation, params: dict[str, Any]) -> None:
        """Every refusal, before anything is journalled, so the same key can run again."""
        if operation == Operation.SETUP_SEAL:
            self._check_seal(params)
        else:
            self._check_install(params)

    def _require_revision(self, expected: int) -> None:
        identities, _, sound = self._installation()
        if not sound:
            raise BrokerError(Reason.SETUP_STATE_CANNOT_BE_VERIFIED)
        if expected != (identities["current"]["revision"] if identities else 0):
            raise BrokerError(Reason.SETUP_REVISION_DIFFERS_FROM_THE_EXPECTATION, retry="after_observe")

    def _claimed(self) -> bool:
        return self._ownership.observe() == {"claim": "claimed", "available": True}

    def _check_install(self, params: dict[str, Any]) -> None:
        state = self._state()
        if not state or state["state"] != "open":
            raise BrokerError(Reason.SETUP_IS_SEALED)
        if not self._claimed():
            raise BrokerError(Reason.INSTALLATION_IS_NOT_CLAIMED, retry="after_observe")
        if not public_name(params["host_name"], HOST_LABELS):
            raise BrokerError(Reason.HOST_NAME_IS_NOT_A_PUBLIC_NAME)
        if not public_name(params["mail_domain"]):
            raise BrokerError(Reason.MAIL_DOMAIN_IS_NOT_A_PUBLIC_NAME)
        if "acme" in params and not public_contact(params["acme"]["contact"]):
            raise BrokerError(Reason.ACME_CONTACT_IS_NOT_A_PUBLIC_ADDRESS)
        self._require_revision(params["expected_revision"])

    def _check_seal(self, params: dict[str, Any]) -> None:
        self._cleared = None
        state = self._state()
        if state is None:
            raise BrokerError(Reason.SETUP_STATE_CANNOT_BE_VERIFIED)
        if state["state"] == "sealed":
            return
        self._require_revision(params["expected_revision"])
        if not self._ready():
            raise BrokerError(Reason.INSTALLATION_IS_NOT_READY, retry="after_observe")
        self._cleared = params["expected_revision"]

    def _ready(self) -> bool:
        current, certificate = self._current(), self.published_certificate()
        if current is None or certificate is None or not self._claimed():
            return False
        revision = current["revision"]
        if (
            self._marked() != revision
            or self.applied_revision() != revision
            or certificate.revision != revision
            or certificate.host_name != current["host_name"]
            or certificate.staging
            or (current["acme"] or {}).get("directory") == "letsencrypt-staging"
        ):
            return False
        engines = self._services.observe_engines()
        return all(engines.get(engine) == "running" for engine in CORE_ENGINES)

    @staticmethod
    def _requested(params: dict[str, Any]) -> dict[str, Any]:
        return {
            "revision": params["expected_revision"] + 1,
            "host_name": params["host_name"],
            "mail_domain": params["mail_domain"],
            "tls_mode": params["tls_mode"],
            "acme": params.get("acme"),
        }

    def install(self, params: dict[str, Any]) -> dict[str, Any]:
        new = self._requested(params)
        self._write(IDENTITY, {"current": new, "previous": self._current()})
        self._write(MARKER, {"revision": new["revision"]})
        return {"revision": new["revision"]}

    def seal(self) -> dict[str, Any]:
        state = self._state()
        if state and state["state"] == "sealed":
            fsync_dir(self._directory)
        elif state and state["state"] == "open" and self._cleared is not None:
            self._write(STATE, {"state": "sealed", "revision": self._cleared})
        else:
            raise BrokerError(Reason.SETUP_STATE_CANNOT_BE_VERIFIED)
        return {"setup": "sealed"}

    def recover(self, operation: str, params: dict[str, Any]) -> dict[str, Any] | None:
        """The result of an interrupted operation if its effect is in place, else None."""
        if operation == Operation.SETUP_SEAL:
            state = self._state()
            if not state or state["state"] != "sealed":
                return None
            fsync_dir(self._directory)
            return {"setup": "sealed"}
        self.complete_marker()
        identities, marked, sound = self._installation()
        new = self._requested(params)
        if not sound or not identities or new not in (identities["current"], identities["previous"]):
            return None
        if (marked or 0) < new["revision"]:
            return None
        fsync_dir(self._directory)
        return {"revision": new["revision"]}
