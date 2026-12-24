#!/usr/bin/env python3
#
# app/broker/certificates.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""certificate.publish, certificate.report and the operator's manual pair.

Versions lie in `<tls_root>/versions/<n>/<consumer>/`; `<tls_root>/current` names the active one.
The caller holds the broker lock for every change.
"""

import asyncio
import base64
import hashlib
import itertools
import json
import logging
import os
import re
import shutil
import stat
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import strictjson
from .config import Config
from .errors import BrokerError, Reason, Status
from .fields import array, closed, integer, is_digest, one_of
from .fsutil import (
    UnsafePathError,
    fsync_dir,
    make_dir,
    open_beneath,
    open_trusted_dir,
    read_file,
    require_trusted,
    write_atomic,
    write_new,
)
from .process import run

log = logging.getLogger("jfm_broker")

CHAIN = "fullchain.pem"
KEY = "privkey.pem"
MANIFEST = "manifest.json"
# The mail consumers, by their name in certificate.publish and their directory in a version.
CONSUMERS = {"kumomta": "smtp", "dovecot": "imap"}
MIN_REMAINING_SECONDS = 7 * 86400
MAX_CHAIN = 64 * 1024
MAX_KEY = 16 * 1024
MAX_CERTIFICATES = 5
RSA_BITS = range(2048, 4097)
CURVES = ("prime256v1", "secp384r1")
_TIMEOUT = 20.0
_RECORD = "record.json"
_MANUAL = "manual"
_REPORT = "report.json"
_MAX_RECORD = 4096
_CERTIFICATES = re.compile(rb"(?:\s*-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----)+\s*")
_PRIVATE_KEY = re.compile(
    rb"\s*-----BEGIN (RSA |EC |)PRIVATE KEY-----\r?\n[A-Za-z0-9+/=\r\n]+-----END \1PRIVATE KEY-----\s*"
)
_BLOCK = re.compile(rb"-----BEGIN CERTIFICATE-----[^-]+-----END CERTIFICATE-----")

_record = closed(
    {
        "revision": integer(1),
        "host_name": lambda v: isinstance(v, str),
        "not_before": integer(0),
        "not_after": integer(0),
        "content": is_digest,
        "artifact": lambda v: v is None or is_digest(v),
    }
)
_report = closed(
    {"revision": integer(1), "state": one_of("pending", "published", "failed"), "version": integer(0)},
    {"error": lambda v: isinstance(v, str), "next_attempt_at": lambda v: isinstance(v, str)},
)
_manifest = closed(
    {
        "schema_version": lambda v: type(v) is int and v == 1,
        "files": array(
            closed({"path": one_of(CHAIN, KEY), "size": integer(1, MAX_CHAIN), "digest": is_digest}),
            minimum=2,
            maximum=2,
        ),
    }
)


@dataclass(frozen=True)
class Target:
    """The installed identity a certificate is checked against and pinned to."""

    revision: int
    host_name: str


@dataclass(frozen=True)
class _Pair:
    chain: bytes
    key: bytes
    not_before: int
    not_after: int
    content: str


def _digest(data: bytes) -> str:
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


def _openssl(
    config: Config, arguments: tuple[str, ...], data: bytes = b"", files: tuple[int, ...] = ()
) -> bytes | None:
    """The output, or None if openssl refuses; key material passes through pipes, diagnostics are discarded."""
    try:
        status, output = asyncio.run(run((config.openssl, *arguments), data, time.monotonic() + _TIMEOUT, files))
    except (OSError, TimeoutError) as exc:
        raise BrokerError(Reason.CERTIFICATE_CHECK_FAILED, status=Status.FAILED, retry="after_observe") from exc
    return output if status == 0 else None


@contextmanager
def _public_file(data: bytes) -> Iterator[int]:
    """An anonymous file for public certificates, which openssl verify takes only by path."""
    descriptor = os.memfd_create("jfm-certificates")
    try:
        with os.fdopen(os.dup(descriptor), "wb") as stream:
            stream.write(data)
        os.lseek(descriptor, 0, os.SEEK_SET)
        yield descriptor
    finally:
        os.close(descriptor)


def _ask(config: Config, certificate: bytes, *arguments: str) -> str:
    output = _openssl(config, ("x509", "-noout", *arguments), certificate)
    if output is None:
        raise BrokerError(Reason.CERTIFICATE_FILE_IS_NOT_PEM)
    return output.decode("utf-8", "replace")


def _field(text: str, name: str) -> str:
    return next((line.removeprefix(name) for line in text.splitlines() if line.startswith(name)), "")


def _split(chain: bytes) -> list[bytes]:
    if len(chain) > MAX_CHAIN or _CERTIFICATES.fullmatch(chain) is None:
        raise BrokerError(Reason.CERTIFICATE_FILE_IS_NOT_PEM)
    certificates = [block + b"\n" for block in _BLOCK.findall(chain)]
    if len(certificates) > MAX_CERTIFICATES:
        raise BrokerError(Reason.CERTIFICATE_CHAIN_IS_NOT_IN_ORDER)
    return certificates


def _order(config: Config, certificates: list[bytes]) -> None:
    """Leaf first, each followed by its issuer."""
    names = [_ask(config, one, "-subject", "-issuer", "-nameopt", "RFC2253") for one in certificates]
    subjects = [_field(text, "subject=") for text in names]
    issuers = [_field(text, "issuer=") for text in names]
    if subjects[0] == issuers[0]:
        raise BrokerError(Reason.CERTIFICATE_IS_SELF_SIGNED)
    if any(issuer != subject for issuer, subject in zip(issuers, subjects[1:], strict=False)):
        raise BrokerError(Reason.CERTIFICATE_CHAIN_IS_NOT_IN_ORDER)


def _private_key(config: Config, key: bytes) -> tuple[bytes, bytes]:
    """The key re-encoded as PKCS#8 and its public half as DER."""
    if len(key) > MAX_KEY or _PRIVATE_KEY.fullmatch(key) is None:
        raise BrokerError(Reason.PRIVATE_KEY_IS_NOT_A_PLAIN_PEM_KEY)
    check = _openssl(config, ("pkey", "-passin", "pass:", "-check", "-noout"), key)
    private = _openssl(config, ("pkey", "-passin", "pass:"), key)
    public = _openssl(config, ("pkey", "-passin", "pass:", "-pubout", "-outform", "DER"), key)
    if check is None or b"Key is valid" not in check or private is None or public is None:
        raise BrokerError(Reason.PRIVATE_KEY_IS_NOT_A_PLAIN_PEM_KEY)
    return private, public


def _key_strength(config: Config, public: bytes) -> None:
    text = (_openssl(config, ("pkey", "-pubin", "-inform", "DER", "-noout", "-text_pub"), public) or b"").decode()
    bits = re.search(r"Public-Key: \((\d+) bit\)", text)
    curve = re.search(r"ASN1 OID: (\S+)", text)
    rsa = "Modulus:" in text and bits is not None and int(bits[1]) in RSA_BITS
    if not (rsa or (curve is not None and curve[1] in CURVES)):
        raise BrokerError(Reason.PRIVATE_KEY_TYPE_OR_SIZE_IS_NOT_ACCEPTED)


def _moment(value: str) -> int:
    return int(datetime.strptime(value, "%Y-%m-%d %H:%M:%SZ").replace(tzinfo=UTC).timestamp())


def _validity(config: Config, leaf: bytes) -> tuple[int, int]:
    text = _ask(config, leaf, "-startdate", "-enddate", "-dateopt", "iso_8601")
    not_before, not_after = _moment(_field(text, "notBefore=")), _moment(_field(text, "notAfter="))
    now = time.time()
    if not_before > now:
        raise BrokerError(Reason.CERTIFICATE_IS_NOT_YET_VALID)
    if not_after <= now:
        raise BrokerError(Reason.CERTIFICATE_HAS_EXPIRED)
    if not_after - now < MIN_REMAINING_SECONDS:
        raise BrokerError(Reason.CERTIFICATE_EXPIRES_TOO_SOON)
    return not_before, not_after


def _names(config: Config, leaf: bytes, host_name: str) -> None:
    lines = _ask(config, leaf, "-ext", "subjectAltName").splitlines()[1:]
    names = {entry.strip() for line in lines for entry in line.split(",")}
    if names != {f"DNS:{host_name}"}:
        raise BrokerError(Reason.CERTIFICATE_NAMES_DIFFER_FROM_THE_HOST_NAME)


def _trusted_chain(config: Config, certificates: list[bytes], host_name: str) -> None:
    """Verify up to the trust store only; openssl fetches nothing, so the chain must be complete."""
    with _public_file(certificates[0]) as leaf, _public_file(b"".join(certificates[1:])) as others:
        arguments = [
            "verify", "-no-CApath", "-no-CAstore", "-CAfile", str(config.trust_store),
            "-purpose", "sslserver", "-auth_level", "2", "-verify_hostname", host_name,
        ]  # fmt: skip
        if len(certificates) > 1:
            arguments += ["-untrusted", f"/proc/self/fd/{others}"]
        verified = _openssl(config, (*arguments, f"/proc/self/fd/{leaf}"), files=(leaf, others))
    if verified is None:
        raise BrokerError(Reason.CERTIFICATE_CHAIN_IS_NOT_PUBLICLY_TRUSTED)


def check_pair(config: Config, chain: bytes, key: bytes, host_name: str) -> _Pair:
    """Every check a certificate passes before it is stored, whoever supplied it."""
    certificates = _split(chain)
    _order(config, certificates)
    private, public = _private_key(config, key)
    _key_strength(config, public)
    spki = _openssl(config, ("pkey", "-pubin", "-outform", "DER"), _ask(config, certificates[0], "-pubkey").encode())
    if spki != public:
        raise BrokerError(Reason.PRIVATE_KEY_DOES_NOT_MATCH_THE_CERTIFICATE)
    not_before, not_after = _validity(config, certificates[0])
    _names(config, certificates[0], host_name)
    _trusted_chain(config, certificates, host_name)
    content = _digest(base64.b64encode(chain) + b"\0" + base64.b64encode(key))
    return _Pair(b"".join(certificates), private, not_before, not_after, content)


class Certificates:
    def __init__(self, config: Config) -> None:
        self._config = config
        self._root = config.tls_root
        self._versions = config.tls_root / "versions"
        self._manual = config.tls_root / _MANUAL
        self._report_path = config.state_dir / _REPORT
        self._logged: str | None = None

    def prepare(self) -> None:
        """Create the roots and remove what an interrupted publication left behind."""
        make_dir(self._root, 0o755)
        make_dir(self._versions, 0o755)
        make_dir(self._manual, 0o700)
        (self._root / ".current.tmp").unlink(missing_ok=True)
        current = self._current()
        for path in self._versions.iterdir():
            # Anything above the active version was renamed but never activated.
            if not path.name.isdigit() or int(path.name) > current:
                shutil.rmtree(path)
        fsync_dir(self._root)

    def _current(self) -> int:
        try:
            return int((self._root / "current").readlink().name)
        except FileNotFoundError:
            return 0

    def _record(self, version: int) -> dict[str, Any] | None:
        if version == 0:
            return None
        try:
            with (self._versions / str(version) / _RECORD).open("rb") as stream:
                record = json.loads(stream.read(_MAX_RECORD))
        except OSError, ValueError, RecursionError:
            return None
        return record if _record(record) else None

    def published(self, target: Target) -> tuple[int, dict[str, Any]] | None:
        """The active version and its record, if it belongs to this identity and has not expired."""
        version = self._current()
        record = self._record(version)
        if (
            record is None
            or (record["revision"], record["host_name"]) != (target.revision, target.host_name)
            or record["not_after"] <= time.time()
        ):
            return None
        return version, record

    def observe_consumers(self, version: int) -> bool:
        """For the listener slice: reload the consumers and observe `version` in use.

        No TLS listener exists yet, so nothing can be observed.
        """
        del version
        return False

    def _result(self, version: int, record: dict[str, Any]) -> dict[str, Any]:
        return {
            "revision": record["revision"],
            "version": version,
            "state": "published",
            "observed": self.observe_consumers(version),
        }

    def publish(self, uid: int, params: dict[str, Any], target: Target) -> dict[str, Any]:
        """Publish the caller's staged pair."""
        if set(params["targets"]) != set(CONSUMERS):
            raise BrokerError(Reason.CERTIFICATE_TARGETS_ARE_NOT_THE_MAIL_CONSUMERS)
        chain, key = self._staged(uid, params["certificate"])
        pair = check_pair(self._config, chain, key, target.host_name)
        current = self.published(target)
        # Without this a replayed request could bring back an older certificate once its record is evicted.
        if current is not None and pair.content != current[1]["content"] and pair.not_before < current[1]["not_before"]:
            raise BrokerError(Reason.CERTIFICATE_IS_OLDER_THAN_THE_PUBLISHED_ONE)
        return self._store(pair, target, params["certificate"]["digest"])

    def recover_publish(self, params: dict[str, Any]) -> dict[str, Any] | None:
        version = self._current()
        record = self._record(version)
        if record is None or record["artifact"] != params["certificate"]["digest"]:
            return None
        fsync_dir(self._versions)
        fsync_dir(self._root)
        return self._result(version, record)

    def _staged(self, uid: int, artifact: dict[str, str]) -> tuple[bytes, bytes]:
        staging_root = self._config.staging_roots.get(uid)
        if staging_root is None:
            raise BrokerError(Reason.CALLER_HAS_NO_STAGING_ROOT)
        try:
            root = open_trusted_dir(self._config.staging_anchor, staging_root, uid)
            try:
                directory = open_beneath(root, artifact["artifact_id"], os.O_RDONLY | os.O_DIRECTORY)
            finally:
                os.close(root)
            try:
                return self._read_artifact(directory, uid, artifact["digest"])
            finally:
                os.close(directory)
        except (OSError, UnsafePathError) as exc:
            raise BrokerError(Reason.STAGED_ARTIFACT_IS_MISSING_OR_UNSAFE) from exc

    @staticmethod
    def _read_artifact(directory: int, uid: int, digest: str) -> tuple[bytes, bytes]:
        require_trusted(directory, uid)
        data = read_file(directory, MANIFEST, uid, _MAX_RECORD)
        if _digest(data) != digest:
            raise BrokerError(Reason.MANIFEST_DIGEST_MISMATCH)
        try:
            manifest = strictjson.loads(data)
        except strictjson.StrictJsonError:
            manifest = None
        if not _manifest(manifest) or {entry["path"] for entry in manifest["files"]} != {CHAIN, KEY}:
            raise BrokerError(Reason.CERTIFICATE_MANIFEST_DOES_NOT_MATCH)
        with os.scandir(directory) as entries:
            if {entry.name for entry in itertools.islice(entries, 4)} != {CHAIN, KEY, MANIFEST}:
                raise BrokerError(Reason.CERTIFICATE_MANIFEST_DOES_NOT_MATCH)
        files = {}
        for entry in manifest["files"]:
            content = read_file(directory, entry["path"], uid, MAX_CHAIN)
            if len(content) != entry["size"] or _digest(content) != entry["digest"]:
                raise BrokerError(Reason.DATA_FILE_DIFFERS_FROM_THE_MANIFEST)
            files[entry["path"]] = content
        return files[CHAIN], files[KEY]

    def _operator_file(self, directory: int, name: str, limit: int) -> bytes:
        """A regular single-link file of the broker's own user that nobody else can access."""
        descriptor = open_beneath(directory, name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOCTTY)
        try:
            info = os.fstat(descriptor)
            if info.st_uid != os.geteuid() or info.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
                raise UnsafePathError
        finally:
            os.close(descriptor)
        return read_file(directory, name, os.geteuid(), limit)

    def refresh_manual(self, target: Target) -> None:
        """Publish the operator's pair if it differs from the active one; a refused pair changes nothing."""
        try:
            directory = open_trusted_dir(self._root, _MANUAL, os.geteuid())
            try:
                chain = self._operator_file(directory, CHAIN, MAX_CHAIN)
                key = self._operator_file(directory, KEY, MAX_KEY)
            finally:
                os.close(directory)
        except FileNotFoundError:
            return
        except OSError, UnsafePathError:
            self._manual_refused(target, "operator files are unsafe")
            return
        current = self.published(target)
        if current is not None and current[1]["content"] == _digest(
            base64.b64encode(chain) + b"\0" + base64.b64encode(key)
        ):
            return
        try:
            self._store(check_pair(self._config, chain, key, target.host_name), target, None)
        except BrokerError as error:
            self._manual_refused(target, error.message)
            return
        self._logged = None
        log.info("event=manual_certificate_published revision=%d", target.revision)

    def _manual_refused(self, target: Target, why: str) -> None:
        record = {"revision": target.revision, "state": "failed", "error": "invalid_pair", "version": self._current()}
        if self._report() != record:
            write_atomic(self._report_path, json.dumps(record).encode())
        if why != self._logged:
            self._logged = why
            log.warning("event=manual_certificate_refused reason=%r", why)

    def _store(self, pair: _Pair, target: Target, artifact: str | None) -> dict[str, Any]:
        current = self.published(target)
        if current is not None and current[1]["content"] == pair.content:
            return self._result(*current)
        active = self._current()
        version = active + 1
        record = {
            "revision": target.revision,
            "host_name": target.host_name,
            "not_before": pair.not_before,
            "not_after": pair.not_after,
            "content": pair.content,
            "artifact": artifact,
        }
        temporary, final = self._versions / f".tmp-{version}", self._versions / str(version)
        for stale in (temporary, final):
            if stale.exists():
                shutil.rmtree(stale)
        try:
            make_dir(temporary, 0o755)
            for consumer, name in CONSUMERS.items():
                gid = self._config.tls_gids[consumer]
                make_dir(temporary / name, 0o750, gid)
                write_new(temporary / name / CHAIN, pair.chain, 0o640, gid)
                write_new(temporary / name / KEY, pair.key, 0o640, gid)
                fsync_dir(temporary / name)
            write_new(temporary / _RECORD, json.dumps(record).encode(), 0o600)
            fsync_dir(temporary)
            temporary.rename(final)
        finally:
            if temporary.exists():
                shutil.rmtree(temporary)
        fsync_dir(self._versions)
        link = self._root / ".current.tmp"
        try:
            link.unlink(missing_ok=True)
            link.symlink_to(Path("versions") / str(version))
            link.replace(self._root / "current")
            fsync_dir(self._root)
        finally:
            if self._current() != version:
                shutil.rmtree(final)
        self._prune(version, target.revision)
        return self._result(version, record)

    def _prune(self, active: int, revision: int) -> None:
        """Keep the active version, the one before it and the newest of the previous setup revision."""
        older = sorted(
            (int(p.name) for p in self._versions.iterdir() if p.name.isdigit() and int(p.name) != active),
            reverse=True,
        )
        keep = set(older[:1])
        earlier = [n for n in older if (r := self._record(n)) is not None and r["revision"] < revision]
        keep.update(earlier[:1])
        for number in older:
            if number not in keep:
                shutil.rmtree(self._versions / str(number))

    def _report(self) -> dict[str, Any] | None:
        try:
            with self._report_path.open("rb") as stream:
                record = json.loads(stream.read(_MAX_RECORD))
        except OSError, ValueError, RecursionError:
            return None
        return record if _report(record) else None

    def report(self, params: dict[str, Any], target: Target) -> dict[str, Any]:
        """Record the worker's state for the current revision; the caller has compared the revision."""
        state = params["state"]
        if state != "failed" and "error" in params:
            raise BrokerError(Reason.CERTIFICATE_REPORT_IS_NOT_CONSISTENT)
        if "next_attempt_at" in params:
            try:
                datetime.fromisoformat(params["next_attempt_at"])
            except ValueError as exc:
                raise BrokerError(Reason.CERTIFICATE_REPORT_IS_NOT_CONSISTENT) from exc
        if state == "published" and self.published(target) is None:
            raise BrokerError(Reason.NO_CERTIFICATE_IS_PUBLISHED)
        record = {key: params[key] for key in ("revision", "state", "error", "next_attempt_at") if key in params}
        write_atomic(self._report_path, json.dumps(record | {"version": self._current()}).encode())
        return {"revision": params["revision"], "state": state}

    def recover_report(self, params: dict[str, Any]) -> dict[str, Any] | None:
        report = self._report()
        if report is None or any(report.get(key) != value for key, value in params.items()):
            return None
        fsync_dir(self._report_path.parent)
        return {"revision": params["revision"], "state": params["state"]}

    def observe(self, target: Target | None) -> dict[str, Any]:
        """The certificate fields of setup.observe; a publication supersedes an earlier report."""
        fields: dict[str, Any] = {"certificate_state": None, "certificate_error": None, "next_attempt_at": None}
        if target is None:
            return fields
        published = self.published(target)
        version = self._current()
        report = self._report()
        if report is not None and report["revision"] == target.revision and report["version"] == version:
            fields["certificate_state"] = report["state"]
            fields["certificate_error"] = report.get("error")
            fields["next_attempt_at"] = report.get("next_attempt_at")
        if published is not None:
            if fields["certificate_state"] is None:
                fields["certificate_state"] = "published"
        elif fields["certificate_state"] in (None, "published"):
            record = self._record(version)
            # An expired certificate of this revision is not published any more; the schema has no own state.
            expired = record is not None and record["revision"] == target.revision
            fields["certificate_state"] = "failed" if expired else None
            fields["certificate_error"] = "invalid_pair" if expired else None
        return fields
