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
import errno
import hashlib
import itertools
import json
import logging
import os
import re
import shutil
import stat
import string
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import strictjson
from .config import Config
from .errors import BrokerError, Code, Reason, Status
from .fields import array, closed, integer, is_digest, one_of
from .fsutil import (
    UnsafePathError,
    fsync_dir,
    make_dir,
    open_beneath,
    open_trusted_dir,
    read_descriptor,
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
# DNS names ignore ASCII case only; str.lower would also fold other letters onto ASCII ones.
_ASCII_LOWER = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)
# Bounds one manual refresh as a whole, because it holds the change lock.
REFRESH_SECONDS = 30.0
_TEMPORARY = (Code.INTERNAL_ERROR, Code.DEADLINE_EXCEEDED)
# Errors that describe the staged entry itself; any other one may pass.
_UNSAFE_ENTRY = (errno.ELOOP, errno.EXDEV, errno.ENXIO, errno.EISDIR, errno.EACCES)
_RECORD = "record.json"
_MANUAL = "manual"
_REPORT = "report.json"
_MAX_RECORD = 4096
_LINK_PARTS = 2
_CONSUMER_MODE = 0o750
_TLS_FILE_MODE = 0o640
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
    {
        "revision": integer(1),
        "state": one_of("pending", "published", "failed", "staging_issued"),
        "version": integer(0),
    },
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


def _check_deadline(deadline: float) -> None:
    if time.monotonic() >= deadline:
        raise BrokerError(Reason.DEADLINE_PASSED_BEFORE_ACTIVATION, retry="same_key")


def _openssl(
    config: Config, deadline: float, arguments: tuple[str, ...], data: bytes = b"", files: tuple[int, ...] = ()
) -> bytes | None:
    """The output, or None if openssl refuses; key material passes through pipes, diagnostics are discarded."""
    _check_deadline(deadline)
    failed = BrokerError(Reason.CERTIFICATE_CHECK_FAILED, status=Status.FAILED, retry="same_key")
    try:
        limit = min(deadline, time.monotonic() + _TIMEOUT)
        status, output = asyncio.run(run((config.openssl, *arguments), data, limit, files))
    except (OSError, TimeoutError) as exc:
        raise failed from exc
    if status < 0:  # killed by a signal, so it judged nothing
        raise failed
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


def _ask(config: Config, deadline: float, certificate: bytes, *arguments: str) -> str:
    output = _openssl(config, deadline, ("x509", "-noout", *arguments), certificate)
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


def _order(config: Config, deadline: float, certificates: list[bytes]) -> None:
    """Leaf first, each followed by its issuer."""
    names = [_ask(config, deadline, one, "-subject", "-issuer", "-nameopt", "RFC2253") for one in certificates]
    subjects = [_field(text, "subject=") for text in names]
    issuers = [_field(text, "issuer=") for text in names]
    if subjects[0] == issuers[0]:
        raise BrokerError(Reason.CERTIFICATE_IS_SELF_SIGNED)
    if any(issuer != subject for issuer, subject in zip(issuers, subjects[1:], strict=False)):
        raise BrokerError(Reason.CERTIFICATE_CHAIN_IS_NOT_IN_ORDER)


def _private_key(config: Config, deadline: float, key: bytes) -> tuple[bytes, bytes]:
    """The key re-encoded as PKCS#8 and its public half as DER."""
    if len(key) > MAX_KEY or _PRIVATE_KEY.fullmatch(key) is None:
        raise BrokerError(Reason.PRIVATE_KEY_IS_NOT_A_PLAIN_PEM_KEY)
    check = _openssl(config, deadline, ("pkey", "-passin", "pass:", "-check", "-noout"), key)
    private = _openssl(config, deadline, ("pkey", "-passin", "pass:"), key)
    public = _openssl(config, deadline, ("pkey", "-passin", "pass:", "-pubout", "-outform", "DER"), key)
    if check is None or b"Key is valid" not in check or private is None or public is None:
        raise BrokerError(Reason.PRIVATE_KEY_IS_NOT_A_PLAIN_PEM_KEY)
    return private, public


def _key_strength(config: Config, deadline: float, public: bytes) -> None:
    text = (
        _openssl(config, deadline, ("pkey", "-pubin", "-inform", "DER", "-noout", "-text_pub"), public) or b""
    ).decode()
    bits = re.search(r"Public-Key: \((\d+) bit\)", text)
    curve = re.search(r"ASN1 OID: (\S+)", text)
    rsa = "Modulus:" in text and bits is not None and int(bits[1]) in RSA_BITS
    if not (rsa or (curve is not None and curve[1] in CURVES)):
        raise BrokerError(Reason.PRIVATE_KEY_TYPE_OR_SIZE_IS_NOT_ACCEPTED)


def _moment(value: str) -> int:
    return int(datetime.strptime(value, "%Y-%m-%d %H:%M:%SZ").replace(tzinfo=UTC).timestamp())


def _validity(config: Config, deadline: float, leaf: bytes, minimum_remaining: int) -> tuple[int, int]:
    text = _ask(config, deadline, leaf, "-startdate", "-enddate", "-dateopt", "iso_8601")
    not_before, not_after = _moment(_field(text, "notBefore=")), _moment(_field(text, "notAfter="))
    now = time.time()
    if not_before > now:
        raise BrokerError(Reason.CERTIFICATE_IS_NOT_YET_VALID, retry="after_observe")
    if not_after <= now:
        raise BrokerError(Reason.CERTIFICATE_HAS_EXPIRED)
    if not_after - now < minimum_remaining:
        raise BrokerError(Reason.CERTIFICATE_EXPIRES_TOO_SOON)
    return not_before, not_after


def _names(config: Config, deadline: float, leaf: bytes, host_name: str) -> None:
    lines = _ask(config, deadline, leaf, "-ext", "subjectAltName").splitlines()[1:]
    names = {entry.strip().translate(_ASCII_LOWER) for line in lines for entry in line.split(",")}
    if names != {f"DNS:{host_name}".translate(_ASCII_LOWER)}:
        raise BrokerError(Reason.CERTIFICATE_NAMES_DIFFER_FROM_THE_HOST_NAME)


def _trusted_chain(config: Config, deadline: float, certificates: list[bytes], host_name: str) -> None:
    """Verify up to the trust store only; openssl fetches nothing, so the chain must be complete."""
    with _public_file(certificates[0]) as leaf, _public_file(b"".join(certificates[1:])) as others:
        arguments = [
            "verify", "-no-CApath", "-no-CAstore", "-CAfile", str(config.trust_store),
            "-purpose", "sslserver", "-auth_level", "2", "-verify_hostname", host_name,
        ]  # fmt: skip
        if len(certificates) > 1:
            arguments += ["-untrusted", f"/proc/self/fd/{others}"]
        verified = _openssl(config, deadline, (*arguments, f"/proc/self/fd/{leaf}"), files=(leaf, others))
    if verified is None:
        raise BrokerError(Reason.CERTIFICATE_CHAIN_IS_NOT_PUBLICLY_TRUSTED)


def check_pair(
    config: Config, pair: tuple[bytes, bytes], host_name: str, deadline: float,
    *, minimum_remaining: int = MIN_REMAINING_SECONDS,
) -> _Pair:  # fmt: skip
    """Every check a certificate passes before it is stored, whoever supplied it."""
    chain, key = pair
    certificates = _split(chain)
    _order(config, deadline, certificates)
    private, public = _private_key(config, deadline, key)
    _key_strength(config, deadline, public)
    leaf_key = _ask(config, deadline, certificates[0], "-pubkey").encode()
    if _openssl(config, deadline, ("pkey", "-pubin", "-outform", "DER"), leaf_key) != public:
        raise BrokerError(Reason.PRIVATE_KEY_DOES_NOT_MATCH_THE_CERTIFICATE)
    not_before, not_after = _validity(config, deadline, certificates[0], minimum_remaining)
    _names(config, deadline, certificates[0], host_name)
    _trusted_chain(config, deadline, certificates, host_name)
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
        self._usable = True
        # A refusal of the manual pair that may not have reached the disk, which can be the fault itself.
        self._fault: dict[str, Any] | None = None

    def prepare(self) -> None:
        """Create the roots and remove what an interrupted publication left; damage here stops nothing else."""
        try:
            make_dir(self._root, 0o755)
            make_dir(self._versions, 0o755)
            (self._root / ".current.tmp").unlink(missing_ok=True)
            current = self._current()
            for path in self._versions.iterdir():
                self._clean(path, current)
            fsync_dir(self._root)
            self._usable = True
        except (OSError, ValueError, UnsafePathError) as error:
            self._usable = False
            log.warning("event=certificate_store_unusable type=%s", type(error).__name__)
        # Only a missing directory is created; refresh_manual judges an existing one.
        if self._usable and not os.path.lexists(self._manual):
            try:
                make_dir(self._manual, 0o700)
            except (OSError, UnsafePathError) as error:
                log.warning("event=manual_directory_not_created type=%s", type(error).__name__)

    def _clean(self, path: Path, current: int) -> None:
        number = path.name.removeprefix(".tmp-")
        if not number.isdigit() or not stat.S_ISDIR(path.lstat().st_mode):
            log.warning("event=certificate_store_stray_entry")
        # Anything temporary or above the active version was never activated.
        elif path.name != number or int(number) > current:
            shutil.rmtree(path)

    def require_usable(self) -> None:
        if not self._usable:
            raise BrokerError(Reason.CERTIFICATE_STORE_IS_UNUSABLE, status=Status.FAILED, retry="same_key")

    def _current(self) -> int:
        try:
            return int((self._root / "current").readlink().name)
        except FileNotFoundError:
            return 0

    def _active(self) -> int:
        return self._current() if self._usable else 0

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
        version = self._active()
        record = self._record(version)
        if (
            record is None
            or (record["revision"], record["host_name"]) != (target.revision, target.host_name)
            or record["not_after"] <= time.time()
        ):
            return None
        return version, record

    def observe_consumers(self, version: int) -> bool:
        """TLS consumer reload and adoption of version are not implemented here."""
        del version
        return False

    def runtime_paths(self, target: Target) -> dict[str, dict[str, str]] | None:
        """Current, trusted TLS files for both engines; publication is not native adoption."""
        try:
            directory = open_trusted_dir(self._root, "versions", os.geteuid())
            os.close(directory)
            link = (self._root / "current").readlink()
            if len(link.parts) != _LINK_PARTS or link.parts[0] != "versions" or not link.parts[1].isdigit():
                return None
            current = self.published(target)
            if current is None or link != Path("versions") / str(current[0]):
                return None
            directory = open_trusted_dir(self._root, str(link), os.geteuid())
            try:
                record = strictjson.loads(read_file(directory, _RECORD, os.geteuid(), _MAX_RECORD))
                if not _record(record) or record != current[1] or record["not_before"] > time.time():
                    raise UnsafePathError
            finally:
                os.close(directory)
            pairs, paths = [], {}
            for consumer, name in CONSUMERS.items():
                relative = str(link / name)
                directory = open_trusted_dir(self._root, relative, os.geteuid())
                try:
                    info = os.fstat(directory)
                    gid = self._config.tls_gids[consumer]
                    if stat.S_IMODE(info.st_mode) != _CONSUMER_MODE or gid not in (-1, info.st_gid):
                        return None
                    pair = []
                    for filename, limit in ((CHAIN, MAX_CHAIN), (KEY, MAX_KEY)):
                        info = os.stat(filename, dir_fd=directory, follow_symlinks=False)
                        if stat.S_IMODE(info.st_mode) != _TLS_FILE_MODE or gid not in (-1, info.st_gid):
                            return None
                        pair.append(read_file(directory, filename, os.geteuid(), limit))
                    pairs.append(pair)
                    paths[consumer] = {
                        filename: str(self._root / "current" / name / filename) for filename in (CHAIN, KEY)
                    }
                finally:
                    os.close(directory)
            verified = check_pair(
                self._config, tuple(pairs[0]), target.host_name, time.monotonic() + 3, minimum_remaining=0
            )
            dates = verified.not_before, verified.not_after
            sound = pairs[0] == pairs[1] and all(pairs[0]) and dates == (record["not_before"], record["not_after"])
        except BrokerError, OSError, UnsafePathError, ValueError, TypeError:
            return None
        else:
            return paths if sound else None

    def _result(self, version: int, record: dict[str, Any]) -> dict[str, Any]:
        return {
            "revision": record["revision"],
            "version": version,
            "state": "published",
            "observed": self.observe_consumers(version),
        }

    def publish(self, uid: int, params: dict[str, Any], target: Target, deadline: float) -> dict[str, Any]:
        """Publish the caller's staged pair."""
        self.require_usable()
        if set(params["targets"]) != set(CONSUMERS):
            raise BrokerError(Reason.CERTIFICATE_TARGETS_ARE_NOT_THE_MAIL_CONSUMERS)
        chain, key = self._staged(uid, params["certificate"])
        pair = check_pair(self._config, (chain, key), target.host_name, deadline)
        current = self.published(target)
        # Without this a replayed request could bring back an older certificate once its record is evicted.
        if current is not None and pair.content != current[1]["content"] and pair.not_before < current[1]["not_before"]:
            raise BrokerError(Reason.CERTIFICATE_IS_OLDER_THAN_THE_PUBLISHED_ONE)
        return self._store(pair, target, params["certificate"]["digest"], deadline)

    def recover_publish(self, params: dict[str, Any], target: Target | None) -> dict[str, Any] | None:
        self.require_usable()
        current = self.published(target) if target else None
        if current is None or current[1]["artifact"] != params["certificate"]["digest"]:
            return None
        fsync_dir(self._versions)
        fsync_dir(self._root)
        return self._result(*current)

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
        except (FileNotFoundError, NotADirectoryError, UnsafePathError) as exc:
            raise BrokerError(Reason.STAGED_ARTIFACT_IS_MISSING_OR_UNSAFE) from exc
        except OSError as exc:
            if exc.errno not in _UNSAFE_ENTRY:
                raise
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
            return read_descriptor(descriptor, os.geteuid(), limit)
        finally:
            os.close(descriptor)

    def refresh_manual(self, target: Target, deadline: float) -> None:
        """Publish the operator's pair if it differs from the active one; a refused pair changes nothing."""
        if not self._usable:
            return
        deadline = min(deadline, time.monotonic() + REFRESH_SECONDS)
        try:
            directory = open_trusted_dir(self._root, _MANUAL, os.geteuid())
            try:
                chain = self._operator_file(directory, CHAIN, MAX_CHAIN)
                key = self._operator_file(directory, KEY, MAX_KEY)
            finally:
                os.close(directory)
        except FileNotFoundError:
            return
        except NotADirectoryError, UnsafePathError:
            self._manual_refused(target, "invalid_pair", "operator files are unsafe")
            return
        except OSError as error:
            unsafe = error.errno in _UNSAFE_ENTRY
            self._manual_refused(target, "invalid_pair" if unsafe else "internal_error", "operator files")
            return
        content = _digest(base64.b64encode(chain) + b"\0" + base64.b64encode(key))
        current = self.published(target)
        if current is None or current[1]["content"] != content:
            try:
                pair = check_pair(self._config, (chain, key), target.host_name, deadline)
                self._store(pair, target, None, deadline)
            except BrokerError as error:
                temporary = error.code in _TEMPORARY
                self._manual_refused(target, "internal_error" if temporary else "invalid_pair", error.message)
                return
            except (OSError, UnsafePathError) as error:
                self._manual_refused(target, "internal_error", type(error).__name__)
                return
            log.info("event=manual_certificate_published revision=%d", target.revision)
        self._clear_refusal()

    def _manual_refused(self, target: Target, error: str, why: str) -> None:
        record = {"revision": target.revision, "state": "failed", "error": error, "version": self._active()}
        self._fault = record
        try:
            if self._read_report() != record:
                write_atomic(self._report_path, json.dumps(record).encode())
        except OSError:
            log.warning("event=certificate_report_not_stored")
        if why != self._logged:
            self._logged = why
            log.warning("event=manual_certificate_refused reason=%r", why)

    def _clear_refusal(self) -> None:
        """In manual mode only the broker writes reports, so a sound active pair leaves none."""
        self._fault = self._logged = None
        try:
            self._report_path.unlink()
        except FileNotFoundError:
            return
        fsync_dir(self._report_path.parent)

    def _store(self, pair: _Pair, target: Target, artifact: str | None, deadline: float) -> dict[str, Any]:
        current = self.published(target)
        if current is not None and current[1]["content"] == pair.content:
            return self._result(*current)
        # Past stray entries too, so that none can block the next version's name.
        taken = [int(path.name) for path in self._versions.iterdir() if path.name.isdigit()]
        version = max([self._current(), *taken]) + 1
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
            _check_deadline(deadline)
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
            (
                int(path.name)
                for path in self._versions.iterdir()
                if path.name.isdigit() and int(path.name) != active and stat.S_ISDIR(path.lstat().st_mode)
            ),
            reverse=True,
        )
        keep = set(older[:1])
        earlier = [n for n in older if (r := self._record(n)) is not None and r["revision"] < revision]
        keep.update(earlier[:1])
        for number in older:
            if number not in keep:
                shutil.rmtree(self._versions / str(number))

    def _read_report(self) -> dict[str, Any] | None:
        try:
            with self._report_path.open("rb") as stream:
                record = json.loads(stream.read(_MAX_RECORD))
        except OSError, ValueError, RecursionError:
            return None
        return record if _report(record) else None

    def report(self, params: dict[str, Any], target: Target) -> dict[str, Any]:
        """Record the worker's state for the current revision; the caller has compared the revision."""
        self.require_usable()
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
        self.require_usable()
        report = self._read_report()
        expected = params | {"version": self._current()}
        if report is None or any(report.get(key) != value for key, value in expected.items()):
            return None
        fsync_dir(self._report_path.parent)
        return {"revision": params["revision"], "state": params["state"]}

    def log_expiry(self, target: Target | None) -> None:
        if target is None:
            return
        try:
            record = self._record(self._active())
        except OSError, ValueError, UnsafePathError:
            log.warning("event=certificate_expiry_unavailable")
            return
        if record is None or record["host_name"] != target.host_name or record["revision"] != target.revision:
            return
        remaining = record["not_after"] - time.time()
        state = "expired" if remaining <= 0 else "expiring" if remaining < 30 * 86400 else "valid"
        previous = getattr(self, "_expiry_state", None)
        self._expiry_state = (target.revision, target.host_name, state)
        if self._expiry_state == previous or (previous is None and state == "valid"):
            return
        if state == "valid":
            log.info("event=certificate_expiry_cleared host=%s", target.host_name)
        else:
            log.warning("event=certificate_%s host=%s not_after=%d", state, target.host_name, record["not_after"])

    def observe(self, target: Target | None) -> dict[str, Any]:
        """The certificate fields of setup.observe; a publication supersedes an earlier report."""
        version = self._active()
        record = self._record(version)
        fields: dict[str, Any] = {
            "certificate_state": None,
            "certificate_error": None,
            "next_attempt_at": None,
            "certificate_not_after": None,
        }
        if record is not None:
            expiry = datetime.fromtimestamp(record["not_after"], UTC)
            fields["certificate_not_after"] = expiry.strftime("%Y-%m-%dT%H:%M:%SZ")
        if target is None:
            return fields
        if not self._usable:
            return fields | {"certificate_state": "failed", "certificate_error": "internal_error"}
        published = self.published(target)
        report = self._fault or self._read_report()
        if report is not None and report["revision"] == target.revision and report["version"] == version:
            fields["certificate_state"] = report["state"]
            fields["certificate_error"] = report.get("error")
            fields["next_attempt_at"] = report.get("next_attempt_at")
        if published is not None:
            if fields["certificate_state"] is None:
                fields["certificate_state"] = "published"
        elif record is not None and record["revision"] == target.revision and record["not_after"] <= time.time():
            fields["certificate_state"], fields["certificate_error"] = "failed", "expired"
        elif fields["certificate_state"] == "published":
            fields["certificate_state"] = None
        return fields
