#!/usr/bin/env python3
#
# app/manager/auth_store.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Administrator, session and throttling persistence on the manager database."""

import contextlib
import hashlib
import os
import re
import secrets
import sqlite3
import stat
import uuid
from dataclasses import dataclass, replace
from http import HTTPStatus
from pathlib import Path

from gillbates_sqlite_toolkit import keyed_digest, verify_keyed_digest

from . import audit
from .access import (
    ABSOLUTE_SECONDS,
    COMMAND_LINE,
    IDLE_SECONDS,
    SYSTEM,
    Actor,
    Role,
    session_grant,
    session_seconds,
)
from .store import ManagementStore

KEY_FILE = "session-key"
STAGED_KEY_FILE = f".{KEY_FILE}.next"
# Survives a deleted database file, so a consumed claim cannot create an administrator again.
CREATED_MARKER = "administrator-created"
# What _create_file leaves of a key when killed: its two targets plus 16 hex digits, nothing else.
_KEY_TEMPORARY = re.compile(rf"\.({re.escape(KEY_FILE)}|{re.escape(STAGED_KEY_FILE)})\.[0-9a-f]{{16}}")
KEY_BYTES = 32
KEY_MODE = 0o600
KEY_ID = "session-key-id"

TOUCH_SECONDS = 60
MAX_SESSIONS = 10
MAX_BUCKETS = 4096
FULL_TABLE_RETRY_SECONDS = 60
MAX_WINDOW_SECONDS = 3600
# A stored time further ahead than this means the clock stepped back.
CLOCK_SKEW_SECONDS = 60
MAX_BACKOFF_SECONDS = 300
MAX_ALERT_DELAY_SECONDS = 5


_INSERT_ADMIN = "INSERT INTO admins(id, name, password_hash, created_at) VALUES (?, ?, ?, ?)"


class AuthClosedError(RuntimeError):
    """The session key is missing, unsafe or not the one this database was used with."""


class RecoveryIncompleteError(AuthClosedError):
    """Recovery is committed, so the new password applies, but a later step failed."""


@dataclass(frozen=True)
class Admin:
    admin_id: str
    name: str
    password_hash: str
    enabled: bool = True


@dataclass(frozen=True)
class Session:
    session_id: str
    admin_id: str
    name: str
    csrf_token: str
    expires_at: int
    role: str
    all_tenants: bool
    must_change_password: bool


@dataclass(frozen=True)
class Limit:
    bucket: str
    failures: int
    window_seconds: int
    blocking: bool


@dataclass(frozen=True)
class Admission:
    retry_after: int = 0
    delay: int = 0
    alert: bool = False


def _session_purpose(admin_id: str) -> str:
    return f"jfm.session.v1:{admin_id}"


def _fsync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _create_file(path: Path, content: bytes) -> None:
    """Publish a complete private file without ever replacing an existing one."""
    temporary = path.with_name(f".{path.name}.{secrets.token_hex(8)}")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, KEY_MODE)
    try:
        try:
            os.fchmod(descriptor, KEY_MODE)
            remaining = memoryview(content)
            while remaining:
                remaining = remaining[os.write(descriptor, remaining) :]
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        with contextlib.suppress(FileExistsError):
            os.link(temporary, path)
    finally:
        temporary.unlink()
    _fsync_directory(path.parent)


def _read_key(path: Path) -> bytes:
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != KEY_MODE:
                raise AuthClosedError
            key = os.read(descriptor, KEY_BYTES + 1)
        finally:
            os.close(descriptor)
    except OSError as error:
        raise AuthClosedError from error
    if len(key) != KEY_BYTES:
        raise AuthClosedError
    return key


def _key_id(key: bytes) -> str:
    return "s-" + hashlib.sha256(key).hexdigest()[:16]


def _record_address(connection: sqlite3.Connection, public_url: str | None) -> None:
    """The claim's address, in the transaction that creates the owner; a stored one is kept."""
    if public_url:
        connection.execute(
            """INSERT INTO settings(id, revision, public_url) VALUES (1, 0, ?)
               ON CONFLICT(id) DO UPDATE SET public_url = COALESCE(settings.public_url, excluded.public_url)""",
            (public_url,),
        )


class AuthStore:
    """All methods are blocking; callers run them off the event loop."""

    def __init__(self, store: ManagementStore, directory: Path):
        self.store = store
        self.directory = directory

    def _key(self, connection: sqlite3.Connection) -> bytes:
        """Read per use, so an operator rotation reaches a running manager."""
        path = self.directory / KEY_FILE
        row = connection.execute("SELECT value FROM auth_state WHERE name = ?", (KEY_ID,)).fetchone()
        if row is None:
            if not path.exists():
                _create_file(path, secrets.token_bytes(KEY_BYTES))
            key = _read_key(path)
            connection.execute("INSERT INTO auth_state VALUES (?, ?)", (KEY_ID, _key_id(key)))
            return key
        return self._committed_key(row[0])

    def _committed_key(self, key_id: str) -> bytes:
        """The key the database names; a rotation that stopped after its commit is completed here.

        Callers hold the write lock.
        """
        path = self.directory / KEY_FILE
        with contextlib.suppress(AuthClosedError):
            key = _read_key(path)
            if _key_id(key) == key_id:
                return key
        staged = self.directory / STAGED_KEY_FILE
        key = _read_key(staged)
        if _key_id(key) != key_id:
            raise AuthClosedError
        staged.replace(path)
        _fsync_directory(self.directory)
        return key

    def require_key(self) -> None:
        with self.store.transaction() as connection:
            self._key(connection)

    def name_digest(self, name: str) -> str:
        with self.store.transaction() as connection:
            return keyed_digest(self._key(connection), "jfm.throttle.v1", name)

    def has_admin(self) -> bool:
        with self.store.transaction() as connection:
            return connection.execute("SELECT 1 FROM admins LIMIT 1").fetchone() is not None

    def owner_was_created(self) -> bool:
        return self.ensure_marker() or (self.directory / CREATED_MARKER).exists()

    def ensure_marker(self) -> bool:
        """Repair a marker lost to a crash after the administrator commit; True if an administrator exists."""
        exists = self.has_admin()
        if exists and not (self.directory / CREATED_MARKER).exists():
            _create_file(self.directory / CREATED_MARKER, b"")
        return exists

    def admin(self, name: str) -> Admin | None:
        with self.store.transaction() as connection:
            row = connection.execute(
                "SELECT id, name, password_hash, enabled FROM admins WHERE name = ?", (name,)
            ).fetchone()
        return Admin(*row[:3], enabled=bool(row[3])) if row else None

    def record_sign_in_failure(self, kind: str, name: str, status: int, actor: Actor) -> None:
        with self.store.transaction() as connection:
            # A mistyped name may be a password, so only an existing one is kept.
            known = connection.execute("SELECT id FROM admins WHERE name = ?", (name,)).fetchone()
            actor = replace(actor, name=name if known else "", user_id=known[0] if known else None)
            result = "failed" if status >= HTTPStatus.INTERNAL_SERVER_ERROR else "refused"
            audit.record(connection, actor, audit.Entry(kind, result=result, pool="sign_in"))

    def create_first_admin(
        self, name: str, password_hash: str, *, now: int, public_url: str | None = None, actor: Actor = SYSTEM
    ) -> bool:
        with self.store.transaction() as connection:
            if connection.execute("SELECT 1 FROM admins LIMIT 1").fetchone():
                return False
            connection.execute(_INSERT_ADMIN, (uuid.uuid4().hex, name, password_hash, now))
            _record_address(connection, public_url)
            owner = connection.execute("SELECT id FROM admins WHERE name = ?", (name,)).fetchone()[0]
            audit.record(connection, replace(actor, name=name, user_id=owner), audit.Entry("auth.claim", name))
        _create_file(self.directory / CREATED_MARKER, b"")
        return True

    def recover(
        self, name: str, password_hash: str, *, now: int, public_url: str | None = None, actor: Actor = COMMAND_LINE
    ) -> list[str]:
        """Set the credential, rotate the session key, revoke everything; return the other administrators."""
        key = secrets.token_bytes(KEY_BYTES)
        staged = self.directory / STAGED_KEY_FILE
        with self.store.transaction() as connection:
            # Completes an earlier rotation first, whose staged key is overwritten next.
            with contextlib.suppress(AuthClosedError):
                self._key(connection)
            # Key files are only written under this lock, so none of these is in use.
            for leftover in self.directory.iterdir():
                if _KEY_TEMPORARY.fullmatch(leftover.name):
                    leftover.unlink()
            # The current key stays in place until the database names the new one.
            staged.unlink(missing_ok=True)
            _create_file(staged, key)
            connection.execute("DELETE FROM sessions")
            connection.execute("DELETE FROM throttle")
            connection.execute("INSERT OR REPLACE INTO auth_state VALUES (?, ?)", (KEY_ID, _key_id(key)))
            # The recovered account is always an enabled administrator of the whole installation.
            changed = connection.execute(
                """UPDATE admins SET password_hash = ?, role = ?, all_tenants = 1, enabled = 1,
                       must_change_password = 0, revision = revision + 1 WHERE name = ?""",
                (password_hash, Role.ADMINISTRATOR, name),
            ).rowcount
            if not changed:
                connection.execute(_INSERT_ADMIN, (uuid.uuid4().hex, name, password_hash, now))
            connection.execute(
                "DELETE FROM admin_tenants WHERE admin_id = (SELECT id FROM admins WHERE name = ?)", (name,)
            )
            _record_address(connection, public_url)
            audit.record(connection, actor, audit.Entry("auth.recover", name))
            others = [
                row[0]
                for row in connection.execute(
                    "SELECT name FROM admins WHERE name <> ? AND role = ? AND enabled = 1 ORDER BY name",
                    (name, Role.ADMINISTRATOR),
                )
            ]
        try:
            self.require_key()
            _create_file(self.directory / CREATED_MARKER, b"")
        except (OSError, sqlite3.Error, AuthClosedError) as error:
            raise RecoveryIncompleteError from error
        return others

    def _insert_session(self, connection: sqlite3.Connection, admin_id: str, now: int) -> tuple[str, str, int]:
        key = self._key(connection)
        connection.execute(
            "DELETE FROM sessions WHERE revoked_at IS NOT NULL OR expires_at <= ? OR last_seen <= ?",
            (now, now - IDLE_SECONDS),
        )
        connection.execute(
            """DELETE FROM sessions WHERE id IN (
                   SELECT id FROM sessions WHERE admin_id = ? ORDER BY last_seen DESC, rowid DESC
                   LIMIT -1 OFFSET ?)""",
            (admin_id, MAX_SESSIONS - 1),
        )
        chosen = connection.execute("SELECT session_days FROM settings").fetchone()
        lifetime = session_seconds(chosen[0] if chosen else None)
        session_id = secrets.token_urlsafe(16)
        secret = secrets.token_urlsafe(KEY_BYTES)
        connection.execute(
            "INSERT INTO sessions VALUES (?, ?, ?, ?, ?, ?, ?, NULL)",
            (
                session_id,
                admin_id,
                keyed_digest(key, _session_purpose(admin_id), secret),
                _key_id(key),
                now,
                now,
                now + lifetime,
            ),
        )
        token = f"{session_id}.{secret}"
        return token, keyed_digest(key, "jfm.csrf.v1", token), lifetime

    def create_session(
        self, admin: Admin, *, now: int, replaces: str | None = None, actor: Actor = SYSTEM
    ) -> tuple[str, str, int] | None:
        """Return token, CSRF token and lifetime in seconds, or None if the account was changed or disabled since it was verified."""
        with self.store.transaction() as connection:
            row = connection.execute(
                "SELECT password_hash FROM admins WHERE id = ? AND enabled = 1", (admin.admin_id,)
            ).fetchone()
            if row is None or row[0] != admin.password_hash:
                return None
            if replaces:
                self._revoke_presented(connection, replaces, now)
            signed_in = replace(actor, name=admin.name, user_id=admin.admin_id)
            audit.record(connection, signed_in, audit.Entry("auth.login", pool="session"))
            return self._insert_session(connection, admin.admin_id, now)

    def _revoke_presented(self, connection: sqlite3.Connection, token: str, now: int) -> None:
        """Revoke the session of a cookie only if it proves that session's secret."""
        session_id, _, secret = token.partition(".")
        row = connection.execute("SELECT admin_id, verifier FROM sessions WHERE id = ?", (session_id,)).fetchone()
        if (
            row
            and token.isascii()
            and verify_keyed_digest(self._key(connection), _session_purpose(row[0]), secret, row[1])
        ):
            connection.execute("UPDATE sessions SET revoked_at = ? WHERE id = ?", (now, session_id))

    def change_password(
        self, admin: Admin, password_hash: str, *, now: int, actor: Actor = SYSTEM
    ) -> tuple[str, str, int] | None:
        with self.store.transaction() as connection:
            # The session may have ended while the password was hashed.
            if not actor.system:
                session_grant(connection, actor)
            changed = connection.execute(
                """UPDATE admins SET password_hash = ?, must_change_password = 0, revision = revision + 1
                   WHERE id = ? AND password_hash = ? AND enabled = 1""",
                (password_hash, admin.admin_id, admin.password_hash),
            ).rowcount
            if not changed:
                return None
            connection.execute("UPDATE sessions SET revoked_at = ? WHERE admin_id = ?", (now, admin.admin_id))
            audit.record(connection, actor, audit.Entry("auth.password", admin.name, pool="session"))
            return self._insert_session(connection, admin.admin_id, now)

    def authenticate(self, token: str, *, now: int) -> Session | None:
        session_id, separator, secret = token.partition(".")
        if not separator or not token.isascii():
            return None
        with self.store.transaction() as connection:
            row = connection.execute(
                """SELECT s.admin_id, a.name, s.verifier, s.key_id, s.created_at, s.last_seen, s.expires_at,
                          a.role, a.all_tenants, a.must_change_password
                   FROM sessions s JOIN admins a ON a.id = s.admin_id
                   WHERE s.id = ? AND s.revoked_at IS NULL AND a.enabled = 1""",
                (session_id,),
            ).fetchone()
            if row is None:
                return None
            admin_id, name, verifier, key_id, created_at, last_seen, expires_at, *grant = row
            key = self._key(connection)
            if (
                key_id != _key_id(key)
                or not verify_keyed_digest(key, _session_purpose(admin_id), secret, verifier)
                or now >= expires_at
                or max(created_at, last_seen) > now + CLOCK_SKEW_SECONDS
                or now - last_seen >= IDLE_SECONDS
            ):
                return None
            if now - last_seen >= TOUCH_SECONDS:
                connection.execute("UPDATE sessions SET last_seen = ? WHERE id = ?", (now, session_id))
            role, all_tenants, must_change = grant
            csrf = keyed_digest(key, "jfm.csrf.v1", token)
            return Session(session_id, admin_id, name, csrf, expires_at, role, bool(all_tenants), bool(must_change))

    def csrf_matches(self, token: str, presented: str) -> bool:
        if not presented.isascii():
            return False
        with self.store.transaction() as connection:
            return verify_keyed_digest(self._key(connection), "jfm.csrf.v1", token, presented)

    def revoke(self, session_id: str, *, now: int, actor: Actor = SYSTEM) -> None:
        with self.store.transaction() as connection:
            connection.execute("UPDATE sessions SET revoked_at = ? WHERE id = ?", (now, session_id))
            audit.record(connection, actor, audit.Entry("auth.logout", pool="session"))

    def admit(self, limits: list[Limit], *, now: int) -> Admission:
        """Count the attempt before it is verified, so parallel guesses cannot pass one limit."""
        with self.store.transaction() as connection:
            connection.execute(
                "DELETE FROM throttle WHERE window_started <= ? OR max(window_started, last_failure) > ?",
                (now - MAX_WINDOW_SECONDS, now + CLOCK_SKEW_SECONDS),
            )
            counts = []
            retry_after = 0
            for limit in limits:
                row = connection.execute(
                    "SELECT failures, window_started, last_failure FROM throttle WHERE bucket = ?", (limit.bucket,)
                ).fetchone()
                if row is None or now - row[1] >= limit.window_seconds:
                    row = (0, now, now)
                counts.append(row)
                if limit.blocking and row[0] >= limit.failures:
                    wait = min(2 ** min(row[0] - limit.failures + 1, 16), MAX_BACKOFF_SECONDS)
                    retry_after = max(retry_after, row[2] + wait - now)
            if retry_after > 0:
                return Admission(retry_after=retry_after)
            if not self._make_room(connection, [limit.bucket for limit in limits], now):
                return Admission(retry_after=FULL_TABLE_RETRY_SECONDS)
            delay = 0
            alert = False
            for limit, (failures, started, _) in zip(limits, counts, strict=True):
                if not limit.blocking and failures >= limit.failures:
                    delay = max(delay, min(failures - limit.failures + 1, MAX_ALERT_DELAY_SECONDS))
                    alert = alert or failures == limit.failures
                held_until = started + limit.window_seconds if failures + 1 >= limit.failures else 0
                connection.execute(
                    "INSERT OR REPLACE INTO throttle VALUES (?, ?, ?, ?, ?)",
                    (limit.bucket, failures + 1, started, now, held_until),
                )
            return Admission(delay=delay, alert=alert)

    def _make_room(self, connection: sqlite3.Connection, buckets: list[str], now: int) -> bool:
        """Evict the least recently used idle counters; a counter at its limit is never dropped."""
        stored = dict(connection.execute("SELECT bucket, held_until FROM throttle").fetchall())
        excess = len(stored) + len(set(buckets) - stored.keys()) - MAX_BUCKETS
        if excess <= 0:
            return True
        idle = connection.execute(
            "SELECT bucket FROM throttle WHERE held_until <= ? ORDER BY last_failure, rowid", (now,)
        )
        victims = [(row[0],) for row in idle if row[0] not in buckets][:excess]
        connection.executemany("DELETE FROM throttle WHERE bucket = ?", victims)
        return len(victims) == excess

    def forgive(self, limits: list[Limit], *, clear: str | None = None) -> None:
        """Take back an admitted attempt that was no failure; `clear` resets that bucket."""
        with self.store.transaction() as connection:
            for limit in limits:
                connection.execute(
                    """UPDATE throttle SET failures = max(failures - 1, 0),
                           held_until = CASE WHEN failures - 1 < ? THEN 0 ELSE held_until END
                       WHERE bucket = ?""",
                    (limit.failures, limit.bucket),
                )
            if clear:
                connection.execute("DELETE FROM throttle WHERE bucket = ?", (clear,))
