#!/usr/bin/env python3
#
# app/quarantine/store.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

import hashlib
import json
import os
import secrets
import sqlite3
import threading
import time
import weakref
from contextlib import contextmanager
from pathlib import Path

from .access import CallerPolicy
from .content import Content
from .database import Database
from .disposals import MAX_MARKER, Disposals, marker_bytes
from .files import FLAGS, Files, check_file
from .models import (
    CHUNK,
    MAX_RECIPIENTS,
    BatchResult,
    Code,
    Disposition,
    Ingest,
    Limits,
    QueueIdentity,
    State,
    StoreError,
    identifier,
)
from .release_models import ClaimRequest, ObjectRef, Query, ReleaseClaim, ReleaseReceipt, ReleaseRequest
from .releases import Releases
from .restore import Restores
from .terminal_models import DispositionRequest, ExpiryRequest, TerminalPolicy

MAX_MANIFEST = 32768
_ADMISSION_LOCK = threading.Lock()
_ADMISSIONS = weakref.WeakValueDictionary()


class Admission:
    def __init__(self, readers: int):
        self.mutex = threading.Lock()
        self.lock = threading.Lock()
        self.contents: set[Content] = set()
        self.writers = 0
        self.readers = readers


def admission(identity: tuple[int, int], readers: int) -> Admission:
    key = (os.getpid(), *identity)
    with _ADMISSION_LOCK:
        shared = _ADMISSIONS.get(key)
        if shared is None:
            shared = Admission(readers)
            _ADMISSIONS[key] = shared
        elif shared.readers != readers:
            raise StoreError(Code.CONFLICT)
        return shared


def write_all(descriptor: int, data: bytes) -> None:
    remaining = memoryview(data)
    while remaining:
        written = os.write(descriptor, remaining)
        if written <= 0:
            raise StoreError(Code.UNAVAILABLE)
        remaining = remaining[written:]


class Store:
    """Durable recipient holds and typed internal lifecycle calls, without mail transport."""

    def __init__(
        self,
        root: Path,
        limits: Limits,
        callers: CallerPolicy,
        terminal_policy: TerminalPolicy | None = None,
        *,
        restore_mode=False,
    ):
        if type(restore_mode) is not bool:
            raise StoreError(Code.INVALID)
        self.limits = limits
        self.callers = callers
        self.files = Files(root)
        self.database = Database(self.files, limits)
        self.restores = Restores(self, self._exclusive, self._verify, self._check_accounting)
        self.restore_enabled = restore_mode
        self._restore_pending = restore_mode
        self._restore_lock = None
        self._restore_report = None
        self.releases = Releases(self, self._exclusive, self._check_accounting, self._verify)
        if terminal_policy is not None and not isinstance(terminal_policy, TerminalPolicy):
            self.files.close()
            raise StoreError(Code.INVALID)
        self.disposals = Disposals(self, terminal_policy or TerminalPolicy(), self._exclusive, self._verify)
        try:
            self.files.configure_admission(limits.readers, limits.lock_seconds)
            self._admission = admission(self.files.lock_identity, limits.readers)
        except BaseException:
            if self._restore_lock is not None:
                os.close(self._restore_lock)
                self._restore_lock = None
            self.files.close()
            raise
        self._mutex = self._admission.mutex
        self._registry_lock = self._admission.lock
        self._contents: set[Content] = set()
        self._closed = False
        self._io_closed = False
        try:
            with self._exclusive(restore=True):
                if restore_mode:
                    with self.database.opened(read_only=True) as connection:
                        self.database.integrity(connection)
                else:
                    self.database.initialize(secrets.token_hex(16))
                    with self.database.opened(read_only=True) as connection:
                        restored = connection.execute("SELECT report FROM restore_runs").fetchone()
                    if restored and self.restores.report(restored[0]).anomalies:
                        self._restore_pending = True
                    else:
                        self._reconcile()
        except BaseException:
            if self._restore_lock is not None:
                os.close(self._restore_lock)
                self._restore_lock = None
            self.files.close()
            raise

    @contextmanager
    def _exclusive(self, *, restore=False):
        with self._registry_lock:
            if self._closed:
                raise StoreError(Code.UNAVAILABLE)
            if self._restore_pending and not restore:
                raise StoreError(Code.RECOVERY)
            self._admission.writers += 1
        try:
            if not self._mutex.acquire(timeout=self.limits.lock_seconds):
                raise StoreError(Code.BUSY)
            try:
                lock = self._restore_lock or self.files.lock(shared=False, seconds=self.limits.lock_seconds)
                if self._restore_pending:
                    self._restore_lock = lock
                try:
                    yield
                finally:
                    if self._restore_pending:
                        self._restore_lock = lock
                    if self._restore_lock != lock:
                        os.close(lock)
            finally:
                self._mutex.release()
        finally:
            with self._registry_lock:
                self._admission.writers -= 1

    def _result(self, connection, object_id: str, recipients: tuple[str, ...]) -> BatchResult:
        members = []
        for recipient in recipients:
            row = connection.execute(
                "SELECT state FROM holds WHERE object_id=? AND recipient=?", (object_id, recipient)
            ).fetchone()
            if row is None:
                raise StoreError(Code.RECOVERY)
            members.append(Disposition(recipient, State(row[0])))
        return BatchResult(object_id, tuple(members))

    def _reserve(self, connection, command: Ingest) -> tuple[str, str, bool]:
        self._check_accounting(connection)
        key = (command.tenant, command.queue.producer, command.queue.epoch, command.queue.queue_id)
        row = connection.execute(
            "SELECT id,length,digest,phase FROM objects WHERE tenant=? AND producer=? AND epoch=? AND queue_id=?", key
        ).fetchone()
        if row and (row[1], row[2]) != (command.length, command.digest):
            raise StoreError(Code.CONFLICT)
        if row and row[3] in ("preparing", "error"):
            raise StoreError(Code.RECOVERY)
        object_id = row[0] if row else secrets.token_hex(16)
        existing = dict(connection.execute("SELECT recipient,state FROM holds WHERE object_id=?", (object_id,)))
        if "preparing" in existing.values():
            raise StoreError(Code.RECOVERY)
        novel = tuple(recipient for recipient in command.recipients if recipient not in existing)
        if novel and row and row[3] in ("deleting", "deleted"):
            raise StoreError(Code.CONFLICT)
        if novel and any(existing.get(recipient, "held") != "held" for recipient in command.recipients):
            raise StoreError(Code.CONFLICT)
        if not novel:
            return object_id, "", False
        recipients = tuple(sorted((*existing, *novel)))
        identity = connection.execute("SELECT identity FROM store_state WHERE id=1").fetchone()[0]
        prospective = marker_bytes(
            object_id,
            (identity, 2**63 - 1),
            (command.tenant, command.length, command.digest),
            [(recipient, "released") for recipient in recipients],
        )
        if len(recipients) > MAX_RECIPIENTS or len(prospective) > MAX_MARKER:
            raise StoreError(Code.LIMIT)
        self.database.capacity(connection, new_holds=len(novel), new_batches=1)
        totals = connection.execute("SELECT count(*),COALESCE(sum(charged),0) FROM objects").fetchone()
        tenant_used = connection.execute(
            "SELECT COALESCE(sum(charged),0) FROM objects WHERE tenant=?", (command.tenant,)
        ).fetchone()[0]
        total_holds = connection.execute("SELECT count(*) FROM holds").fetchone()[0]
        tenant_holds = connection.execute("SELECT count(*) FROM holds WHERE tenant=?", (command.tenant,)).fetchone()[0]
        charge = len(novel) * self.limits.lifecycle_bytes + (command.length + 16384 if row is None else 0)
        if (
            totals[0] + (row is None) > self.limits.objects
            or total_holds + len(novel) > self.limits.holds
            or tenant_holds + len(novel) > self.limits.tenant_holds
            or (totals[0] + (row is None)) * 5 + 8 > self.limits.inodes
            or totals[1] + charge + self.limits.metadata_bytes > self.limits.global_bytes * 95 // 100
            or tenant_used + charge > self.limits.tenant_bytes * 95 // 100
        ):
            raise StoreError(Code.LIMIT)
        batch_id = secrets.token_hex(16)
        members = json.dumps(sorted(command.recipients), separators=(",", ":"))
        high = connection.execute("SELECT clock FROM store_state WHERE id=1").fetchone()[0]
        now = max(int(time.time()), high)
        with self.database.transaction(connection):
            connection.execute("UPDATE store_state SET clock=? WHERE id=1", (now,))
            if row is None:
                connection.execute(
                    "INSERT INTO objects VALUES(?,?,?,?,?,?,?,?,?)",
                    (object_id, *key, command.length, command.digest, "preparing", charge),
                )
            else:
                connection.execute("UPDATE objects SET charged=charged+? WHERE id=?", (charge, object_id))
            for recipient in novel:
                connection.execute(
                    "INSERT INTO holds VALUES(?,?,?,?,?,NULL)",
                    (
                        command.tenant,
                        object_id,
                        recipient,
                        "preparing",
                        now + self.limits.retention_seconds,
                    ),
                )
            connection.execute("INSERT INTO ingest_batches VALUES(?,?,?,'preparing')", (batch_id, object_id, members))
            for recipient in command.recipients:
                connection.execute(
                    "INSERT INTO batch_members VALUES(?,?,?,?)",
                    (batch_id, object_id, recipient, int(recipient in novel)),
                )
        return object_id, batch_id, row is None

    def _check_accounting(self, connection) -> None:
        bad = connection.execute(
            """SELECT 1 FROM objects o WHERE charged < CASE WHEN phase='deleted' THEN 0 ELSE length END+16384+
            (SELECT count(*) FROM holds h WHERE h.object_id=o.id)*? LIMIT 1""",
            (self.limits.lifecycle_bytes,),
        ).fetchone()
        if bad:
            raise StoreError(Code.RECOVERY)

    def _publish(self, object_id: str, batch_id: str, command: Ingest, stream) -> None:
        directory = self.files.directory(self.files.objects, object_id, create=True)
        try:
            descriptor = os.open("original.part", os.O_WRONLY | os.O_CREAT | os.O_EXCL | FLAGS, 0o600, dir_fd=directory)
            try:
                digest = hashlib.sha256()
                length = 0
                while True:
                    requested = min(CHUNK, command.length - length + 1)
                    data = stream.read(requested)
                    if not isinstance(data, bytes):
                        raise StoreError(Code.INVALID)
                    if len(data) > requested:
                        raise StoreError(Code.INVALID)
                    if not data:
                        break
                    length += len(data)
                    if length > command.length:
                        raise StoreError(Code.INVALID)
                    digest.update(data)
                    write_all(descriptor, data)
                if length != command.length or digest.hexdigest() != command.digest:
                    raise StoreError(Code.INTEGRITY)
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
            with self.database.opened() as connection:
                identity = connection.execute("SELECT identity FROM store_state WHERE id=1").fetchone()[0]
            manifest = json.dumps(
                {
                    "version": 1,
                    "store": identity,
                    "object": object_id,
                    "batch": batch_id,
                    "tenant": command.tenant,
                    "length": command.length,
                    "digest": command.digest,
                    "queue": [command.queue.producer, command.queue.epoch, command.queue.queue_id],
                    "recipients": sorted(command.recipients),
                },
                separators=(",", ":"),
            ).encode()
            with self.files.leaf(directory, "manifest.json", create=True) as descriptor:
                write_all(descriptor, manifest)
                os.fsync(descriptor)
            if "original.eml" in self.files.names(directory, 3):
                raise StoreError(Code.INTEGRITY)
            os.rename("original.part", "original.eml", src_dir_fd=directory, dst_dir_fd=directory)
            os.fsync(directory)
            os.fsync(self.files.objects)
        finally:
            os.close(directory)

    def _verify(self, object_id: str, expected: tuple, identity: str) -> tuple[str, tuple[str, ...]]:
        identifier(object_id)
        validated = Ingest(expected[0], ("validation",), QueueIdentity(*expected[1:4]), expected[4], expected[5])
        if validated.length > self.limits.message_bytes:
            raise StoreError(Code.INTEGRITY)
        directory = self.files.directory(self.files.objects, object_id)
        try:
            if set(self.files.names(directory, 3)) != {"original.eml", "manifest.json"}:
                raise StoreError(Code.INTEGRITY)
            with self.files.leaf(directory, "manifest.json") as descriptor:
                if os.fstat(descriptor).st_size > MAX_MANIFEST:
                    raise StoreError(Code.INTEGRITY)
                metadata = json.loads(os.read(descriptor, 32769))
                if not isinstance(metadata, dict):
                    raise StoreError(Code.INTEGRITY)
                identifier(metadata.get("batch"))
                recipients = metadata.get("recipients")
                if (
                    not isinstance(recipients, list)
                    or not recipients
                    or len(recipients) > MAX_RECIPIENTS
                    or any(not isinstance(value, str) for value in recipients)
                ):
                    raise StoreError(Code.INTEGRITY)
                for value in recipients:
                    identifier(value)
                if recipients != sorted(set(recipients)):
                    raise StoreError(Code.INTEGRITY)
                if (
                    metadata.get("version"),
                    metadata.get("store"),
                    metadata.get("object"),
                    metadata.get("tenant"),
                    metadata.get("length"),
                    metadata.get("digest"),
                    metadata.get("queue"),
                ) != (1, identity, object_id, expected[0], expected[4], expected[5], list(expected[1:4])):
                    raise StoreError(Code.INTEGRITY)
            with self.files.leaf(directory, "original.eml") as descriptor:
                if os.fstat(descriptor).st_size != expected[4]:
                    raise StoreError(Code.INTEGRITY)
                digest = hashlib.sha256()
                size = 0
                while data := os.read(descriptor, CHUNK):
                    size += len(data)
                    if size > validated.length:
                        raise StoreError(Code.INTEGRITY)
                    digest.update(data)
                self._require_digest(size, digest.hexdigest(), validated.length, expected[5])
                os.fsync(descriptor)
            os.fsync(directory)
        finally:
            os.close(directory)
        return metadata["batch"], tuple(recipients)

    @staticmethod
    def _require_digest(size: int, digest: str, expected_size: int, expected_digest: str) -> None:
        if size != expected_size or digest != expected_digest:
            raise StoreError(Code.INTEGRITY)

    def _finish(self, connection, object_id: str, batch_id: str, publication=None) -> None:
        batch = connection.execute(
            "SELECT object_id,members,phase FROM ingest_batches WHERE id=?", (batch_id,)
        ).fetchone()
        if batch is None or batch[0] != object_id or batch[2] != "preparing":
            raise StoreError(Code.RECOVERY)
        requested = json.loads(batch[1])
        if (
            not isinstance(requested, list)
            or not requested
            or len(requested) > MAX_RECIPIENTS
            or any(not isinstance(value, str) for value in requested)
        ):
            raise StoreError(Code.RECOVERY)
        for recipient in requested:
            identifier(recipient)
        phase = connection.execute("SELECT phase FROM objects WHERE id=?", (object_id,)).fetchone()[0]
        initial = publication is not None and publication[0] == batch_id
        if (phase == "preparing" or initial) and publication != (batch_id, tuple(requested)):
            raise StoreError(Code.RECOVERY)
        membership = connection.execute(
            """SELECT m.recipient,m.novel,h.state,m.object_id FROM batch_members m
            JOIN holds h ON h.object_id=m.object_id AND h.recipient=m.recipient
            WHERE m.batch_id=? ORDER BY m.recipient LIMIT ?""",
            (batch_id, MAX_RECIPIENTS + 1),
        ).fetchall()
        if (
            requested != sorted(set(requested))
            or [member[0] for member in membership] != requested
            or any(
                member[3] != object_id or member[2] != ("preparing" if member[1] else "held") for member in membership
            )
        ):
            raise StoreError(Code.RECOVERY)
        owners = connection.execute(
            """SELECT h.recipient,count(m.batch_id),min(m.batch_id) FROM holds h
            LEFT JOIN batch_members m ON m.object_id=h.object_id AND m.recipient=h.recipient AND m.novel=1
            LEFT JOIN ingest_batches b ON b.id=m.batch_id
            WHERE h.object_id=? AND h.state='preparing' GROUP BY h.recipient
            HAVING count(m.batch_id)<>1 OR min(m.batch_id)<>? OR min(b.phase)<>'preparing'""",
            (object_id, batch_id),
        ).fetchone()
        if owners or (phase == "preparing" and any(not member[1] for member in membership)):
            raise StoreError(Code.RECOVERY)
        self.database.capacity(connection)
        with self.database.transaction(connection):
            connection.execute("UPDATE objects SET phase='ready' WHERE id=?", (object_id,))
            connection.execute(
                """UPDATE holds SET state='held' WHERE state='preparing' AND object_id=?
                AND recipient IN (SELECT recipient FROM batch_members WHERE batch_id=? AND novel=1)""",
                (object_id, batch_id),
            )
            connection.execute("UPDATE ingest_batches SET phase='completed' WHERE id=?", (batch_id,))

    def ingest(self, session: object, command: Ingest, stream) -> BatchResult:
        if not isinstance(command, Ingest) or command.length > self.limits.message_bytes:
            raise StoreError(Code.INVALID)
        for recipient in command.recipients:
            self.callers.require(session, "ingest", command.tenant, recipient)
        try:
            with self._exclusive():
                with self.database.opened() as connection:
                    object_id, batch_id, publish = self._reserve(connection, command)
                if publish:
                    self._publish(object_id, batch_id, command, stream)
                with self.database.opened() as connection:
                    row = connection.execute(
                        "SELECT tenant,producer,epoch,queue_id,length,digest FROM objects WHERE id=?", (object_id,)
                    ).fetchone()
                    identity = connection.execute("SELECT identity FROM store_state WHERE id=1").fetchone()[0]
                    result = self._result(connection, object_id, command.recipients)
                publication = self._verify(object_id, row, identity) if result.held or batch_id else None
                with self.database.opened() as connection:
                    if batch_id:
                        self._finish(connection, object_id, batch_id, publication)
                    return self._result(connection, object_id, command.recipients)
        except OSError, sqlite3.Error, ValueError:
            raise StoreError(Code.UNAVAILABLE) from None

    def _reconcile(self) -> tuple[str, ...]:
        anomalies = []
        allowed = {"objects", "store.lock", "metadata.sqlite", "metadata.sqlite-wal", "metadata.sqlite-shm"}
        if set(self.files.names(self.files.root, len(allowed))) - allowed:
            raise StoreError(Code.RECOVERY)
        with self.database.opened() as connection:
            self._check_accounting(connection)
            rows = connection.execute(
                "SELECT id,tenant,producer,epoch,queue_id,length,digest,phase FROM objects LIMIT ?",
                (self.limits.objects + 1,),
            ).fetchall()
            if len(rows) > self.limits.objects:
                raise StoreError(Code.LIMIT)
            identity = connection.execute("SELECT identity FROM store_state WHERE id=1").fetchone()[0]
        names = self.files.names(self.files.objects, self.limits.objects)
        if len(names) > self.limits.objects:
            raise StoreError(Code.LIMIT)
        known = {row[0] for row in rows}
        if set(names) - known:
            raise StoreError(Code.RECOVERY)
        for object_id, *values in rows:
            if values[6] in ("deleting", "deleted"):
                with self.database.opened() as connection:
                    self.disposals.resume(connection, object_id)
                continue
            try:
                publication = self._verify(object_id, tuple(values[:6]), identity)
            except OSError, StoreError, ValueError, AttributeError:
                anomalies.append(object_id)
                with self.database.opened() as connection:
                    self.database.capacity(connection)
                    with self.database.transaction(connection):
                        connection.execute("UPDATE objects SET phase='error' WHERE id=?", (object_id,))
                        connection.execute(
                            "UPDATE holds SET prior_state=state,state='error' WHERE object_id=? AND state<>'error'",
                            (object_id,),
                        )
                continue
            with self.database.opened() as connection:
                batches = connection.execute(
                    "SELECT id FROM ingest_batches WHERE object_id=? AND phase='preparing'", (object_id,)
                ).fetchall()
                for (batch_id,) in batches:
                    self._finish(connection, object_id, batch_id, publication)
        with self.database.opened() as connection:
            anomalies.extend(self.releases.reconcile_expired(connection))
        return tuple(anomalies)

    def reconcile(self, session: object) -> tuple[str, ...]:
        self.callers.require(session, "maintain")
        with self._exclusive():
            return self._reconcile()

    def _finished(self, content: Content) -> None:
        with self._registry_lock:
            self._contents.discard(content)
            self._admission.contents.discard(content)

    def open_original(self, session: object, tenant: str, object_id: str, recipient: str) -> Content:
        return self._open_content(session, tenant, object_id, recipient)

    def open_claimed_original(self, session: object, claim: ReleaseClaim) -> Content:
        if not isinstance(claim, ReleaseClaim):
            raise StoreError(Code.INVALID)
        return self._open_content(session, claim.ref.tenant, claim.ref.object_id, claim.ref.recipient, claim)

    def _open_content(self, session, tenant, object_id, recipient, claim=None) -> Content:
        for value in (tenant, object_id, recipient):
            identifier(value)
        action = "read" if claim is None else "release_claim"
        self.callers.require(session, action, tenant, recipient)
        if self._restore_pending:
            raise StoreError(Code.RECOVERY)
        with self._registry_lock:
            if self._closed or self._admission.writers or len(self._admission.contents) >= self._admission.readers:
                raise StoreError(Code.BUSY)
            lock = self.files.lock(shared=True, seconds=self.limits.lock_seconds)
            content = None
            descriptor = -1
            try:
                deadline = time.monotonic() + self.limits.read_seconds
                with self.database.opened(read_only=True) as connection:
                    state = "held"
                    if claim is not None:
                        row = self.releases.matched(connection, claim)
                        owner, _ = self.callers.scope(session, action, tenant)
                        sampled = time.monotonic()
                        now = max(time.time(), connection.execute("SELECT clock FROM store_state").fetchone()[0])
                        self._require_live_claim(row[12], claim, owner, now)
                        deadline = sampled + min(self.limits.read_seconds, claim.deadline - now)
                        state = "release_requested"
                    row = connection.execute(
                        """SELECT o.length,o.digest FROM objects o JOIN holds h ON o.id=h.object_id
                        WHERE o.id=? AND o.tenant=? AND h.recipient=? AND o.phase='ready' AND h.state=?""",
                        (object_id, tenant, recipient, state),
                    ).fetchone()
                self._require_object(row)
                directory = self.files.directory(self.files.objects, object_id)
                try:
                    descriptor = os.open("original.eml", os.O_RDONLY | FLAGS, dir_fd=directory)
                    check_file(descriptor)
                finally:
                    os.close(directory)
                content = Content(
                    descriptor,
                    lock,
                    deadline,
                    self._finished,
                    lambda: self.callers.require(session, action, tenant, recipient),
                )
                self._contents.add(content)
                self._admission.contents.add(content)
            except BaseException:
                if descriptor >= 0:
                    os.close(descriptor)
                os.close(lock)
                raise
        try:
            content.verify(*row)
        except BaseException:
            content.close()
            content.join()
            raise
        else:
            return content

    @staticmethod
    def _require_object(row) -> None:
        if row is None:
            raise StoreError(Code.DENIED)

    @staticmethod
    def _require_live_claim(outcome, claim, owner, now) -> None:
        if outcome != "live" or claim.owner != owner or claim.deadline <= now:
            raise StoreError(Code.DENIED)

    def get(self, session: object, ref: ObjectRef):
        return self.releases.get(session, ref)

    def list(self, session: object, query: Query):
        return self.releases.list(session, query)

    def request_release(self, session: object, command: ReleaseRequest):
        return self.releases.request(session, command)

    def claim_release(self, session: object, command: ClaimRequest):
        return self.releases.claim(session, command)

    def settle_release(self, session: object, command: ReleaseReceipt):
        return self.releases.settle(session, command)

    def refuse(self, session: object, command: DispositionRequest):
        return self.disposals.refuse(session, command)

    def delete(self, session: object, command: DispositionRequest):
        return self.disposals.refuse(session, command, delete=True)

    def expire(self, session: object, command: ExpiryRequest):
        return self.disposals.expire(session, command)

    def dispose(self, session: object, ref: ObjectRef):
        return self.disposals.dispose(session, ref)

    def validate_restore(self, session, command):
        return self.restores.validate(session, command)

    def finish_restore(self, report):
        self._restore_report = report
        if not report.anomalies:
            self._restore_pending = False
            self._restore_lock = None

    def close(self) -> None:
        with self._registry_lock:
            if self._io_closed:
                return
            self._closed = True
            contents = tuple(self._contents)
        for content in contents:
            content.close()
            content.join()
        with self._mutex:
            if not self._io_closed:
                if self._restore_lock is not None:
                    os.close(self._restore_lock)
                    self._restore_lock = None
                self.files.close()
                self._io_closed = True

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
