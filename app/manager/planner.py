#!/usr/bin/env python3
#
# app/manager/planner.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Render the committed management state into engine generations in the manager's staging area."""

import json
import os
import re
import shutil
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from app.broker.generations import digest

from .render import DATA_FILES, LimitError, Rendered, render
from .store import Attempt, ManagementStore, OutboxJob

STAGING = Path("/var/lib/jfm/staging/manager")
_OWN_ARTIFACT = re.compile(r"(\.tmp-)?[0-9a-f]{32}")


class ApplyFailedError(RuntimeError):
    """The change is definitely not effective; `reason` is safe to store and show."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class Planner:
    """One instance per installation: preparing removes staged artifacts no pending attempt needs."""

    store: ManagementStore
    engine_versions: Mapping[str, str]
    clock: Callable[[], int]
    staging: Path = STAGING

    def _render(self, engine: str, *, require_dovecot: bool = False) -> tuple[int, Rendered]:
        state = self.store.shrinking_transfer_state() if require_dovecot else self.store.state()
        if state is None:
            raise ApplyFailedError("dovecot_prerequisite_pending")
        try:
            return state.sequence, render(engine, state)
        except LimitError as error:
            raise ApplyFailedError("projection_invalid_or_too_large") from error

    def require_projectable(self, engine: str, job: OutboxJob) -> None:
        """A job whose own record is left out must never complete, whoever installs the generation."""
        kind = job.request["kind"].partition(".")[0]
        resource = job.request.get("resource_id") or job.request.get(f"{kind}_id")
        if (kind, resource) in self._render(engine)[1].excluded:
            raise ApplyFailedError("resource_not_projectable")

    def prepare(self, engine: str, current: int, *, require_dovecot: bool = False) -> Attempt:
        """Stage the next generation and record the attempt before anything is sent."""
        sequence, rendered = self._render(engine, require_dovecot=require_dovecot)
        name = DATA_FILES[engine]
        manifest = json.dumps(
            {
                "schema_version": 1,
                "engine": engine,
                "engine_version": self.engine_versions[engine],
                "generation": current + 1,
                "desired_revision": sequence,
                "created_at": datetime.fromtimestamp(self.clock(), UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "files": [{"path": name, "size": len(rendered.data), "digest": digest(rendered.data)}],
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
        key = uuid.uuid4().hex
        try:
            self._clean()
            self._stage(key, {name: rendered.data, "manifest.json": manifest})
        except OSError as error:
            raise ApplyFailedError("staging_failed") from error
        attempt = Attempt(
            key,
            engine,
            current + 1,
            current,
            digest(manifest),
            sequence,
            absent=json.dumps(rendered.absent, sort_keys=True),
        )
        self.store.record_attempt(attempt)
        return attempt

    def discard(self, request_key: str) -> None:
        shutil.rmtree(self.staging / request_key, ignore_errors=True)

    def _clean(self) -> None:
        needed = {attempt.request_key for attempt in self.store.pending_attempts()}
        for entry in self.staging.iterdir():
            if _OWN_ARTIFACT.fullmatch(entry.name) and entry.name not in needed:
                shutil.rmtree(entry)

    def _stage(self, key: str, files: dict[str, bytes]) -> None:
        temporary = self.staging / f".tmp-{key}"
        temporary.mkdir(mode=0o700)
        try:
            for name, data in files.items():
                descriptor = os.open(temporary / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(descriptor, "wb") as stream:
                    stream.write(data)
                    stream.flush()
                    os.fsync(descriptor)
            temporary.rename(self.staging / key)
        finally:
            if temporary.exists():
                shutil.rmtree(temporary)
