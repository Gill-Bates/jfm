#!/usr/bin/env python3
#
# runtime/broker/jfm_broker/generations.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""generation.install and generation.observe."""

import hashlib
import itertools
import json
import multiprocessing
import os
import shutil
import time
from pathlib import Path
from typing import Any

from . import builder, projections
from .config import Config
from .errors import BrokerError, Reason, Status
from .fsutil import (
    UnsafePathError,
    fsync_dir,
    make_dir,
    open_beneath,
    open_trusted_dir,
    read_file,
    require_trusted,
    write_new,
)

DATABASES = {"kumomta": "policy.sqlite", "dovecot": "users.sqlite"}
KEPT_GENERATIONS = 3


def digest(data: bytes) -> str:
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


def _entries(directory: int, limit: int) -> set[str]:
    """Names in a caller directory, reading at most one more than `limit`."""
    with os.scandir(directory) as entries:
        return {entry.name for entry in itertools.islice(entries, limit + 1)}


class Generations:
    def __init__(self, config: Config) -> None:
        self._config = config

    def prepare(self) -> None:
        """Create the fixed projection roots and remove what a killed install left behind."""
        make_dir(self._config.projection_root, 0o755)
        for engine in projections.SCHEMAS:
            gid = self._config.projection_gids[engine]
            make_dir(self._root(engine), 0o750, gid)
            make_dir(self._root(engine) / "generations", 0o750, gid)
            for leftover in (self._root(engine) / "generations").glob(".tmp-*"):
                shutil.rmtree(leftover)
            (self._root(engine) / ".current.tmp").unlink(missing_ok=True)

    def _root(self, engine: str) -> Path:
        return self._config.projection_root / engine

    def current(self, engine: str) -> int:
        try:
            target = (self._root(engine) / "current").readlink()
        except FileNotFoundError:
            return 0
        return int(target.name)

    def observe(self, engine: str) -> dict[str, Any]:
        """Read back the active generation; raises when it cannot be verified."""
        generation = self.current(engine)
        if generation == 0:
            return {"engine": engine, "generation": 0, "desired_revision": None, "manifest_digest": None}
        directory = self._root(engine) / "generations" / str(generation)
        try:
            installed = json.loads((directory / "installed.json").read_bytes())
            intact = all(digest((directory / n).read_bytes()) == d for n, d in installed["files"].items())
        except (OSError, ValueError, KeyError) as exc:
            raise self._corrupt() from exc
        if not intact:
            raise self._corrupt()
        return {
            "engine": engine,
            "generation": generation,
            "desired_revision": installed["desired_revision"],
            "manifest_digest": installed["manifest_digest"],
        }

    @staticmethod
    def _corrupt() -> BrokerError:
        return BrokerError(Reason.ACTIVE_GENERATION_CANNOT_BE_VERIFIED, status=Status.FAILED)

    def install(self, uid: int, params: dict[str, Any], deadline: float) -> dict[str, Any]:
        engine, generation = params["engine"], params["generation"]
        current = self.current(engine)
        if params["expected_generation"] != current or generation <= current:
            raise BrokerError(Reason.ACTIVE_GENERATION_DIFFERS_FROM_THE_EXPECTATION, retry="after_observe")
        manifest_data, manifest, files = self._stage(uid, params)
        contents = {name: data for name, (data, _) in files.items()}
        if engine in DATABASES:
            ((_, body),) = files.values()
            contents[DATABASES[engine]] = self._build(engine, body, deadline)
        record = {
            "manifest_digest": digest(manifest_data),
            "desired_revision": manifest.desired_revision,
            "files": {name: digest(data) for name, data in {**contents, "manifest.json": manifest_data}.items()},
        }
        contents["manifest.json"] = manifest_data
        contents["installed.json"] = json.dumps(record).encode()
        if time.monotonic() >= deadline:
            raise BrokerError(Reason.DEADLINE_PASSED_BEFORE_ACTIVATION, retry="after_observe")
        self._activate(engine, generation, contents)
        return self.observe(engine)

    def _stage(
        self, uid: int, params: dict[str, Any]
    ) -> tuple[bytes, projections.Manifest, dict[str, tuple[bytes, Any]]]:
        """Copy the artifact into broker memory and verify the copy, never the caller's files again."""
        staging_root = self._config.staging_roots.get(uid)
        if staging_root is None:
            raise BrokerError(Reason.CALLER_HAS_NO_STAGING_ROOT)
        artifact = params["artifact"]
        try:
            root = open_trusted_dir(self._config.staging_anchor, staging_root, uid)
            try:
                directory = open_beneath(root, artifact["artifact_id"], os.O_RDONLY | os.O_DIRECTORY)
            finally:
                os.close(root)
            try:
                return self._read_artifact(directory, uid, params)
            finally:
                os.close(directory)
        except (OSError, UnsafePathError) as exc:
            raise BrokerError(Reason.STAGED_ARTIFACT_IS_MISSING_OR_UNSAFE) from exc

    def _read_artifact(
        self, directory: int, uid: int, params: dict[str, Any]
    ) -> tuple[bytes, projections.Manifest, dict[str, tuple[bytes, Any]]]:
        require_trusted(directory, uid)
        manifest_data = read_file(directory, "manifest.json", uid, projections.MAX_MANIFEST)
        if digest(manifest_data) != params["artifact"]["digest"]:
            raise BrokerError(Reason.MANIFEST_DIGEST_MISMATCH)
        manifest = projections.parse_manifest(manifest_data)
        engine = params["engine"]
        if manifest is None or manifest.engine != engine or manifest.generation != params["generation"]:
            raise BrokerError(Reason.MANIFEST_DOES_NOT_MATCH_SCHEMA_VERSION_1_AND_THE_REQUEST)
        expected_version = self._config.engine_versions.get(engine)
        if expected_version is not None and manifest.engine_version != expected_version:
            raise BrokerError(Reason.MANIFEST_NAMES_ANOTHER_ENGINE_VERSION)
        names = [entry.path for entry in manifest.files]
        if any("/" in name or name.startswith(".") for name in names):
            raise BrokerError(Reason.FILE_NAMES_MUST_BE_PLAIN_NAMES)
        schemas = projections.SCHEMAS[engine]
        if sorted(names) != sorted(schemas) or _entries(directory, len(schemas) + 1) != {*schemas, "manifest.json"}:
            raise BrokerError(Reason.GENERATION_MUST_HOLD_EXACTLY_THE_DATA_FILES_OF_THE_ENGINE)
        files = {}
        for entry in manifest.files:
            data = read_file(directory, entry.path, uid, projections.MAX_DATA_FILE)
            if len(data) != entry.size or digest(data) != entry.digest:
                raise BrokerError(Reason.DATA_FILE_DIFFERS_FROM_THE_MANIFEST)
            body = projections.validate_data(engine, entry.path, data)
            if body is None:
                raise BrokerError(Reason.DATA_FILE_DOES_NOT_MATCH_ITS_CLOSED_SCHEMA)
            files[entry.path] = (data, body)
        return manifest_data, manifest, files

    def _build(self, engine: str, body: Any, deadline: float) -> bytes:
        context = multiprocessing.get_context("spawn")
        channel, child_channel = context.Pipe()
        process = context.Process(target=builder.run, args=(engine, self._config.build_uid, child_channel))
        process.start()
        child_channel.close()
        try:
            channel.send_bytes(json.dumps(body).encode())
            if not channel.poll(max(deadline - time.monotonic(), 0.1)):
                raise BrokerError(Reason.PROJECTION_BUILD_TIMED_OUT, status=Status.FAILED)
            return channel.recv_bytes(4 * projections.MAX_DATA_FILE)
        except (EOFError, OSError) as exc:
            process.join(5)
            if process.exitcode == builder.DUPLICATE_EXIT:
                raise BrokerError(Reason.DATA_CONTAINS_DUPLICATE_ENTRIES) from exc
            raise BrokerError(Reason.PROJECTION_BUILD_FAILED, status=Status.FAILED) from exc
        finally:
            channel.close()
            process.kill()
            process.join()

    def _activate(self, engine: str, generation: int, contents: dict[str, bytes]) -> None:
        root, gid = self._root(engine), self._config.projection_gids[engine]
        generations = root / "generations"
        temporary = generations / f".tmp-{generation}"
        final = generations / str(generation)
        for stale in (temporary, final):
            # Never the active one: the caller checked that `generation` is newer.
            if stale.exists():
                shutil.rmtree(stale)
        make_dir(temporary, 0o750, gid)
        for name, data in contents.items():
            write_new(temporary / name, data, 0o640, gid)
        fsync_dir(temporary)
        temporary.rename(final)
        fsync_dir(generations)
        link = root / ".current.tmp"
        link.unlink(missing_ok=True)
        link.symlink_to(Path("generations") / str(generation))
        link.replace(root / "current")
        fsync_dir(root)
        numbers = sorted((int(p.name) for p in generations.iterdir() if p.name.isdigit()), reverse=True)
        older = [number for number in numbers if number < generation]
        # Numbers above the active one were renamed but never activated.
        for number in [n for n in numbers if n > generation] + older[KEPT_GENERATIONS - 1 :]:
            shutil.rmtree(generations / str(number))
