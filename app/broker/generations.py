#!/usr/bin/env python3
#
# app/broker/generations.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""generation.install and generation.observe."""

import asyncio
import contextlib
import hashlib
import itertools
import json
import os
import shutil
import sys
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
_CHUNK = 64 * 1024
# Bounds how far one request can move the number that all later requests must exceed.
MAX_STEP = 1000
BUILDER = Path(builder.__file__)


def digest(data: bytes) -> str:
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


def _entries(directory: int, limit: int) -> set[str]:
    """Names in a caller directory, reading at most one more than `limit`."""
    with os.scandir(directory) as entries:
        return {entry.name for entry in itertools.islice(entries, limit + 1)}


async def _exchange(process: asyncio.subprocess.Process, data: bytes) -> bytes:
    """Feed stdin while reading stdout, holding at most one database in broker memory."""

    async def feed() -> None:
        with contextlib.suppress(ConnectionError):
            process.stdin.write(data)
            await process.stdin.drain()
        process.stdin.close()

    feeding = asyncio.create_task(feed())
    output = bytearray()
    try:
        while chunk := await process.stdout.read(_CHUNK):
            if len(output) + len(chunk) > builder.MAX_DATABASE:
                raise BrokerError(Reason.PROJECTION_BUILD_FAILED, status=Status.FAILED)
            output += chunk
        await feeding
        await process.wait()
    finally:
        feeding.cancel()
    return bytes(output)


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
            if not isinstance(installed, dict) or not isinstance(installed.get("files"), dict):
                raise self._corrupt()
            intact = all(digest((directory / n).read_bytes()) == d for n, d in installed["files"].items())
        except (OSError, ValueError, KeyError, RecursionError) as exc:
            raise self._corrupt() from exc
        if not intact or not {"desired_revision", "manifest_digest"} <= installed.keys():
            raise self._corrupt()
        return {
            "engine": engine,
            "generation": generation,
            "desired_revision": installed["desired_revision"],
            "manifest_digest": installed["manifest_digest"],
        }

    def signing(self) -> set[tuple[str, str]]:
        """Key references of current and retained Rspamd generations; doubt keeps every key."""
        try:
            root = self._root("rspamd")
            generation = self.current("rspamd")
            if generation and (root / "current").readlink() != Path("generations") / str(generation):
                raise self._corrupt()
            retained = root / "generations"
            numbers = list(
                itertools.islice(
                    (path.name for path in retained.iterdir() if path.name.isdigit()), KEPT_GENERATIONS + 2
                )
            )
            if (generation and str(generation) not in numbers) or len(numbers) > KEPT_GENERATIONS + 1:
                raise self._corrupt()
            references: set[tuple[str, str]] = set()
            for number in numbers:
                directory = open_trusted_dir(root, f"generations/{number}", os.geteuid())
                try:
                    installed = json.loads(
                        read_file(directory, "installed.json", os.geteuid(), projections.MAX_MANIFEST)
                    )
                    if not isinstance(installed, dict) or not isinstance(installed.get("files"), dict):
                        raise self._corrupt()
                    if set(installed["files"]) != {"settings.json", "manifest.json"}:
                        raise self._corrupt()
                    data = {}
                    for name, expected in installed["files"].items():
                        data[name] = read_file(directory, name, os.geteuid(), projections.MAX_DATA_FILE)
                        if digest(data[name]) != expected:
                            raise self._corrupt()
                    body = projections.validate_data("rspamd", "settings.json", data["settings.json"])
                    if body is None:
                        raise self._corrupt()
                    references.update((entry["domain"], entry["selector"]) for entry in body["signing"])
                finally:
                    os.close(directory)
        except (OSError, UnsafePathError, ValueError, TypeError) as exc:
            raise self._corrupt() from exc
        return references

    @staticmethod
    def _corrupt() -> BrokerError:
        return BrokerError(Reason.ACTIVE_GENERATION_CANNOT_BE_VERIFIED, status=Status.FAILED)

    def install(self, uid: int, params: dict[str, Any], deadline: float, *, validate_signing=None) -> dict[str, Any]:
        engine, generation = params["engine"], params["generation"]
        current = self.current(engine)
        if params["expected_generation"] != current or generation <= current:
            raise BrokerError(Reason.ACTIVE_GENERATION_DIFFERS_FROM_THE_EXPECTATION, retry="after_observe")
        if generation - current > MAX_STEP:
            raise BrokerError(Reason.NUMBER_IS_TOO_FAR_ABOVE_THE_CURRENT_VALUE)
        manifest_data, manifest, files = self._stage(uid, params)
        contents = {name: data for name, (data, _) in files.items()}
        if engine == "rspamd" and validate_signing is not None:
            validate_signing(files["settings.json"][1]["signing"])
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
        status, output = asyncio.run(self._run_builder(engine, json.dumps(body).encode(), deadline))
        if status == builder.DUPLICATE_EXIT:
            raise BrokerError(Reason.DATA_CONTAINS_DUPLICATE_ENTRIES)
        if status == builder.LIMIT_EXIT:
            raise BrokerError(Reason.DATA_EXCEEDS_THE_PROJECTION_LIMITS)
        if status != 0:
            raise BrokerError(Reason.PROJECTION_BUILD_FAILED, status=Status.FAILED)
        return output

    async def _run_builder(self, engine: str, data: bytes, deadline: float) -> tuple[int, bytes]:
        """Run the builder with one deadline for start, input, output and exit."""
        identity = {}
        if self._config.build_uid is not None:
            identity = {"user": self._config.build_uid, "group": self._config.build_uid, "extra_groups": []}
        process = None
        try:
            async with asyncio.timeout(max(deadline - time.monotonic(), 0.1)):
                process = await asyncio.create_subprocess_exec(
                    sys.executable,
                    "-I",
                    "-B",
                    str(BUILDER),
                    engine,
                    stdin=asyncio.subprocess.PIPE,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.DEVNULL,
                    env={},
                    cwd="/",
                    **identity,
                )
                output = await _exchange(process, data)
        except TimeoutError as exc:
            raise BrokerError(Reason.PROJECTION_BUILD_TIMED_OUT, status=Status.FAILED) from exc
        finally:
            if process is not None and process.returncode is None:
                process.kill()
                # wait() returns only once the pipes are closed, so the rest of the output is discarded.
                while await process.stdout.read(_CHUNK):
                    pass
                await process.wait()
        return process.returncode, output

    def _activate(self, engine: str, generation: int, contents: dict[str, bytes]) -> None:
        root, gid = self._root(engine), self._config.projection_gids[engine]
        generations = root / "generations"
        temporary = generations / f".tmp-{generation}"
        final = generations / str(generation)
        for stale in (temporary, final):
            # Never the active one: the caller checked that `generation` is newer.
            if stale.exists():
                shutil.rmtree(stale)
        try:
            make_dir(temporary, 0o750, gid)
            for name, data in contents.items():
                write_new(temporary / name, data, 0o640, gid)
            fsync_dir(temporary)
            temporary.rename(final)
        finally:
            if temporary.exists():
                shutil.rmtree(temporary)
        fsync_dir(generations)
        link = root / ".current.tmp"
        try:
            link.unlink(missing_ok=True)
            link.symlink_to(Path("generations") / str(generation))
            link.replace(root / "current")
            fsync_dir(root)
        finally:
            # A directory that never became active must not crowd out a real previous generation.
            if self.current(engine) != generation:
                shutil.rmtree(final)
        numbers = sorted((int(p.name) for p in generations.iterdir() if p.name.isdigit()), reverse=True)
        older = [number for number in numbers if number < generation]
        # Numbers above the active one were renamed but never activated.
        for number in [n for n in numbers if n > generation] + older[KEPT_GENERATIONS - 1 :]:
            shutil.rmtree(generations / str(number))
