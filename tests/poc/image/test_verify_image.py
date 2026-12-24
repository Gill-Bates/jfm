#!/usr/bin/env python3
#
# tests/poc/image/test_verify_image.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Image check failures must reject wrong pins, unsafe rootfs and missing linkage."""

import json
import os
import re
import subprocess
import tarfile
import unittest
from pathlib import Path
from types import SimpleNamespace

import pytest
from verify_image import (
    LINKAGE_CHECK,
    RESOLVER_OPTIONS,
    VerificationError,
    check_engine_versions,
    check_inputs,
    check_linkage,
    check_resolver_config,
    check_rootfs,
)

ROOT = Path(__file__).resolve().parents[3]
check = unittest.TestCase()


def test_tagged_digest_references_are_checked_against_lock():
    check_inputs(
        (ROOT / "docker/Dockerfile").read_text(), json.loads((ROOT / "docker/engine-artifacts.json").read_text())
    )


@pytest.mark.parametrize("variable", ["PYTHON_BASE", "VALKEY_IMAGE"])
def test_wrong_digest_is_rejected(variable):
    dockerfile = (ROOT / "docker/Dockerfile").read_text()
    line = next(line for line in dockerfile.splitlines() if line.startswith(f"ARG {variable}="))
    invalid = dockerfile.replace(line, f"ARG {variable}=example@sha256:{'0' * 64}")
    with pytest.raises(ValueError, match=variable):
        check_inputs(invalid, json.loads((ROOT / "docker/engine-artifacts.json").read_text()))


@pytest.mark.parametrize("variable", ["PYTHON_BASE", "VALKEY_IMAGE"])
def test_tag_mismatch_is_rejected_even_with_correct_digest(variable):
    dockerfile = (ROOT / "docker/Dockerfile").read_text()
    line = next(line for line in dockerfile.splitlines() if line.startswith(f"ARG {variable}="))
    invalid = dockerfile.replace(line, re.sub(r":[^:@]+@", ":incorrect-tag@", line))
    with pytest.raises(ValueError, match="Image tag"):
        check_inputs(invalid, json.loads((ROOT / "docker/engine-artifacts.json").read_text()))


def test_public_static_configuration_is_accepted(tmp_path):
    path = tmp_path / "configuration"
    path.touch(mode=0o644)
    check_rootfs(tmp_path)
    check.assertEqual(path.stat().st_mode & 0o777, 0o644)


@pytest.mark.parametrize("kind", ["special-mode", "symlink", "secret"])
def test_unsafe_static_rootfs_is_rejected(tmp_path, kind):
    path = tmp_path / "configuration"
    if kind == "symlink":
        path.symlink_to("/etc/passwd")
    elif kind == "secret":
        (tmp_path / "secrets").mkdir()
    else:
        path.touch()
        path.chmod(0o4755)
    with pytest.raises(ValueError):
        check_rootfs(tmp_path)


@pytest.mark.parametrize("returncode", [0, 1])
def test_linkage_failure_is_not_silently_accepted(monkeypatch, returncode):
    monkeypatch.setattr(
        "verify_image.subprocess.run",
        lambda *_args, **_kwargs: SimpleNamespace(returncode=returncode, stderr="libmissing.so: not found"),
    )
    if returncode:
        with pytest.raises(ValueError, match="libmissing"):
            check_linkage()
    else:
        check_linkage()


def test_native_build_failure_retains_diagnostic_log(tmp_path):
    dockerfile = (ROOT / "docker/Dockerfile").read_text()
    start = dockerfile.index("RUN set -eu; \\\n    trap")
    end = dockerfile.index("\n\nFROM", start)
    script = dockerfile[start:end].removeprefix("RUN ").replace("\\\n", "\n")
    log_root = re.search(r"for f in ([^* ]+)/", script)[1]
    script = script.replace(f"{log_root}/", f"{tmp_path}/").replace("cd /src;", "false;")
    (tmp_path / "make.log").write_text("synthetic compiler failure context\n")
    result = subprocess.run(["/bin/sh", "-s"], input=script, text=True, capture_output=True, check=False, timeout=5)
    check.assertNotEqual(result.returncode, 0)
    check.assertIn("synthetic compiler failure context", result.stderr)


def test_valkey_notices_follow_the_downloaded_release_name(tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    release = source / "valkey-10.0.0"
    for name in ("COPYING", "LICENSES/license", "deps/jemalloc/COPYING"):
        path = release / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(name)
    with tarfile.open(source / "10.0.0.tar.gz", "w:gz") as archive:
        archive.add(release, arcname=release.name)
    dockerfile = (ROOT / "docker/Dockerfile").read_text()
    stage = dockerfile.split("FROM fetch-base AS fetch-valkey-notices\n", 1)[1].split("\n\nFROM", 1)[0]
    script = "true " + stage.split(" \\\n", 1)[1].replace("\\\n", "")
    notices = tmp_path / "notices"
    script = script.replace("/src", str(source)).replace("/notices", str(notices))
    result = subprocess.run(["/bin/sh", "-s"], input=script, text=True, capture_output=True, check=False, timeout=5)
    check.assertEqual(result.returncode, 0, result.stderr)
    check.assertEqual((notices / "COPYING").read_text(), "COPYING")
    check.assertEqual((notices / "LICENSES/license").read_text(), "LICENSES/license")
    check.assertEqual((notices / "jemalloc-COPYING").read_text(), "deps/jemalloc/COPYING")


def test_real_elf_probe_rejects_an_unresolved_library(tmp_path):
    binary = tmp_path / "binary"
    binary.write_bytes(b"\x7fELFsynthetic")
    ldd = tmp_path / "ldd"
    ldd.write_text("#!/bin/sh\nprintf 'libmissing.so => not found\\n'\n")
    ldd.chmod(0o700)
    start = LINKAGE_CHECK.index("files=(")
    end = LINKAGE_CHECK.index('for file in "${files[@]}";')
    script = LINKAGE_CHECK[:start] + f"files=({str(binary)!r})\n" + LINKAGE_CHECK[end:]
    result = subprocess.run(
        ["/bin/bash", "-s"],
        input=script,
        env={**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}"},
        text=True,
        capture_output=True,
        check=False,
        timeout=5,
    )
    check.assertNotEqual(result.returncode, 0)
    check.assertIn("libmissing.so", result.stderr)


@pytest.mark.parametrize(("reported", "accepted"), [("4.3.4", True), ("4.3.40", False), ("14.3.4", False)])
def test_installed_engine_must_report_the_recorded_version(reported, accepted):
    lock = {"engines": {"rspamd": {"version": "4.3.4"}}}
    if accepted:
        check_engine_versions(lock, {"rspamd": f"Rspamd daemon version {reported}\n"})
    else:
        with pytest.raises(VerificationError):
            check_engine_versions(lock, {"rspamd": f"Rspamd daemon version {reported}\n"})


def resolver_state(**changed):
    values = RESOLVER_OPTIONS | {key.replace("_", "-"): value for key, value in changed.items()}
    return "".join(f"{option}={value}\n" for option, value in values.items())


def test_shipped_resolver_configuration_is_accepted():
    check_resolver_config((ROOT / "docker/rootfs/etc/jfm/unbound/unbound.conf").read_text(), resolver_state())


@pytest.mark.parametrize("clause", ["forward-zone:", "stub-zone:", "auth-zone:", 'include: "/tmp/more.conf"'])
def test_another_upstream_is_rejected(clause):
    with pytest.raises(VerificationError):
        check_resolver_config(f"server:\n{clause}\n", resolver_state())


@pytest.mark.parametrize(
    "changed", [{"val_permissive_mode": "yes"}, {"module_config": "iterator"}, {"control_enable": "yes"}]
)
def test_weakened_resolver_option_is_rejected(changed):
    with pytest.raises(VerificationError):
        check_resolver_config("server:\n", resolver_state(**changed))
