#!/usr/bin/env python3
#
# tests/poc/image/test_verify_image.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Image check failures must reject wrong pins, unsafe rootfs and missing linkage."""

import hashlib
import io
import json
import os
import re
import subprocess
import sys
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
    check_notices,
    check_resolver_config,
    check_rootfs,
    reported_versions,
)

ROOT = Path(__file__).resolve().parents[3]
check = unittest.TestCase()


def age_member(name, data, architecture, defect):
    member = tarfile.TarInfo(name)
    if name == "age":
        member.type = tarfile.DIRTYPE
        data = b""
    if name == "age/age-keygen":
        changed_name = {
            "dot-path": "age/./age-keygen",
            "dot-dot-path": "age/../age-keygen",
            "absolute-path": "/age/age-keygen",
        }
        member.name = changed_name.get(defect, name)
        changed_type = {"symlink": tarfile.SYMTYPE, "hardlink": tarfile.LNKTYPE, "fifo": tarfile.FIFOTYPE}
        member.type = changed_type.get(defect, member.type)
        if defect in {"symlink", "hardlink"}:
            member.linkname = "age/age"
        if defect == "sparse":
            member.pax_headers = {"GNU.sparse.map": "0,64", "GNU.sparse.realsize": "64"}
        if defect == "special-mode":
            member.mode = 0o4755
        wrong_machine = 183 if architecture == "amd64" else 62
        data = {
            "empty": b"",
            "wrong-machine": data[:18] + wrong_machine.to_bytes(2, "little") + data[20:],
            "elf32": data[:4] + b"\x01" + data[5:],
            "big-endian": data[:5] + b"\x02" + data[6:],
            "not-elf": b"text" + data[4:],
        }.get(defect, data)
    if name == "age/LICENSE" and defect == "oversized-notice":
        data = bytes(65537)
    member.size = len(data)
    return member, data


def age_archive(path, binary, notice, architecture, defect):
    names = [
        "age",
        "age/age",
        "age/age-keygen",
        "age/LICENSE",
        "age/age-inspect",
        "age/age-plugin-tag",
        "age/age-plugin-pq",
        "age/age-plugin-batchpass",
        "age/age-plugin-tagpq",
    ]
    with tarfile.open(path, "w:gz") as archive:
        for name in names:
            if (name == "age/age-keygen" and defect == "missing-binary") or (
                name == "age/LICENSE" and defect == "missing-notice"
            ):
                continue
            member, data = age_member(name, notice if name == "age/LICENSE" else binary, architecture, defect)
            archive.addfile(member, io.BytesIO(data))
            if name == "age/age-keygen" and defect == "duplicate":
                archive.addfile(member, io.BytesIO(data))
        if defect == "extra":
            archive.addfile(tarfile.TarInfo("age/unapproved"), io.BytesIO())


@pytest.mark.parametrize("architecture", ["amd64", "arm64"])
@pytest.mark.parametrize(
    ("defect", "creation_umask"),
    [(None, 0o022), (None, 0o002), (None, 0o077)]
    + [
        (defect, 0o022)
        for defect in (
            "hash",
            "archive-size",
            "missing-binary",
            "missing-notice",
            "duplicate",
            "extra",
            "dot-path",
            "dot-dot-path",
            "absolute-path",
            "symlink",
            "hardlink",
            "fifo",
            "sparse",
            "special-mode",
            "empty",
            "oversized-notice",
            "wrong-machine",
            "elf32",
            "big-endian",
            "not-elf",
        )
    ],
)
def test_age_packaging_validates_archive_before_publishing(tmp_path, architecture, defect, creation_umask):
    source = tmp_path / "src"
    source.mkdir()
    archive_path = source / f"age-v1.4.0-linux-{architecture}.tar.gz"
    machine = 62 if architecture == "amd64" else 183
    binary = b"\x7fELF\x02\x01\x01" + bytes(11) + machine.to_bytes(2, "little") + bytes(44)
    notice = b"Copyright The age Authors\nFull synthetic notice\nCopyright The Go Authors\n"
    age_archive(archive_path, binary, notice, architecture, defect)
    lock = json.loads((ROOT / "docker/engine-artifacts.json").read_text())
    artifact = lock["runtime_tools"]["age"]["artifacts"][architecture]
    artifact["size"] = archive_path.stat().st_size + (1 if defect == "archive-size" else 0)
    artifact["sha256"] = "0" * 64 if defect == "hash" else hashlib.sha256(archive_path.read_bytes()).hexdigest()
    lock_path = tmp_path / "lock.json"
    lock_path.write_text(json.dumps(lock))
    dockerfile = (ROOT / "docker/Dockerfile").read_text()
    stage = dockerfile.split("FROM fetch-base AS fetch-age\n", 1)[1].split("\n\nFROM", 1)[0]
    script = stage.split("<<'PY'\n", 1)[1].removesuffix("\nPY")
    output = tmp_path / "out"
    script = script.replace("/lock/engine-artifacts.json", str(lock_path))
    script = script.replace("/src", str(source)).replace("/out", str(output))
    result = subprocess.run(
        [sys.executable, "-B", "-"],
        input=script,
        env={**os.environ, "TARGETARCH": architecture},
        text=True,
        capture_output=True,
        check=False,
        timeout=5,
        umask=creation_umask,
    )
    if defect:
        check.assertNotEqual(result.returncode, 0, result.stdout)
        check.assertIn("age", result.stderr)
        check.assertFalse(output.exists())
    else:
        check.assertEqual(result.returncode, 0, result.stderr)
        check.assertEqual(
            sorted(str(path.relative_to(output)) for path in output.rglob("*") if path.is_file()),
            ["bin/age", "bin/age-keygen", "doc/LICENSE"],
        )
        for name in ("age", "age-keygen"):
            path = output / "bin" / name
            check.assertEqual(path.read_bytes(), binary)
            check.assertEqual(path.stat().st_mode & 0o777, 0o755)
        check.assertEqual((output / "doc/LICENSE").read_bytes(), notice)
        check.assertEqual((output / "doc/LICENSE").stat().st_mode & 0o777, 0o444)
        for directory in (output, output / "bin", output / "doc"):
            check.assertEqual(directory.stat().st_mode & 0o777, 0o755)
    check.assertIn("COPY --from=fetch-age --chmod=0755 /out/bin/age /out/bin/age-keygen /usr/local/bin/", dockerfile)
    check.assertIn("COPY --from=fetch-age /out/doc/ /usr/share/doc/age/", dockerfile)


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


@pytest.mark.parametrize("defect", [None, "missing", "symlink", "duplicate"])
def test_clamav_packaging_copies_only_regular_unique_locked_notices(tmp_path, defect):
    source = tmp_path / "src"
    source.mkdir()
    lock = json.loads((ROOT / "docker/engine-artifacts.json").read_text())
    entry = lock["engines"]["clamav"]
    names = ["COPYING.txt"] + [
        f"COPYING/COPYING.{name}"
        for name in (
            "LGPL",
            "YARA",
            "bzip2",
            "curl",
            "file",
            "getopt",
            "llvm",
            "lzma",
            "pcre",
            "regex",
            "unrar",
            "zlib",
        )
    ]
    check.assertEqual(entry["notice_files"], names)
    with tarfile.open(source / f"clamav-{entry['version']}.tar.gz", "w:gz") as archive:
        for name in [*names, "libclamav/source.c"]:
            if name == "COPYING.txt" and defect == "missing":
                continue
            member = tarfile.TarInfo(f"clamav-{entry['version']}/{name}")
            data = name.encode()
            member.size = len(data)
            if name == "COPYING.txt" and defect == "symlink":
                member.type = tarfile.SYMTYPE
                member.linkname = "/etc/passwd"
            archive.addfile(member, io.BytesIO(data))
            if name == "COPYING.txt" and defect == "duplicate":
                archive.addfile(member, io.BytesIO(data))
    lock_path = tmp_path / "lock.json"
    lock_path.write_text(json.dumps(lock))
    dockerfile = (ROOT / "docker/Dockerfile").read_text()
    stage = dockerfile.split("FROM fetch-base AS fetch-clamav-notices\n", 1)[1].split("\n\nFROM", 1)[0]
    script = stage.split("<<'PY'\n", 1)[1].removesuffix("\nPY")
    notices = tmp_path / "notices"
    script = script.replace("/lock/engine-artifacts.json", str(lock_path))
    script = script.replace("/src", str(source)).replace("/notices", str(notices))
    result = subprocess.run(
        [sys.executable, "-B", "-"], input=script, text=True, capture_output=True, check=False, timeout=5
    )
    if defect:
        check.assertNotEqual(result.returncode, 0)
        check.assertIn("Invalid ClamAV notice: COPYING.txt", result.stderr)
    else:
        check.assertEqual(result.returncode, 0, result.stderr)
        check.assertEqual(
            sorted(str(p.relative_to(notices)) for p in notices.rglob("*") if p.is_file()), sorted([*names, "SOURCE"])
        )
        for name in names:
            check.assertEqual((notices / name).read_text(), name)
        check.assertIn(entry["artifacts"]["source"]["url"], (notices / "SOURCE").read_text())
        check.assertIn(entry["artifacts"]["source"]["sha256"], (notices / "SOURCE").read_text())


@pytest.mark.parametrize("defect", [None, "missing", "empty"])
def test_image_requires_clamav_and_retains_valkey_notices(tmp_path, defect):
    lock = json.loads((ROOT / "docker/engine-artifacts.json").read_text())
    for engine, names in {
        "valkey": ["COPYING", "LICENSES/BSD-3-Clause.txt", "jemalloc-COPYING", "valkey.spdx.json"],
        "clamav": [*lock["engines"]["clamav"]["notice_files"], "SOURCE"],
    }.items():
        for name in names:
            path = tmp_path / engine / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(name)
    path = tmp_path / "clamav/COPYING/COPYING.unrar"
    if defect == "missing":
        path.unlink()
    elif defect == "empty":
        path.write_text("")
    if defect:
        with pytest.raises(VerificationError, match=r"Engine notice missing: clamav/COPYING/COPYING\.unrar"):
            check_notices(lock, tmp_path)
    else:
        check_notices(lock, tmp_path)


@pytest.mark.parametrize("freshclam", ["1.5.5", "1.5.50", "1.4.7", ""])
def test_freshclam_version_is_checked_independently_of_clamd(monkeypatch, freshclam):
    calls = []

    def run(arguments, **_kwargs):
        calls.append(arguments)
        version = freshclam if arguments[0] == "/usr/local/bin/freshclam" else "1.5.5"
        return SimpleNamespace(stdout=f"ClamAV {version}\n" if version else "")

    monkeypatch.setattr("verify_image.subprocess.run", run)
    report = reported_versions()
    check.assertIn(["/usr/local/bin/freshclam", "--config-file=/dev/null", "--version"], calls)
    lock = {"engines": {"clamav": {"version": "1.5.5"}}}
    if freshclam == "1.5.5":
        check_engine_versions(lock, {"clamav": report["clamav"]})
    else:
        with pytest.raises(VerificationError):
            check_engine_versions(lock, {"clamav": report["clamav"]})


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


@pytest.mark.parametrize(
    ("invalid", "content"),
    [(None, b"\x7fELFsynthetic")]
    + [
        (name, None)
        for name in (
            "clamd",
            "freshclam",
            "libclamav",
            "libfreshclam",
            "libclammspack",
            "libclamunrar",
            "libclamunrar_iface",
        )
    ]
    + [(name, content) for name in ("clamd", "freshclam", "libclamav", "libfreshclam") for content in (b"", b"text")],
)
@pytest.mark.parametrize("fixture_root", ["", "opt/jfm/.agents"])
def test_linkage_requires_clamav_binaries_and_each_bundled_library(tmp_path, invalid, content, fixture_root):
    tmp_path = tmp_path / fixture_root
    paths = ["sbin/clamd", "bin/freshclam"] + [
        f"lib/{name}.so.1"
        for name in ("libclamav", "libfreshclam", "libclammspack", "libclamunrar", "libclamunrar_iface")
    ]
    for name in paths:
        selected = Path(name).name.split(".", 1)[0] == invalid
        if selected and content is None:
            continue
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content if selected else b"\x7fELFsynthetic")
    binary = tmp_path / "binary"
    binary.write_bytes(b"\x7fELFsynthetic")
    ldd = tmp_path / "ldd"
    ldd.write_text('#!/bin/sh\nif [ "$1" = "-r" ]; then case "$2" in *.so*) exit 1;; esac; fi\nexit 0\n')
    ldd.chmod(0o700)
    start = LINKAGE_CHECK.index("while IFS=")
    end = LINKAGE_CHECK.index('for file in "${files[@]}";')
    script = LINKAGE_CHECK[:start] + LINKAGE_CHECK[end:]
    replacements = {
        "/usr/local/sbin/clamd": str(tmp_path / "sbin/clamd"),
        "/usr/local/bin/freshclam": str(tmp_path / "bin/freshclam"),
        "/usr/local/lib/": f"{tmp_path}/lib/",
    }
    # Match the original paths once, before any generated /opt/jfm fixture paths exist.
    script = re.sub(
        r"/usr/local/lib/|/(?:usr|opt)/[\w/-]+", lambda match: replacements.get(match[0], str(binary)), script
    )
    result = subprocess.run(
        ["/bin/bash", "-s"],
        input=script,
        env={**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}"},
        text=True,
        capture_output=True,
        check=False,
        timeout=5,
    )
    if invalid:
        check.assertNotEqual(result.returncode, 0)
        check.assertIn(invalid, result.stderr)
        if content is not None:
            check.assertIn("Required image file is not ELF", result.stderr)
    else:
        check.assertEqual(result.returncode, 0, result.stderr)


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
