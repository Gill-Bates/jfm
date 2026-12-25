#!/usr/bin/env python3
#
# tests/poc/image/verify_image.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Check locked image inputs and real installed content; not mail-flow readiness."""

import argparse
import grp
import importlib
import importlib.util
import json
import os
import pwd
import re
import shutil
import stat
import subprocess
import sys
from enum import StrEnum
from pathlib import Path

LINKAGE_CHECK = r"""
set -euo pipefail
files=(/usr/local/bin/valkey-server /usr/local/bin/valkey-cli
       /usr/local/bin/valkey-check-rdb /usr/local/bin/valkey-check-aof
        /usr/sbin/dovecot /usr/bin/doveadm /opt/kumomta/sbin/kumod /usr/bin/rspamd
        /usr/sbin/unbound /usr/sbin/unbound-checkconf
        /usr/local/sbin/clamd /usr/local/bin/freshclam
        /usr/local/lib/libclamav.so* /usr/local/lib/libfreshclam.so*
        /usr/local/lib/libclammspack.so* /usr/local/lib/libclamunrar.so*
        /usr/local/lib/libclamunrar_iface.so*)
while IFS= read -r -d '' file; do files+=("$file"); done < <(
    find /usr/lib/dovecot /usr/libexec/dovecot -type f -print0
)
for file in "${files[@]}"; do
    [[ -f "$file" ]] || { printf 'Missing image binary: %s\n' "$file" >&2; exit 1; }
    magic=$(head -c 4 "$file")
    case "$file" in
        */sbin/clamd|*/bin/freshclam|*/lib/libclam*.so*|*/lib/libfreshclam.so*)
            [[ "$magic" == $'\x7fELF' ]] || {
                printf 'Required image file is not ELF: %s\n' "$file" >&2; exit 1;
            } ;;
    esac
    if [[ "$magic" == $'\x7fELF' ]]; then
        # Loadable plugins resolve host-exported symbols at runtime; ldd -r alone cannot prove them.
        flags=()
        if [[ "$file" != *.so* ]]; then flags=(-r); fi
        output=$(ldd "${flags[@]}" "$file" 2>&1) || { printf '%s: %s\n' "$file" "$output" >&2; exit 1; }
        if grep -qE 'not found|undefined symbol' <<<"$output"; then
            printf '%s: %s\n' "$file" "$output" >&2
            exit 1
        fi
    fi
done
"""
RESOLVER_QUERY = r"""
set -euo pipefail
config=/etc/jfm/unbound/unbound.conf
/usr/sbin/unbound-checkconf "$config" >&2
for option in interface serve-expired cache-min-ttl cache-max-ttl val-permissive-mode \
    harden-dnssec-stripped module-config control-enable; do
    value=$(/usr/sbin/unbound-checkconf -o "$option" "$config")
    printf '%s=%s\n' "$option" "${value//$'\n'/ }"
done
"""
RESOLVER_OPTIONS = {
    "interface": "127.0.0.1",
    "serve-expired": "no",
    "cache-min-ttl": "0",
    "cache-max-ttl": "3600",
    "val-permissive-mode": "no",
    "harden-dnssec-stripped": "yes",
    "module-config": "validator iterator",
    "control-enable": "no",
}
BROKER_GID = 11001


class Failure(StrEnum):
    DIGEST = "Image digest does not match the lock"
    TAG = "Image tag does not match the lock"
    LINKAGE = "Image ELF linkage failed"
    ROOTFS_TYPE = "Unsupported static rootfs entry"
    ROOTFS_MODE = "Special modes are not supported in public static rootfs"
    ROOTFS_PRIVATE = "Private material must not be copied from static rootfs"
    PYTHON = "Image Python version does not match the lock"
    UID = "Image UID differs from the fixed identity"
    GID = "Broker group differs from the fixed image identity"
    PROTECTION = "Image code/configuration is not protected"
    NOTICE = "Engine notice missing"
    TOOL = "Build/development tool shipped"
    MISSING_TOOL = "required tool is missing"
    DEFAULTS = "Image Python logging/bytecode defaults are missing"
    IMPORT = "Image Python dependency import failed"
    PACKAGE = "Linked package version mismatch"
    ENGINE = "Installed engine differs from the recorded version"
    RECORD = "Package missing from the package record"
    RESOLVER = "Internal resolver configuration is invalid or not loopback only"


class VerificationError(ValueError):
    def __init__(self, reason: Failure, detail: object = "") -> None:
        super().__init__(f"{reason}: {detail}")


def check_inputs(dockerfile: str, lock: dict) -> None:
    for variable, image in (
        ("PYTHON_BASE", lock["base_image"]),
        ("VALKEY_IMAGE", lock["engines"]["valkey"]["image"]),
    ):
        match = re.search(rf"^ARG {variable}=\S+:([^@\s]+)@(sha256:[a-f0-9]{{64}})$", dockerfile, re.MULTILINE)
        if match is None or match[2] != image["index_digest"]:
            raise VerificationError(Failure.DIGEST, variable)
        if match[1] != image["tag_at_resolution"]:
            raise VerificationError(Failure.TAG, variable)


def check_linkage() -> None:
    result = subprocess.run(
        ["/bin/bash", "-s"], input=LINKAGE_CHECK, text=True, capture_output=True, check=False, timeout=120
    )
    if result.returncode:
        raise VerificationError(Failure.LINKAGE, result.stderr.strip())


def check_rootfs(root: Path) -> None:
    """Static build context must carry no secrets or foreign-writable privileged files."""
    for path in root.rglob("*"):
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode) or not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
            raise VerificationError(Failure.ROOTFS_TYPE, path)
        if info.st_mode & 0o7000:
            raise VerificationError(Failure.ROOTFS_MODE, path)
        if any(part in {"secrets", "private"} for part in path.relative_to(root).parts):
            raise VerificationError(Failure.ROOTFS_PRIVATE, path)


def reported_versions() -> dict[str, str]:
    """Version output of the installed engines; a failing command raises."""
    options = {"stdout": subprocess.PIPE, "stderr": subprocess.STDOUT, "text": True, "timeout": 60}
    return {
        "kumomta": subprocess.run(["/opt/kumomta/sbin/kumod", "--version"], check=True, **options).stdout,
        "dovecot": subprocess.run(["/usr/sbin/dovecot", "--version"], check=True, **options).stdout,
        "rspamd": subprocess.run(["/usr/bin/rspamd", "--version"], check=True, **options).stdout,
        "valkey": subprocess.run(["/usr/local/bin/valkey-server", "--version"], check=True, **options).stdout,
        "clamav": "\n".join(
            (
                subprocess.run(
                    ["/usr/local/sbin/clamd", "--config-file=/etc/jfm/clamav/clamd.conf", "--version"],
                    check=True,
                    **options,
                ).stdout.strip(),
                subprocess.run(
                    ["/usr/local/bin/freshclam", "--config-file=/etc/jfm/clamav/freshclam.conf", "--version"],
                    check=True,
                    **options,
                ).stdout.strip(),
            )
        ),
    }


def check_engine_versions(lock: dict, reported: dict[str, str]) -> None:
    for engine, output in reported.items():
        expected = lock["engines"][engine]["version"]
        lines = output.split("\n") if engine == "clamav" else [output]
        if not lines or any(not re.search(rf"(?<![\d.]){re.escape(expected)}(?![\d.])", line) for line in lines):
            raise VerificationError(Failure.ENGINE, f"{engine}: recorded {expected}, reports {output.strip()}")


def check_tools() -> None:
    for executable in ("gcc", "g++", "git", "node"):
        if shutil.which(executable) is not None:
            raise VerificationError(Failure.TOOL, executable)
    # The broker generates DKIM keys with it.
    if shutil.which("openssl") is None:
        raise VerificationError(Failure.MISSING_TOOL, "openssl")


def check_notices(lock: dict, root: Path = Path("/usr/share/doc")) -> None:
    notices = {
        "valkey": ("COPYING", "LICENSES/BSD-3-Clause.txt", "jemalloc-COPYING", "valkey.spdx.json"),
        "clamav": (*lock["engines"]["clamav"]["notice_files"], "SOURCE"),
    }
    for engine, filenames in notices.items():
        for filename in filenames:
            path = root / engine / filename
            if not path.is_file() or not path.stat().st_size:
                raise VerificationError(Failure.NOTICE, f"{engine}/{filename}")


def check_content() -> None:
    lock = json.loads(Path("/usr/share/jfm/engine-artifacts.json").read_text())
    if sys.version.split()[0] != lock["base_image"]["python_version"]:
        raise VerificationError(Failure.PYTHON)
    identities = {"jfm-manager": 10001, "jfm-cert": 10002, "rspamd": 10030, "valkey": 10031, "unbound": 10032}
    for name, uid in identities.items():
        if pwd.getpwnam(name).pw_uid != uid:
            raise VerificationError(Failure.UID, name)
    if grp.getgrnam("g-broker").gr_gid != BROKER_GID:
        raise VerificationError(Failure.GID)
    for path in (Path("/opt/jfm"), Path("/etc/jfm"), Path("/usr/share/jfm")):
        for entry in (path, *path.rglob("*")):
            info = entry.lstat()
            if info.st_uid != 0 or info.st_mode & 0o022:
                raise VerificationError(Failure.PROTECTION, entry)
    check_notices(lock)
    check_tools()
    if os.environ.get("PYTHONUNBUFFERED") != "1" or os.environ.get("PYTHONDONTWRITEBYTECODE") != "1":
        raise VerificationError(Failure.DEFAULTS)
    check_engine_versions(lock, reported_versions())
    check_python_imports()
    check_linked_packages()
    check_linkage()
    check_resolver()


def check_python_imports() -> None:
    for module in ("supervisor", "fastapi", "pydantic", "uvicorn", "starlette", "anyio", "gillbates_sqlite_toolkit"):
        importlib.import_module(module)
    for name, filename in (("broker", "/opt/jfm/app/broker/main.py"), ("manager", "/opt/jfm/app/manager/main.py")):
        spec = importlib.util.spec_from_file_location(name, filename)
        spec.loader.exec_module(importlib.util.module_from_spec(spec))


def check_linked_packages() -> None:
    runtime = dict(line.rsplit(" ", 1) for line in Path("/usr/share/jfm-packages.txt").read_text().splitlines())
    for line in Path("/usr/share/jfm/build/linked-packages.txt").read_text().splitlines():
        package, version = line.rsplit(" ", 1)
        if runtime.get(package) != version:
            raise VerificationError(Failure.PACKAGE, package)


def check_resolver_config(config: str, effective: str) -> None:
    """Reject other upstreams and any weakening of exposure, validation or expiry."""
    directive = re.search(
        r"^\s*(forward-zone|stub-zone|auth-zone|rpz|include|include-toplevel)\s*:", config, re.MULTILINE
    )
    if directive:
        raise VerificationError(Failure.RESOLVER, directive[1])
    values = dict(line.split("=", 1) for line in effective.splitlines())
    for option, expected in RESOLVER_OPTIONS.items():
        if values.get(option) != expected:
            raise VerificationError(Failure.RESOLVER, f"{option}: {values.get(option)}")


def check_resolver() -> None:
    recorded = {line.split(" ", 1)[0] for line in Path("/usr/share/jfm-packages.txt").read_text().splitlines()}
    for package in ("unbound", "dns-root-data"):
        if package not in recorded:
            raise VerificationError(Failure.RECORD, package)
    result = subprocess.run(
        ["/bin/bash", "-s"],
        input=RESOLVER_QUERY,
        text=True,
        capture_output=True,
        check=False,
        timeout=60,
    )
    if result.returncode:
        raise VerificationError(Failure.RESOLVER, result.stdout + result.stderr)
    check_resolver_config(Path("/etc/jfm/unbound/unbound.conf").read_text(), result.stdout)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", type=Path)
    arguments = parser.parse_args()
    if arguments.inputs:
        root = arguments.inputs
        check_inputs(
            (root / "docker/Dockerfile").read_text(), json.loads((root / "docker/engine-artifacts.json").read_text())
        )
        check_rootfs(root / "docker/rootfs")
    else:
        check_content()


if __name__ == "__main__":
    main()
