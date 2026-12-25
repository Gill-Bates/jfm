#!/usr/bin/env python3
#
# tests/poc/image/test_broker_wiring.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Exercise production path configuration and bootstrap includes without host provisioning."""

import configparser
import json
import os
import pwd
import re
import shlex
import subprocess
import unittest
from pathlib import Path
from types import SimpleNamespace

import pytest

from app.broker.service import EngineVersionsError, engine_versions, image_config

ROOT = Path(__file__).resolve().parents[3]
ROOTFS = ROOT / "docker/rootfs"
check = unittest.TestCase()


def test_image_paths_are_persistent_and_groups_match_image(monkeypatch):
    groups = {
        "g-broker": 11001,
        "g-proj-rspamd": 11006,
        "g-tls-smtp": 11010,
        "g-proj-kumo": 11011,
        "g-proj-dovecot": 11012,
        "g-tls-imap": 11013,
        "g-dkim": 11015,
        "clamav": 10040,
        "g-clamd": 11014,
    }
    monkeypatch.setattr("app.broker.service.grp.getgrnam", lambda name: SimpleNamespace(gr_gid=groups[name]))
    config = image_config(ROOT / "docker/engine-artifacts.json")
    lock = json.loads((ROOT / "docker/engine-artifacts.json").read_text())["engines"]
    check.assertEqual(
        config.engine_versions, {name: lock[name]["version"] for name in ("kumomta", "dovecot", "rspamd")}
    )
    check.assertEqual(config.socket_path, Path("/run/jfm/broker/broker.sock"))
    check.assertEqual(config.supervisor_socket, Path("/run/jfm/supervisor.sock"))
    check.assertEqual(config.state_dir, Path("/var/lib/jfm/broker"))
    check.assertEqual(config.projection_root, Path("/var/lib/jfm/projections"))
    check.assertEqual(config.staging_anchor, Path("/var/lib/jfm/staging"))
    check.assertEqual(config.staging_roots, {10001: "manager", 10002: "cert"})
    check.assertEqual(config.projection_gids, {"kumomta": 11011, "dovecot": 11012, "rspamd": 11006})
    check.assertEqual(config.socket_gid, 11001)
    check.assertEqual((config.dkim_root, config.dkim_gid), (Path("/var/lib/jfm/dkim"), 11015))
    check.assertEqual(
        (config.tls_root, config.tls_gids), (Path("/var/lib/jfm/tls"), {"kumomta": 11010, "dovecot": 11013})
    )
    check.assertEqual(config.service_readiness_sockets, {"clamav": Path("/run/jfm/clamd/clamd.sock")})
    check.assertEqual((config.clamav_uid, config.clamav_gid), (10040, 10040))


@pytest.mark.parametrize(
    ("file", "program", "user", "python"),
    [
        ("broker", "broker", "root", "/usr/local/bin/python3"),
        ("manager", "manager", "jfm-manager", "/usr/local/bin/python3"),
        ("certificate", "jfm-cert", "jfm-cert", "/usr/local/bin/python3"),
    ],
)
def test_supervisor_command_points_at_a_real_isolated_entrypoint(file, program, user, python):
    config = configparser.ConfigParser()
    config.read(ROOTFS / f"etc/jfm/supervisor/{file}.conf")
    command = shlex.split(config[f"program:{program}"]["command"])
    check.assertEqual(command[:4], [python, "-I", "-u", "-B"])
    entrypoint = ROOT / Path(command[4]).relative_to("/opt/jfm")
    check.assertTrue(entrypoint.is_file(), str(entrypoint))
    check.assertEqual(config[f"program:{program}"]["user"], user)


def bootstrap_fixture(tmp_path, *, missing=None):
    source = (ROOTFS / "usr/local/sbin/jfm-start").read_text().removesuffix('main "$@"\n')
    # A fixture root may itself contain /opt/jfm; never rescan replacement values.
    source = re.sub(r"/(?:var/lib|run|opt|etc)/jfm", lambda match: str(tmp_path / match[0].lstrip("/")), source)
    for entrypoint in ("app/broker/main.py", "app/manager/main.py", "app/certificates/main.py"):
        if entrypoint != missing:
            path = tmp_path / "opt/jfm" / entrypoint
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch()
    config = tmp_path / "etc/jfm/supervisor"
    config.mkdir(parents=True)
    for program in ("broker", "manager", "certificate", "clamav"):
        (config / f"{program}.conf").write_text(program)
    return subprocess.run(
        ["/usr/bin/bash", "-s"],
        input=source + "configure_services\n",
        capture_output=True,
        text=True,
        check=False,
        timeout=5,
    )


@pytest.mark.parametrize("fixture_root", ["", "opt/jfm/.agents"])
def test_bootstrap_registers_optional_programs_without_spawning_them(tmp_path, fixture_root):
    tmp_path = tmp_path / fixture_root
    result = bootstrap_fixture(tmp_path)
    check.assertEqual(result.returncode, 0, result.stderr)
    programs = {path.stem for path in (tmp_path / "run/jfm/supervisor.d").iterdir()}
    check.assertEqual(programs, {"broker", "manager", "certificate", "clamav"})
    for program in programs:
        check.assertEqual((tmp_path / f"run/jfm/supervisor.d/{program}.conf").read_text(), program)
    config = configparser.ConfigParser()
    config.read(ROOTFS / "etc/jfm/supervisor/clamav.conf")
    check.assertFalse(config.getboolean("program:freshclam", "autostart"))
    check.assertFalse(config.getboolean("program:clamd", "autostart"))


@pytest.mark.parametrize("missing", ["app/broker/main.py", "app/manager/main.py", "app/certificates/main.py"])
@pytest.mark.parametrize("fixture_root", ["", "opt/jfm/.agents"])
def test_bootstrap_refuses_missing_control_plane(tmp_path, missing, fixture_root):
    tmp_path = tmp_path / fixture_root
    result = bootstrap_fixture(tmp_path, missing=missing)
    check.assertNotEqual(result.returncode, 0)
    check.assertIn("Missing", result.stderr)
    check.assertIn(missing, result.stderr)
    check.assertIn(str(tmp_path / "opt/jfm" / missing), result.stderr)


@pytest.mark.parametrize(
    "content",
    [None, "", "{}", '{"engines": {}}', '{"engines": {"kumomta": {"version": 1}, "dovecot": {}, "rspamd": {}}}'],
)
def test_broker_does_not_start_without_engine_versions(tmp_path, content):
    artifacts = tmp_path / "engine-artifacts.json"
    if content is not None:
        artifacts.write_text(content)
    with pytest.raises(EngineVersionsError):
        engine_versions(artifacts)


@pytest.mark.parametrize(
    ("mount", "accepted"),
    [
        ("rw,nosuid,nodev,noexec - tmpfs tmpfs rw,size=65536k", True),
        ("rw,nosuid,nodev,noexec - tmpfs tmpfs rw", False),
        ("rw,nosuid,nodev,noexec - tmpfs tmpfs rw,size=4194304k", False),
        ("rw,nosuid,nodev - tmpfs tmpfs rw,size=65536k", False),
        ("rw,nosuid,nodev,noexec - ext4 /dev/sda rw", False),
        (None, False),
    ],
)
def test_bootstrap_requires_a_limited_staging_mount(tmp_path, mount, accepted):
    table = tmp_path / "mountinfo"
    table.write_text("" if mount is None else f"36 25 0:32 / /var/lib/jfm/staging {mount}\n")
    source = (ROOTFS / "usr/local/sbin/jfm-start").read_text().removesuffix('main "$@"\n')
    result = subprocess.run(
        ["/usr/bin/bash", "-s"],
        input=source.replace("/proc/self/mountinfo", str(table)) + "require_staging_limit\n",
        capture_output=True,
        text=True,
        check=False,
        timeout=5,
    )
    check.assertEqual(result.returncode == 0, accepted, result.stderr)


def test_bootstrap_claims_the_volume_before_populating_it():
    source = (ROOTFS / "usr/local/sbin/jfm-start").read_text().removesuffix('main "$@"\n')
    source = source.replace("/usr/local/bin/python3", "claim").replace("exec /usr/local/bin/supervisord", "true")
    names = (
        "require_staging_limit",
        "claim",
        "create_directories",
        "write_limits",
        "create_bridge_identity",
        "create_scan_identity",
        "create_secrets",
    )
    for name in (*names, "configure_services", "start_supervisor"):
        source += f"\n{name}() {{ echo {name}; }}\n"
    result = subprocess.run(
        ["/usr/bin/bash", "-s"], input=source + "main\n", capture_output=True, text=True, check=False, timeout=5
    )
    check.assertEqual(result.returncode, 0, result.stderr)
    steps = result.stdout.split()
    check.assertLess(steps.index("claim"), steps.index("create_directories"))
    check.assertLess(steps.index("create_directories"), steps.index("create_bridge_identity"))
    check.assertLess(steps.index("create_bridge_identity"), steps.index("start_supervisor"))


def test_the_memory_ledger_directory_belongs_to_kumod_alone():
    source = (ROOTFS / "usr/local/sbin/jfm-start").read_text().removesuffix('main "$@"\n')
    source += '\nmake_dir() { echo "$@"; }\ncreate_directories\n'
    result = subprocess.run(
        ["/usr/bin/bash", "-s"], input=source, capture_output=True, text=True, check=False, timeout=5
    )
    check.assertEqual(result.returncode, 0, result.stderr)
    check.assertIn("0700 kumod kumod /run/jfm/kumo-ledger", result.stdout.splitlines())


@pytest.mark.parametrize("kind", ["absent", "owned", "foreign", "link", "file"])
def test_bootstrap_takes_over_no_foreign_state_directory(tmp_path, kind):
    path = tmp_path / "manager"
    if kind in ("owned", "foreign"):
        path.mkdir()
    elif kind == "link":
        path.symlink_to(tmp_path)
    elif kind == "file":
        path.touch()
    owner = "no-such-owner" if kind == "foreign" else pwd.getpwuid(os.getuid()).pw_name
    source = (ROOTFS / "usr/local/sbin/jfm-start").read_text().removesuffix('main "$@"\n')
    source = source.replace("/var/lib/jfm", str(tmp_path))
    source += f"\ninstall() {{ echo installed; }}\nmake_dir 0700 {shlex.quote(owner)} group {shlex.quote(str(path))}\n"
    result = subprocess.run(
        ["/usr/bin/bash", "-s"], input=source, capture_output=True, text=True, check=False, timeout=5
    )
    accepted = kind in ("absent", "owned")
    check.assertEqual(result.returncode == 0, accepted, result.stderr)
    check.assertEqual("installed" in result.stdout, accepted)


def test_supervisor_starts_behind_the_web_listener_launcher():
    source = (ROOTFS / "usr/local/sbin/jfm-start").read_text().removesuffix('main "$@"\n')
    source = source.replace("/usr/local/bin/python3", "printf '%s\\n'")
    result = subprocess.run(
        ["/usr/bin/bash", "-s"],
        input=source + "start_supervisor\n",
        capture_output=True,
        text=True,
        check=False,
        timeout=5,
    )
    check.assertEqual(result.returncode, 0, result.stderr)
    arguments = result.stdout.split()
    check.assertTrue((ROOT / Path(arguments[3]).relative_to("/opt/jfm")).is_file())
    check.assertEqual(arguments[4:], ["/usr/local/bin/supervisord", "-c", "/etc/jfm/supervisord.conf"])
