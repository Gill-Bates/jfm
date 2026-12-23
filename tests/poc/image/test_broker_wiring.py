#!/usr/bin/env python3
#
# tests/poc/image/test_broker_wiring.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Exercise production path configuration and bootstrap includes without host provisioning."""

import configparser
import json
import shlex
import subprocess
import unittest
from pathlib import Path
from types import SimpleNamespace

import pytest
from jfm_broker.service import EngineVersionsError, engine_versions, image_config

ROOT = Path(__file__).resolve().parents[3]
ROOTFS = ROOT / "docker/rootfs"
check = unittest.TestCase()


def test_image_paths_are_persistent_and_groups_match_image(monkeypatch):
    groups = {
        "g-broker": 11001,
        "g-proj-rspamd": 11006,
        "g-proj-kumo": 11011,
        "g-proj-dovecot": 11012,
    }
    monkeypatch.setattr("jfm_broker.service.grp.getgrnam", lambda name: SimpleNamespace(gr_gid=groups[name]))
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
    check.assertEqual(config.service_readiness_sockets, {"clamav": Path("/run/jfm/clamd/clamd.sock")})


@pytest.mark.parametrize("program", ["broker", "manager"])
def test_supervisor_command_points_at_a_real_isolated_entrypoint(program):
    config = configparser.ConfigParser()
    config.read(ROOTFS / f"etc/jfm/supervisor/{program}.conf")
    command = shlex.split(config[f"program:{program}"]["command"])
    check.assertEqual(command[:4], ["/usr/local/bin/python3", "-I", "-u", "-B"])
    entrypoint = ROOT / Path(command[4]).relative_to("/opt/jfm")
    check.assertTrue(entrypoint.is_file(), str(entrypoint))
    check.assertEqual(config[f"program:{program}"]["user"], "root" if program == "broker" else "jfm-manager")


def bootstrap_fixture(tmp_path, *, clamav="disabled", missing=None):
    source = (ROOTFS / "usr/local/sbin/jfm-start").read_text().removesuffix('main "$@"\n')
    for prefix in ("/var/lib/jfm", "/run/jfm", "/opt/jfm", "/etc/jfm"):
        source = source.replace(prefix, str(tmp_path / prefix.lstrip("/")))
    for entrypoint in ("runtime/broker/main.py", "management/main.py"):
        if entrypoint != missing:
            path = tmp_path / "opt/jfm" / entrypoint
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch()
    config = tmp_path / "etc/jfm/supervisor"
    config.mkdir(parents=True)
    for program in ("broker", "manager", "clamav"):
        (config / f"{program}.conf").write_text(program)
    intent = tmp_path / "var/lib/jfm/state/service/clamav"
    intent.parent.mkdir(parents=True)
    intent.write_text(clamav)
    return subprocess.run(
        ["/usr/bin/bash", "-s"],
        input=source + "configure_services\n",
        capture_output=True,
        text=True,
        check=False,
        timeout=5,
    )


@pytest.mark.parametrize("clamav", ["enabled", "disabled"])
def test_bootstrap_registers_optional_programs_without_spawning_them(tmp_path, clamav):
    result = bootstrap_fixture(tmp_path, clamav=clamav)
    check.assertEqual(result.returncode, 0, result.stderr)
    programs = {path.stem for path in (tmp_path / "run/jfm/supervisor.d").iterdir()}
    check.assertEqual(programs, {"broker", "manager", "clamav"})
    config = configparser.ConfigParser()
    config.read(ROOTFS / "etc/jfm/supervisor/clamav.conf")
    check.assertFalse(config.getboolean("program:freshclam", "autostart"))
    check.assertFalse(config.getboolean("program:clamd", "autostart"))


@pytest.mark.parametrize("missing", ["runtime/broker/main.py", "management/main.py"])
def test_bootstrap_refuses_missing_control_plane(tmp_path, missing):
    result = bootstrap_fixture(tmp_path, missing=missing)
    check.assertNotEqual(result.returncode, 0)
    check.assertIn("Missing", result.stderr)
    check.assertIn(missing, result.stderr)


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
