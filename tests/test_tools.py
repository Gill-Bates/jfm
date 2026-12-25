#!/usr/bin/env python3
#
# tests/test_tools.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""The test wrapper and its budget script, run as processes."""

import asyncio
import importlib.util
import json
import os
import re
import shutil
from pathlib import Path
from unittest import TestCase

import pytest

check = TestCase()
ROOT = Path(__file__).resolve().parents[1]


async def stop_after_ready(command: tuple[str, ...], env: dict[str, str]) -> int:
    """SIGTERM the wrapper once its command runs; the output ends only when no child holds the pipe."""
    process = await asyncio.create_subprocess_exec(*command, env=env, stdout=asyncio.subprocess.PIPE)
    check.assertEqual(await asyncio.wait_for(process.stdout.readline(), 30), b"ready\n")
    process.terminate()
    await asyncio.wait_for(process.communicate(), 15)
    return process.returncode


def test_an_interrupted_wrapper_leaves_no_watchdog_sleep_behind(tmp_path):
    env = {name: value for name, value in os.environ.items() if name != "JFM_RUN_LIMITED"}
    env |= {"JFM_TEST_LOCK_DIR": str(tmp_path / "locks"), "JFM_TEST_CGROUP": "off", "JFM_TEST_LOAD_WAIT": "0"}
    command = (str(ROOT / "tools/run-limited.sh"), "sh", "-c", "trap 'exit 0' TERM; echo ready; sleep 30 & wait")
    check.assertEqual(asyncio.run(stop_after_ready(command, env)), 143)


async def output(*command: str) -> bytes:
    process = await asyncio.create_subprocess_exec(*command, stdout=asyncio.subprocess.PIPE)
    data, _ = await asyncio.wait_for(process.communicate(), 30)
    check.assertEqual(process.returncode, 0)
    return data


def test_the_budget_script_also_runs_through_a_symlink(tmp_path):
    link = tmp_path / "budget.mjs"
    link.symlink_to(ROOT / "tools/test-budget.mjs")
    check.assertIn(b"slots=", asyncio.run(output(shutil.which("node"), str(link))))


@pytest.mark.parametrize(
    ("changed", "selected"),
    [
        ("tools/private_wheels.py", True),
        ("docker/Dockerfile.wheels", True),
        ("app/manager/main.py", True),
        ("tests/poc/image/test_health.py", True),
        ("tools/test-budget.mjs", False),
        ("README.md", False),
        ("tools/private_wheels.py.bak", False),
    ],
)
def test_image_jobs_are_selected_for_actual_build_inputs(changed, selected):
    workflow = (ROOT / ".github/workflows/ci.yml").read_text()
    selector = workflow.split("      - name: Compare with the base\n", 1)[1].split("\n  image:", 1)[0]
    expression = re.search(r"grep -qE '([^']+)'", selector).group(1)
    check.assertEqual(re.search(expression, changed) is not None, selected)


def test_ci_regression_selects_every_application_test_group():
    workflow = (ROOT / ".github/workflows/ci.yml").read_text()
    command = workflow.split("      - name: Runtime regression tests\n", 1)[1].split("\n\n", 1)[0]
    for package in (ROOT / "app").iterdir():
        tests = ROOT / "tests" / package.name
        if (package / "__init__.py").is_file() and tests.is_dir():
            check.assertIn(f"tests/{package.name}", command.split())


def source_evaluator():
    spec = importlib.util.spec_from_file_location("ci_checks", ROOT / "tools/ci-checks.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.evaluate_source_report


@pytest.mark.parametrize(("secrets", "failures"), [(0, 0), (1, 0), (0, 1)])
def test_source_security_counts_findings_without_requiring_clean_secret_results(secrets, failures):
    result = {"Target": "docker/Dockerfile", "Class": "config", "MisconfSummary": {"Failures": failures}}
    if secrets:
        result["Secrets"] = [{}] * secrets
    scan_log = "Secret scanning is enabled\nMisconfiguration scanning is enabled"
    check.assertEqual(source_evaluator()({"Results": [result]}, scan_log, {"docker/Dockerfile"}), (secrets, failures))


@pytest.mark.parametrize(
    ("report", "scan_log"),
    [
        ({}, "Secret scanning is enabled\nMisconfiguration scanning is enabled"),
        ({"Results": None}, "Secret scanning is enabled\nMisconfiguration scanning is enabled"),
        ({}, "No enabled scanners found"),
        ({}, "Falling back to embedded checks"),
        ({}, "Secret scanning is enabled"),
        (
            {"Results": [{"Class": "config", "Target": "docker/Dockerfile"}]},
            "Secret scanning is enabled\nMisconfiguration scanning is enabled",
        ),
    ],
)
def test_source_security_rejects_missing_coverage_and_broken_scanners(report, scan_log):
    with pytest.raises((ValueError, TypeError)):
        source_evaluator()(report, scan_log, {"docker/Dockerfile"})


@pytest.mark.parametrize("directive", ["# trivy:ignore:DS-0002", "  # TRIVY:IGNORE:DS-0002"])
def test_source_security_rejects_inline_suppressions(tmp_path, directive):
    spec = importlib.util.spec_from_file_location("ci_checks", ROOT / "tools/ci-checks.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    (tmp_path / ".trivyignore").touch()
    docker = tmp_path / "docker"
    docker.mkdir()
    (docker / "Dockerfile").write_text(f"FROM scratch\n{directive}\n")
    (docker / "Dockerfile.wheels").write_text("FROM scratch\n")
    with pytest.raises(ValueError, match="inline Trivy suppressions"):
        module.source_inputs(tmp_path, tmp_path / "output")


@pytest.mark.parametrize(
    "ignored",
    [
        {"MisconfSummary": {"Failures": 0, "Exceptions": 1}},
        {"Misconfigurations": [{"Status": "EXCEPTION"}]},
        {"ExperimentalModifiedFindings": [{"Type": "misconfig"}]},
        {"IgnoredFindings": [{}]},
    ],
)
def test_source_security_rejects_ignored_report_findings(ignored):
    result = {"Target": "docker/Dockerfile", "Class": "config", "MisconfSummary": {"Failures": 0}} | ignored
    scan_log = "Secret scanning is enabled\nMisconfiguration scanning is enabled"
    with pytest.raises(ValueError, match=r"no .*findings|no configuration exceptions"):
        source_evaluator()({"Results": [result]}, scan_log, {"docker/Dockerfile"})


def test_source_security_accepts_only_approved_rule_and_path_pairs():
    findings = [
        {"ID": "DS-0002", "Status": "FAIL"},
        {"ID": "DS-0007", "Status": "FAIL"},
    ]
    result = {
        "Target": "docker/Dockerfile",
        "Class": "config",
        "MisconfSummary": {"Failures": 2},
        "Misconfigurations": findings,
    }
    log = "Secret scanning is enabled\nMisconfiguration scanning is enabled"
    accepted = {("docker/Dockerfile", "DS-0002"), ("docker/Dockerfile.wheels", "DS-0007")}
    check.assertEqual(source_evaluator()({"Results": [result]}, log, {"docker/Dockerfile"}, accepted), (0, 1))
    check.assertEqual(result["MisconfSummary"]["Failures"], 2)
    check.assertEqual(len(result["Misconfigurations"]), 2)


@pytest.mark.parametrize(
    "change",
    [{}, {"id": "DS-0007"}, {"paths": ["docker/other"]}, {"expired_at": "2020-01-01"}, {"statement": ""}],
)
def test_source_security_validates_exception_authority_and_expiry(tmp_path, change):
    spec = importlib.util.spec_from_file_location("ci_checks", ROOT / "tools/ci-checks.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    entry = {
        "id": "DS-0002",
        "paths": ["docker/Dockerfile"],
        "expired_at": "2027-03-31",
        "statement": "User approved 2026-12-25: the bootstrap requires root.",
    } | change
    (tmp_path / ".trivyignore.yaml").write_text(json.dumps({"misconfigurations": [entry]}))
    if change:
        with pytest.raises(ValueError):
            module.source_exceptions(tmp_path, {"docker/Dockerfile"})
    else:
        check.assertEqual(module.source_exceptions(tmp_path, {"docker/Dockerfile"}), {("docker/Dockerfile", "DS-0002")})
