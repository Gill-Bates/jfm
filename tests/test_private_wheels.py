#!/usr/bin/env python3
#
# tests/test_private_wheels.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""The reused private wheel contract binds metadata, file set and content to the lock."""

import importlib.util
import re
import subprocess
import textwrap
import unittest
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("private_wheels", ROOT / "tools/private_wheels.py")
private_wheels = importlib.util.module_from_spec(spec)
spec.loader.exec_module(private_wheels)
check = unittest.TestCase()
WHEEL = "gillbates_demo-1.2.3-cp314-cp314-linux_x86_64.whl"


@pytest.fixture
def artifact(tmp_path):
    lock = tmp_path / "uv.lock"
    source = "https://github.com/example/libraries.git?subdirectory=packages%2Fdemo&rev=gillbates-demo-v1.2.3#abc123"
    lock.write_text(f"""[[package]]
name = "gillbates-demo"
version = "1.2.3"
source = {{ git = "{source}" }}
""")
    root = tmp_path / "artifact"
    (root / "wheels").mkdir(parents=True)
    (root / "checker").mkdir()
    for name in private_wheels.CHECKER_FILES:
        (root / "checker" / name).write_text("# synthetic checker\n")
    with zipfile.ZipFile(root / "wheels" / WHEEL, "w") as archive:
        archive.writestr("gillbates_demo-1.2.3.dist-info/METADATA", "Name: gillbates-demo\nVersion: 1.2.3\n")
    private_wheels.seal(root)
    return root, lock


def test_verified_artifact_returns_exactly_the_locked_wheel(artifact):
    root, lock = artifact
    check.assertEqual(private_wheels.verify(root, lock, "gillbates-"), [str(root / "wheels" / WHEEL)])


@pytest.mark.parametrize("fault", ["missing-wheel", "changed-wheel", "changed-checker", "unlisted-file"])
def test_corrupted_or_incomplete_artifact_is_refused(artifact, fault):
    root, lock = artifact
    if fault == "missing-wheel":
        (root / "wheels" / WHEEL).unlink()
    elif fault == "changed-wheel":
        (root / "wheels" / WHEEL).write_bytes(b"changed")
    elif fault == "changed-checker":
        (root / "checker/check_private_packages.py").write_text("changed")
    else:
        (root / "unlisted").write_bytes(b"unexpected")
    with pytest.raises(ValueError):
        private_wheels.verify(root, lock, "gillbates-")


def test_wheel_metadata_cannot_claim_another_version(artifact):
    root, lock = artifact
    with zipfile.ZipFile(root / "wheels" / WHEEL, "w") as archive:
        archive.writestr("gillbates_demo-1.2.3.dist-info/METADATA", "Name: gillbates-demo\nVersion: 1.2.2\n")
    private_wheels.seal(root)
    with pytest.raises(ValueError, match="METADATA declares"):
        private_wheels.verify(root, lock, "gillbates-")


def test_manifest_and_lock_use_the_approved_release_commit():
    requirements = private_wheels.requirements(ROOT / "uv.lock", ROOT / "pyproject.toml", "gillbates-")
    commits = [re.search(r"@([0-9a-f]{40})#", requirement)[1] for requirement in requirements]
    check.assertEqual(
        sorted(commits), ["8862022d2534851f330af842b01e267924bd64ee", "d12c418a56ce09e1ecd542dd84031bb6d118d6ee"]
    )


def test_private_wheel_builder_and_runtime_share_the_python_base():
    pattern = re.compile(r"^ARG PYTHON_BASE=(\S+@sha256:[0-9a-f]{64})$", re.MULTILINE)
    runtime = pattern.search((ROOT / "docker/Dockerfile").read_text())
    builder = pattern.search((ROOT / "docker/Dockerfile.wheels").read_text())
    check.assertIsNotNone(runtime)
    check.assertIsNotNone(builder)
    check.assertEqual(runtime[1], builder[1])


def test_ci_builds_each_private_variant_once_and_consumers_verify_the_same_artifact():
    workflow = (ROOT / ".github/workflows/ci.yml").read_text()
    jobs = dict(re.findall(r"^  ([a-z][a-z-]*):\n(.*?)(?=^  [a-z][a-z-]*:|\Z)", workflow, re.MULTILINE | re.DOTALL))
    check.assertEqual(workflow.count("--file docker/Dockerfile.wheels --target export"), 1)
    needs = re.search(r"^    needs:[ \t]*(\[[^\]]*\]|(?:\n[ \t]+-[^\n]*)+|[^\n]+)", jobs["wheels"], re.MULTILINE)
    check.assertIsNotNone(needs)
    needs_text = "\n".join(line.partition("#")[0] for line in needs[1].splitlines()).strip()
    dependencies = {
        item.strip().removeprefix("-").strip().strip("'\"")
        for item in re.split(r",|\n", needs_text.removeprefix("[").removesuffix("]"))
    }
    check.assertTrue({"checks", "source-scan"}.issubset(dependencies), dependencies)
    check.assertIn("--secret id=python_libraries_token,env=PYTHON_LIBRARIES_TOKEN", jobs["wheels"])
    for name in ("wheels", "tests", "image"):
        check.assertIn("private-wheels-${{ matrix.arch }}-cp314", jobs[name])
        check.assertIn('tools/private_wheels.py verify "$RUNNER_TEMP/private-artifact"', jobs[name])
        check.assertIn("runner: ubuntu-26.04", jobs[name])
        check.assertIn("runner: ubuntu-26.04-arm", jobs[name])
    for name in ("tests", "image"):
        check.assertIn("wheels]", jobs[name])
        check.assertNotIn("secrets.", jobs[name])
        check.assertNotIn("Dockerfile.wheels", jobs[name])
    check.assertIn("wheels=${{ runner.temp }}/private-artifact", jobs["image"])
    check.assertIn("--only-group dev", jobs["tests"])
    check.assertIn("--no-deps --no-index", jobs["tests"])
    check.assertIn("--with pip==26.3.1", jobs["tests"])
    check.assertIn("--no-emit-package gillbates-sqlite-toolkit", jobs["checks"])
    for dependency in ("wheels", "tests"):
        check.assertIn(f"needs.{dependency}.result", jobs["image-gate"])


def test_ci_browsers_require_manual_opt_in_and_lint_stays_automatic():
    workflow = (ROOT / ".github/workflows/ci.yml").read_text()
    jobs = dict(re.findall(r"^  ([a-z][a-z-]*):\n(.*?)(?=^  [a-z][a-z-]*:|\Z)", workflow, re.MULTILINE | re.DOTALL))
    dispatch = workflow.split("  workflow_dispatch:\n", 1)[1].split("\npermissions:", 1)[0]
    check.assertRegex(dispatch, r"run-browsers:\n(?:[^\n]*\n)*?        type: boolean\n        default: false")
    condition = re.search(r"^    if: (.+)$", jobs["gui"], re.MULTILINE)[1]
    check.assertEqual(
        condition.split(), ["github.event_name", "==", "'workflow_dispatch'", "&&", "inputs.run-browsers"]
    )
    requested = re.search(r"^          GUI_REQUESTED: \$\{\{ (.+) \}\}$", jobs["image-gate"], re.MULTILINE)[1]
    check.assertEqual(requested.split(), condition.split())
    check.assertIn("npm run lint", jobs["tests"])
    check.assertLess(jobs["tests"].index("npm ci"), jobs["tests"].index("npm run lint"))
    check.assertLess(jobs["tests"].index("npm run lint"), jobs["tests"].index("Runtime regression tests"))
    check.assertNotRegex(jobs["tests"], re.compile(r"^    if:", re.MULTILINE))
    check.assertNotIn("npm run lint", jobs["gui"])


@pytest.fixture
def image_gate():
    workflow = (ROOT / ".github/workflows/ci.yml").read_text()
    script = textwrap.dedent(workflow.split("\n  image-gate:\n", 1)[1].split("        run: |\n", 1)[1])
    env = dict.fromkeys(("CHECKS", "SOURCE_SECURITY", "CHANGES", "WHEELS", "TESTS", "IMAGE"), "success")
    env |= {"GUI_REQUESTED": "false", "GUI": "skipped", "NEEDED": "true"}
    return script, env


@pytest.mark.parametrize(
    ("requested", "gui", "accepted"),
    [
        ("false", "skipped", True),
        ("false", "success", False),
        ("false", "failure", False),
        ("false", "cancelled", False),
        ("true", "success", True),
        ("true", "skipped", False),
        ("true", "failure", False),
        ("true", "cancelled", False),
    ],
)
def test_image_gate_enforces_requested_browser_result(image_gate, tmp_path, requested, gui, accepted):
    script, env = image_gate
    env |= {"GUI_REQUESTED": requested, "GUI": gui}
    result = subprocess.run(
        ["/bin/bash", "--noprofile", "--norc"], input=script, text=True, env=env, cwd=tmp_path, timeout=30, check=False
    )
    check.assertEqual(result.returncode == 0, accepted)


@pytest.mark.parametrize("dependency", ["CHECKS", "SOURCE_SECURITY", "CHANGES", "WHEELS", "TESTS", "IMAGE"])
@pytest.mark.parametrize("state", ["failure", "cancelled", "skipped"])
def test_image_gate_rejects_unsuccessful_required_jobs(image_gate, tmp_path, dependency, state):
    script, env = image_gate
    env[dependency] = state
    result = subprocess.run(
        ["/bin/bash", "--noprofile", "--norc"], input=script, text=True, env=env, cwd=tmp_path, timeout=30, check=False
    )
    check.assertNotEqual(result.returncode, 0)


def test_image_gate_allows_skipped_image_only_for_unchanged_inputs(image_gate, tmp_path):
    script, env = image_gate
    env |= {"IMAGE": "skipped", "NEEDED": "false"}
    result = subprocess.run(
        ["/bin/bash", "--noprofile", "--norc"], input=script, text=True, env=env, cwd=tmp_path, timeout=30, check=False
    )
    check.assertEqual(result.returncode, 0)


def test_manual_dispatch_without_a_base_selects_the_image_build(tmp_path):
    workflow = (ROOT / ".github/workflows/ci.yml").read_text()
    selector = workflow.split("      - name: Compare with the base\n", 1)[1].split("\n  image:", 1)[0]
    script = textwrap.dedent(selector.split("        run: |\n", 1)[1])
    output = tmp_path / "github-output"
    result = subprocess.run(
        ["/bin/bash", "--noprofile", "--norc"],
        input=script,
        text=True,
        env={"BASE": "", "GITHUB_OUTPUT": str(output), "PATH": "/usr/bin:/bin"},
        cwd=tmp_path,
        timeout=30,
        check=False,
    )
    check.assertEqual(result.returncode, 0)
    check.assertEqual(output.read_text(), "image=true\n")


def test_imports_refuses_a_module_that_comes_from_elsewhere(tmp_path, monkeypatch):
    site, elsewhere = tmp_path / "site", tmp_path / "elsewhere"
    (site / "gillbates_stray").mkdir(parents=True)
    (site / "gillbates_stray" / "native.so").write_bytes(b"")
    (elsewhere / "gillbates_stray").mkdir(parents=True)
    (elsewhere / "gillbates_stray" / "__init__.py").touch()
    (elsewhere / "gillbates_stray" / "native.py").touch()
    monkeypatch.syspath_prepend(str(elsewhere))
    with pytest.raises(ValueError, match="not from"):
        private_wheels.imports(site, "gillbates-")
