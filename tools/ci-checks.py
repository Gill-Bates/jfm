#!/usr/bin/env python3
#
# tools/ci-checks.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Verify source scan inputs and evaluate complete Trivy reports with expiring, path-scoped exceptions."""

import argparse
import json
import logging
import os
import re
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import NoReturn

AUTHOR = "Gill-Bates"
HELP_URL = "https://github.com/Gill-Bates/jfm/blob/main/.github/workflows/ci.yml"
LOGGER = logging.getLogger(__name__)


def log(message: str) -> None:
    LOGGER.info("%s", " ".join(message.splitlines()).replace("##vso[", "## vso[").replace("##[", "## ["))


def fail(message: str) -> NoReturn:
    raise ValueError(message)


def evaluate_source_report(
    report: dict, scan_log: str, expected: set[str], exceptions: set[tuple[str, str]] | None = None
) -> tuple[int, int]:
    if "falling back to embedded checks" in scan_log.lower() or "no enabled scanners found" in scan_log.lower():
        fail("Scanner infrastructure failed: fallback or no enabled scanner")
    for scanner in ("Secret", "Misconfiguration"):
        if f"{scanner} scanning is enabled" not in scan_log:
            fail(f"Scanner infrastructure failed: {scanner} scanner not confirmed")
    configs = set()
    secrets = failures = 0
    # A clean secret scan can omit Results; config coverage must still be present.
    for result in report.get("Results", []):
        if result.get("ExperimentalModifiedFindings") or result.get("IgnoredFindings"):
            fail("Source gate permits no ignored or modified findings")
        secrets += len(result.get("Secrets", []))
        if result.get("Class") == "config":
            summary = result.get("MisconfSummary", {})
            if summary.get("Exceptions", 0) or any(
                finding.get("Status") == "EXCEPTION" for finding in result.get("Misconfigurations", [])
            ):
                fail("Source gate permits no configuration exceptions")
            count = summary.get("Failures")
            if type(count) is not int or count < 0:
                fail("Scanner infrastructure failed: invalid configuration summary")
            configs.add(result["Target"])
            accepted = [
                finding
                for finding in result.get("Misconfigurations", [])
                if finding.get("Status") == "FAIL" and (result["Target"], finding.get("ID")) in (exceptions or set())
            ]
            if len(accepted) > count:
                fail("Scanner infrastructure failed: inconsistent finding count")
            for finding in accepted:
                log(f"Accepted until 2027-03-31: {result['Target']} {finding['ID']}; retained in complete report")
            count -= len(accepted)
            failures += count
    if not expected or not expected.issubset(configs):
        fail("Scanner infrastructure failed: expected Dockerfile coverage is missing")
    return secrets, failures


def source_exceptions(target: Path, expected: set[str]) -> set[tuple[str, str]]:
    # JSON is a YAML subset; the versioned file also works with Trivy's native ignore-file parser.
    entries = json.loads((target / ".trivyignore.yaml").read_text(encoding="utf-8"))
    if set(entries) != {"misconfigurations"}:
        fail("Only path-scoped misconfiguration exceptions are supported")
    approved = {
        ("docker/Dockerfile", "DS-0002"),
        ("docker/Dockerfile.wheels", "DS-0002"),
        ("docker/Dockerfile.wheels", "DS-0026"),
    }
    exceptions = set()
    for entry in entries["misconfigurations"]:
        if entry["expired_at"] != "2027-03-31" or datetime.now(UTC).date().isoformat() > entry["expired_at"]:
            fail("Source exception expired or its approved expiry changed")
        if not entry["statement"].startswith("User approved 2026-12-25:"):
            fail("Source exception requires its authorization and reason")
        for path in entry["paths"]:
            pair = (path, entry["id"])
            if path not in expected or pair not in approved or pair in exceptions:
                fail("Source exception is outside its approved rule/path scope")
            exceptions.add(pair)
    return exceptions


def source_inputs(target: Path, output: Path) -> set[str]:
    if (target / ".trivyignore").read_bytes():
        fail("Source gate permits no suppressions: .trivyignore must be empty")
    excluded = [Path(value) for value in os.environ.get("SOURCE_SCAN_SKIP_DIRS", "").split(",") if value]
    sources = [
        path.relative_to(target)
        for path in target.rglob("*")
        if path.is_file() and not any(path.relative_to(target).is_relative_to(p) for p in excluded)
    ]
    expected = {str(path) for path in sources if path.name.startswith("Dockerfile")}
    if not sources or not {"docker/Dockerfile", "docker/Dockerfile.wheels"}.issubset(expected):
        fail("Source gate requires own sources and both image Dockerfiles")
    for name in expected:
        if re.search(rb"(?im)^\s*#\s*trivy\s*:\s*ignore\b", (target / name).read_bytes()):
            fail(f"Source gate permits no inline Trivy suppressions: {name}")
    output.mkdir(parents=True, exist_ok=True)
    (output / "inputs.txt").write_text("\n".join(sorted(map(str, sources))) + "\n", encoding="utf-8")
    return expected


def main() -> int:
    sys.stdout.reconfigure(line_buffering=True)
    logging.basicConfig(format="%(levelname)s: %(message)s", level=logging.INFO, stream=sys.stdout)
    for field, value in (
        ("Script", Path(__file__).name),
        ("Description", __doc__),
        ("Version", os.environ.get("GITHUB_SHA", "unknown (not running in GitHub Actions)")),
        ("Source", "tools/ci-checks.py"),
        ("Author", AUTHOR),
        ("Help", HELP_URL),
    ):
        log(f"{field}: {value}")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("prepare", "evaluate"))
    parser.add_argument("target", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    verdict = "Source security: scanner infrastructure failed (see retained evidence)"
    try:
        expected = source_inputs(args.target, args.output)
        if args.mode == "prepare":
            return 0
        secrets, failures = evaluate_source_report(
            json.loads((args.output / "trivy.json").read_text(encoding="utf-8")),
            (args.output / "trivy.log").read_text(encoding="utf-8"),
            expected,
            source_exceptions(args.target, expected),
        )
        verdict = f"Source security: secrets={secrets}, blocking misconfigurations={failures}; complete report retained"
        log(verdict)
        return int(bool(secrets or failures))
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        log(str(exc))
        return 2
    finally:
        if args.mode == "evaluate" and (summary := os.environ.get("GITHUB_STEP_SUMMARY")):
            with Path(summary).open("a", encoding="utf-8") as stream:
                stream.write(verdict + "\n")


if __name__ == "__main__":
    sys.exit(main())
