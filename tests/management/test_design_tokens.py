#!/usr/bin/env python3
#
# tests/management/test_design_tokens.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""DC-TOK and DC-A11Y: canonical palette, conservative sRGB overlap and real lint rejection."""

import json
import re
import shutil
import subprocess
import unittest
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SHORT_HEX_LENGTH = 3
SRGB_LINEAR_THRESHOLD = 0.04045
check = unittest.TestCase()
# Independently literal expectations from DESIGN.md 4.2, light then dark.
PALETTE = {
    "canvas": ("f3f7fa", "0b1017"),
    "chrome": ("ffffff", "080c10"),
    "surface": ("ffffff", "080c10"),
    "field": ("ffffff", "0c1117"),
    "surface-muted": ("eaf1f5", "111820"),
    "surface-pressed": ("dce7ed", "18222c"),
    "divider": ("d5e1e8", "16202a"),
    "border": ("64748b", "6b7f99"),
    "text": ("0b1017", "ffffff"),
    "text-muted": ("4b5563", "9ca3af"),
    "accent": ("0e6a84", "22d3ee"),
    "action-primary-bg": ("0e6a84", "22d3ee"),
    "action-primary-fg": ("ffffff", "001f26"),
    "action-primary-hover-bg": ("155e75", "67e8f9"),
    "action-primary-active-bg": ("164e63", "a5f3fc"),
    "focus": ("0e6a84", "22d3ee"),
    "success-fg": ("0e6a84", "22d3ee"),
    "warning-fg": ("7c5300", "fbbf24"),
    "danger-fg": ("b91c1c", "f87171"),
    "info-fg": ("20558e", "a9cffa"),
    "neutral-fg": ("3f4958", "c3cad5"),
    "success-bg": ("e7f0f3", "0c282f"),
    "warning-bg": ("f2eee6", "2a2513"),
    "danger-bg": ("f8e8e8", "2a1a1e"),
    "info-bg": ("e9eef4", "1f2731"),
    "neutral-bg": ("ecedee", "22272c"),
}
OVERLAYS = {
    "glow-strong": (("0e7490", 5), ("22d3ee", 11)),
    "glow-soft": (("0e7490", 2), ("22d3ee", 4)),
    "grid-line": (("0b1017", 3.5), ("ffffff", 2.4)),
}


@pytest.fixture(scope="module")
def tokens():
    source = (ROOT / "app/manager/static/css/tokens.css").read_text()
    return dict(re.findall(r"(--[\w-]+):\s*([^;]+);", source))


def rgb(value):
    value = value.lstrip("#")
    if len(value) == SHORT_HEX_LENGTH:
        value = "".join(channel * 2 for channel in value)
    return tuple(int(value[offset : offset + 2], 16) / 255 for offset in (0, 2, 4))


def contrast(first, second):
    def luminance(color):
        linear = [
            channel / 12.92 if channel <= SRGB_LINEAR_THRESHOLD else ((channel + 0.055) / 1.055) ** 2.4
            for channel in color
        ]
        return sum(channel * weight for channel, weight in zip(linear, (0.2126, 0.7152, 0.0722), strict=True))

    high, low = sorted((luminance(first), luminance(second)), reverse=True)
    return (high + 0.05) / (low + 0.05)


def composite(foreground, alpha, background):
    return tuple(front * alpha + back * (1 - alpha) for front, back in zip(foreground, background, strict=True))


def test_canonical_palette_and_overlay_strength(tokens):
    for name, expected in PALETTE.items():
        pair = re.fullmatch(r"light-dark\((#[\da-f]+),\s*(#[\da-f]+)\)", tokens[f"--color-{name}"])
        check.assertIsNotNone(pair, name)
        check.assertEqual(tuple(rgb(value) for value in pair.groups()), tuple(rgb(value) for value in expected), name)
    for name, expected in OVERLAYS.items():
        layers = re.findall(r"color-mix\(in srgb, (#[\da-f]+) ([\d.]+)%, transparent\)", tokens[f"--color-{name}"])
        check.assertEqual(
            tuple((rgb(color), float(alpha)) for color, alpha in layers),
            tuple((rgb(color), alpha) for color, alpha in expected),
            name,
        )


@pytest.mark.parametrize("theme", (0, 1), ids=("light", "dark"))
def test_text_controls_primary_and_tints_keep_contrast(tokens, theme):
    def color(name):
        return rgb(re.findall(r"#[\da-f]+", tokens[f"--color-{name}"])[theme])

    backdrop = color("canvas")
    # CSS paints the first layer on top: both grid lines, then soft glow, then strong glow.
    for name in ("grid-line", "grid-line", "glow-soft", "glow-strong"):
        layer = re.findall(r"(#[\da-f]+) ([\d.]+)%", tokens[f"--color-{name}"])[theme]
        backdrop = composite(rgb(layer[0]), float(layer[1]) / 100, backdrop)
    grounds = [backdrop, *(color(name) for name in ("surface", "field", "surface-muted", "surface-pressed", "chrome"))]
    for name in ("text", "text-muted", "accent", "success-fg", "warning-fg", "danger-fg", "info-fg", "neutral-fg"):
        for ground in grounds:
            check.assertGreaterEqual(contrast(color(name), ground), 4.5, name)
    for name in ("border", "focus"):
        for ground in grounds:
            check.assertGreaterEqual(contrast(color(name), ground), 3, name)
    for name in ("action-primary-bg", "action-primary-hover-bg", "action-primary-active-bg"):
        check.assertGreaterEqual(contrast(color("action-primary-fg"), color(name)), 4.5, name)
    for kind in ("success", "warning", "danger", "info", "neutral"):
        check.assertGreaterEqual(contrast(color(f"{kind}-fg"), color(f"{kind}-bg")), 4.5, kind)


def test_typography_is_shared_without_replacing_the_font(tokens):
    for name, expected in {
        "font-size-page-title": "1.5rem",
        "font-size-body": "0.875rem",
        "font-size-label": "0.8125rem",
        "font-size-input": "1rem",
        "font-size-caps": "0.75rem",
        "line-height-body": "1.45",
        "line-height-heading": "1.3",
        "line-height-tight": "1.35",
        "content-max-width": "85rem",
        "choice-size": "1.25rem",
        "focus-width": "3px",
        "focus-offset": "3px",
    }.items():
        check.assertEqual(tokens[f"--{name}"], expected, name)
    check.assertEqual(tokens["--font-sans"], '"IBM Plex Sans", system-ui, sans-serif')


def test_stylelint_rejects_whole_value_and_breakpoint_bypasses():
    script = """
import stylelint from 'stylelint';
import config from './stylelint.config.mjs';
const samples = [
  ['font-family: Arial', 'declaration-property-value-allowed-list'],
  ['font-size: calc(var(--font-size-body) + 1px)', 'declaration-property-value-allowed-list'],
  ['font: 1rem Arial', 'declaration-property-value-allowed-list'],
  ['padding: calc(var(--space-1) + 1px)', 'declaration-property-value-allowed-list'],
  ['border-radius: 50%', 'declaration-property-value-allowed-list'],
  ['box-shadow: 0 0 var(--space-1) currentcolor', 'declaration-property-value-allowed-list'],
  ['z-index: 4', 'declaration-property-value-allowed-list'],
  ['color: #fff', 'color-no-hex'],
  ['@media (width <= 49rem) { .sample { display: block; } }', 'media-feature-name-value-allowed-list'],
  ['@media (width <= 768px) { .sample { display: block; } }', 'media-feature-name-value-allowed-list'],
];
const found = [];
for (const [sample, rule] of samples) {
  const code = sample.startsWith('@') ? sample : `.sample { ${sample}; }`;
  const result = await stylelint.lint({ code, codeFilename: 'app/manager/static/css/sample.css', config });
  found.push({ sample, rule, rejected: result.results[0].warnings.some(w => w.rule === rule) });
}
for (const code of [
  '.sample { font: inherit; font-family: var(--font-sans); font-size: var(--font-size-body); ' +
    'padding: 0 var(--space-1); }',
  '@media (width <= 48rem) { .sample { display: block; } }',
  '@media (forced-colors: active) { .sample { color: Highlight; } }',
]) {
  const result = await stylelint.lint({ code, codeFilename: 'app/manager/static/css/sample.css', config });
  found.push({ sample: code, accepted: !result.errored });
}
console.log(JSON.stringify(found));
"""
    # Fixed local Node/Stylelint API, no shell, downloads or caller-supplied executable/arguments.
    node = shutil.which("node")
    check.assertIsNotNone(node, "The project Node.js runtime is required for its Stylelint gate")
    result = subprocess.run(  # noqa: S603
        [node, "--input-type=module", "-e", script],
        cwd=ROOT,
        check=True,
        text=True,
        capture_output=True,
        timeout=30,
    )
    for sample in json.loads(result.stdout):
        check.assertTrue(sample.get("rejected", sample.get("accepted")), sample)
