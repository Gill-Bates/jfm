//
// playwright.config.mjs
// Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
// SPDX-License-Identifier: MPL-2.0
//

// Adapted from dms-manager playwright.config.mjs, MPL-2.0, Copyright (C) 2026 Gill-Bates
import { tmpdir } from "node:os";
import { mkdtempSync } from "node:fs";
import { join } from "node:path";
import { defineConfig, devices } from "@playwright/test";

// Chromium unless JFM_BROWSERS selects others.
const ENGINES = { chromium: devices["Desktop Chrome"], firefox: devices["Desktop Firefox"] };
const wanted = (process.env.JFM_BROWSERS ?? "chromium").split(",");
if (wanted.some((name) => !(name in ENGINES))) throw new Error(`Unsupported JFM_BROWSERS: ${wanted}`);

export default defineConfig({
	testDir: "tests/management/browser",
	outputDir: mkdtempSync(join(tmpdir(), "jfm-browser-results-")),
	workers: 1,
	retries: 0,
	forbidOnly: Boolean(process.env.CI),
	reporter: [["list"]],
	use: {
		locale: "de-DE",
		timezoneId: "UTC",
		ignoreHTTPSErrors: true,
		trace: "retain-on-failure",
		screenshot: "only-on-failure",
	},
	projects: wanted.map((name) => ({ name, use: { ...ENGINES[name] } })),
});
