//
// tests/first_testrun/playwright.config.mjs
// Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
// SPDX-License-Identifier: MPL-2.0
//

import { defineConfig } from "@playwright/test";

export default defineConfig({
	testDir: ".",
	testMatch: "closed-mail.spec.mjs",
	forbidOnly: true,
	fullyParallel: false,
	workers: 1,
	retries: 0,
	timeout: 180_000,
	expect: { timeout: 15_000 },
	reporter: "list",
	outputDir: `${process.env.JFM_FIRST_OUTPUT}/playwright`,
	use: {
		baseURL: process.env.JFM_FIRST_URL,
		trace: "off", screenshot: "off", video: "off",
		launchOptions: { args: [`--host-resolver-rules=MAP localhost ${process.env.JFM_FIRST_IP}`] },
	},
	projects: [{ name: "chromium", use: { browserName: "chromium" } }],
});
