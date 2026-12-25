//
// tests/management/browser/fixtures.mjs
// Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
// SPDX-License-Identifier: MPL-2.0
//

// Adapted from dms-manager tests/layout/browser/support.mjs, MPL-2.0, Copyright (C) 2026 Gill-Bates
import { execFileSync, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { createInterface } from "node:readline";
import AxeBuilder from "@axe-core/playwright";
import { test as base, expect } from "@playwright/test";

export const TOKEN = "T".repeat(43);
export const PASSWORD = randomBytes(18).toString("base64url");
const ROOT = resolve(import.meta.dirname, "../../..");

export const test = base.extend({
	// One manager with an empty database per test.
	manager: async ({ browserName }, use) => {
		const folder = mkdtempSync(join(tmpdir(), `jfm-${browserName}-`));
		execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=127.0.0.1",
			"-keyout", join(folder, "key.pem"), "-out", join(folder, "cert.pem")], { stdio: "ignore" });
		const server = spawn(join(ROOT, ".venv/bin/python"), ["-m", "tests.management.browser.server", folder],
			{ cwd: ROOT, stdio: ["pipe", "pipe", "inherit"] });
		const closed = new Promise((done) => server.once("exit", done));
		const lines = createInterface({ input: server.stdout })[Symbol.asyncIterator]();
		const url = (await lines.next()).value;
		if (!url) throw new Error(`The test manager exited with ${await closed} before it reported its URL`);
		const steer = async (command) => {
			server.stdin.write(`${command}\n`);
			await lines.next();
		};
		await use({ url, steer });
		server.stdin.end();
		await closed;
		rmSync(folder, { recursive: true, force: true });
	},
	baseURL: async ({ manager }, use) => use(manager.url),
	// Every test fails on a CSP violation, a page error or an unexpected console error.
	page: async ({ page }, use) => {
		const problems = [];
		await page.exposeFunction("reportViolation", (text) => problems.push(text));
		await page.addInitScript(() => document.addEventListener("securitypolicyviolation",
			(event) => window.reportViolation(`CSP ${event.violatedDirective} ${event.blockedURI}`)));
		page.on("pageerror", (error) => problems.push(error.message));
		page.on("console", (message) => {
			// Browsers log refused API answers as errors; those statuses are asserted by the tests.
			if (message.type() === "error" && !/status of (401|403|409|422|429|503)/.test(message.text())) problems.push(message.text());
		});
		await use(page);
		expect(problems).toEqual([]);
	},
});

export async function claim(page) {
	await page.goto("/claim");
	await page.getByLabel("One-time token").fill(TOKEN);
	await page.getByLabel("Administrator name").fill("admin");
	await page.getByLabel("Password", { exact: true }).fill(PASSWORD);
	await page.getByLabel("Repeat password").fill(PASSWORD);
	await page.getByRole("button", { name: "Claim" }).click();
	await expect(page.getByText("The administrator was created")).toBeVisible();
}

export async function signIn(page, password = PASSWORD) {
	await page.getByLabel("Name").fill("admin");
	await page.getByLabel("Password").fill(password);
	await page.getByRole("button", { name: "Sign in" }).click();
}

export async function scan(page) {
	const result = await new AxeBuilder({ page }).analyze();
	expect(result.violations.map((violation) => `${violation.id}: ${violation.nodes.map((node) => node.target)}`)).toEqual([]);
}

export { expect };
