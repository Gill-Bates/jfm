//
// tests/first_testrun/closed-mail.spec.mjs
// Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
// SPDX-License-Identifier: MPL-2.0
//

import { readFile, writeFile } from "node:fs/promises";
import { expect, test } from "@playwright/test";

const HOST = "mail.fixture.jfmfixture";
const DOMAIN = "fixture.jfmfixture";
const PASSWORD = "Closed-fixture-pass-42";

test("product GUI installs a domain, trusted certificate and receiving mailbox", async ({ page }) => {
	const evidence = process.env.JFM_FIRST_OUTPUT;
	const token = (await readFile(`${evidence}/claim-token`, "utf8")).trim();
	const certificate = await readFile(`${evidence}/chain.pem`, "utf8");
	const key = await readFile(`${evidence}/leaf.key`, "utf8");
	await page.goto("/claim");
	await page.getByLabel("One-time token").fill(token);
	await page.getByLabel("Administrator name").fill("fixture-admin");
	await page.getByLabel("Password", { exact: true }).fill(PASSWORD);
	await page.getByLabel("Repeat password").fill(PASSWORD);
	await page.getByRole("button", { name: "Claim", exact: true }).click();
	await expect(page).toHaveURL(/\/login/);
	await page.getByLabel("Name", { exact: true }).fill("fixture-admin");
	await page.getByLabel("Password", { exact: true }).fill(PASSWORD);
	await page.getByRole("button", { name: "Sign in", exact: true }).click();
	await expect(page).toHaveURL(/\/dashboard$/);
	await page.goto("/wizard");
	await page.getByLabel("Host name of the mail server").fill(HOST);
	await page.getByLabel("Mail domain", { exact: true }).fill(DOMAIN);
	await page.getByLabel("Password of the postmaster mailbox").fill(PASSWORD);
	await page.getByLabel("Responsible person").fill("Synthetic Fixture");
	await page.getByRole("button", { name: "Continue", exact: true }).click();
	await expect(page.getByRole("heading", { name: "Step 2 of 3: Certificate" })).toBeVisible();
	await page.getByRole("radio", { name: /Manually:/ }).check();
	await page.getByRole("button", { name: "Continue", exact: true }).click();
	await page.getByRole("button", { name: "Set up and start", exact: true }).click();
	await expect(page.getByRole("heading", { name: "Installed values and certificate" })).toBeVisible();
	await page.getByLabel("Certificate chain (PEM)").fill(certificate);
	await page.getByLabel("Private key (PEM)").fill(key);
	await page.getByRole("button", { name: "Upload certificate", exact: true }).click();
	await expect(page.getByText("Issued", { exact: true })).toBeVisible();
	await expect.poll(async () => {
		const status = await page.evaluate(async () => {
			const response = await fetch("/api/v1/domains");
			if (!response.ok) throw new Error(`Domain observation failed: ${response.status}`);
			return response.json();
		});
		return status.items.some((domain) => domain.name === DOMAIN && domain.effect.state === "effective");
	}).toBe(true);
	await page.getByRole("button", { name: "Finish setup and start mail", exact: true }).click();
	await expect(page.getByText("Setup finished", { exact: true })).toBeVisible();
	await expect(page.getByRole("heading", { name: "Renew certificate", exact: true })).toBeVisible();
	await page.getByLabel("Certificate chain (PEM)").fill(await readFile(`${evidence}/renewal.pem`, "utf8"));
	await page.getByLabel("Private key (PEM)").fill(await readFile(`${evidence}/renewal.key`, "utf8"));
	await page.getByRole("button", { name: "Upload certificate", exact: true }).click();
	await expect(page.getByRole("button", { name: "Upload certificate", exact: true })).toBeEnabled();
	await page.goto("/mailboxes");
	await page.getByLabel("Name before the @").fill("reader");
	await page.getByRole("button", { name: "Create mailbox", exact: true }).click();
	await expect(page.getByRole("heading", { name: `reader@${DOMAIN}`, exact: true })).toBeVisible();
	await page.getByRole("button", { name: `Set password for reader@${DOMAIN}`, exact: true }).click();
	const dialog = page.getByRole("dialog", { name: "Set password", exact: true });
	await dialog.getByLabel("New password").fill(PASSWORD);
	await dialog.getByRole("button", { name: "Set password", exact: true }).click();
	await expect(dialog).toBeHidden();
	await expect.poll(async () => {
		await page.reload();
		return page.getByRole("heading", { name: `reader@${DOMAIN}`, exact: true }).locator("..").textContent();
	}).toContain("Password set");
	await expect.poll(async () => {
		return page.evaluate(async (domainName) => {
			const domains = await fetch("/api/v1/domains").then((response) => response.json());
			const domain = domains.items.find((item) => item.name === domainName);
			const mailboxes = await fetch(`/api/v1/domains/${domain.id}/mailboxes`).then((response) => response.json());
			return mailboxes.items.some((mailbox) => mailbox.address === `reader@${domainName}` && mailbox.effect.state === "effective");
		}, DOMAIN);
	}).toBe(true);
	await page.getByLabel("Name before the @").fill("blocked");
	await page.getByRole("button", { name: "Create mailbox", exact: true }).click();
	await expect(page.getByRole("heading", { name: `blocked@${DOMAIN}`, exact: true })).toBeVisible();
	await page.getByRole("button", { name: `Set password for blocked@${DOMAIN}`, exact: true }).click();
	await dialog.getByLabel("New password").fill(PASSWORD);
	await dialog.getByRole("button", { name: "Set password", exact: true }).click();
	await expect(dialog).toBeHidden();
	await page.getByRole("button", { name: `Disable blocked@${DOMAIN}`, exact: true }).click();
	const disable = page.getByRole("dialog", { name: `Disable blocked@${DOMAIN}?` });
	await disable.getByRole("button", { name: "Disable", exact: true }).click();
	await expect(disable).toBeHidden();
	await expect.poll(async () => {
		return page.evaluate(async (domainName) => {
			const result = await fetch("/api/v1/domains").then((response) => response.json());
			const domain = result.items.find((item) => item.name === domainName);
			const boxes = await fetch(`/api/v1/domains/${domain.id}/mailboxes`).then((response) => response.json());
			return boxes.items.some((item) => item.address === `blocked@${domainName}` && !item.enabled && item.effect.state !== "pending");
		}, DOMAIN);
	}).toBe(true);
	if (process.env.JFM_FIRST_DKIM === "1") {
		await page.goto("/domains");
		await page.getByRole("link", { name: `DKIM keys of ${DOMAIN}` }).click();
		await page.getByLabel("Selector (optional)").fill("closed1");
		await page.getByRole("button", { name: "Create key", exact: true }).click();
		await expect(page.getByRole("heading", { name: "closed1", exact: true })).toBeVisible();
		await page.getByRole("button", { name: "Use for signing closed1", exact: true }).click();
		await expect(page.getByText(/Signing selector requested: closed1/)).toBeVisible();
		const record = await page.locator("#dkim-closed1-value").textContent();
		await writeFile(`${evidence}/dkim-record.txt`, record);
		await expect.poll(async () => {
			return page.evaluate(async (domainName) => {
				const result = await fetch("/api/v1/domains").then((response) => response.json());
				return result.items.some((item) => item.name === domainName && item.effect.state === "effective");
			}, DOMAIN);
		}).toBe(true);
	}
});
