//
// tests/management/browser/gui.spec.mjs
// Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
// SPDX-License-Identifier: MPL-2.0
//

import { join } from "node:path";
import { claim, expect, PASSWORD, scan, signIn, test, TOKEN } from "./fixtures.mjs";

const SHOTS = process.env.JFM_SCREENSHOTS;
const SIZES = { wide: { width: 1440, height: 900 }, narrow: { width: 375, height: 740 } };

test("phase 2: typography, card padding, backdrop and fresh/resize breakpoint layout", async ({ page }) => {
	await claim(page);
	await page.goto("/login");
	await signIn(page);
	await expect(page).toHaveURL(/\/dashboard$/);
	for (const scheme of ["light", "dark"]) {
		await page.emulateMedia({ colorScheme: scheme });
		for (const width of [1440, 375, 320, 767, 768, 769]) {
			await page.setViewportSize({ width, height: 740 });
			for (const fresh of [false, true]) {
				if (fresh) await page.reload();
				await expect(page.locator("body")).toHaveCSS("font-size", "14px");
				await expect(page.locator("body")).toHaveCSS("line-height", "20.3px");
				await expect(page.locator("body")).toHaveCSS("font-variant-numeric", "tabular-nums");
				await expect(page.getByRole("heading", { level: 1 })).toHaveCSS("font-size", "24px");
				await expect(page.getByRole("heading", { level: 1 })).toHaveCSS("font-weight", "500");
				await expect(page.getByRole("heading", { level: 1 })).toHaveCSS("line-height", "31.2px");
				await expect(page.locator(".ui-card").first()).toHaveCSS("padding-top", width <= 768 ? "16px" : "24px");
				await expect(page.locator(".app-shell")).toHaveCSS("display", width <= 768 ? "flex" : "grid");
				await expect(page.locator(".ui-card h2").first()).toHaveCSS("font-size", "12px");
				await expect(page.locator(".ui-card h2").first()).toHaveCSS("text-transform", "uppercase");
				const rendered = await page.evaluate(() => ({
					overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
					backdrop: getComputedStyle(document.body, "::before").backgroundImage,
					position: getComputedStyle(document.body, "::before").position,
					maxWidth: getComputedStyle(document.documentElement).getPropertyValue("--content-max-width").trim(),
				}));
				expect(rendered.overflow).toBe(0);
				expect(rendered.position).toBe("fixed");
				expect(rendered.backdrop).toContain(width <= 768 ? "at 50% 78%" : "at 50% 0%");
				expect(rendered.backdrop).toContain("45%");
				expect(rendered.maxWidth).toBe("85rem");
			}
		}
	}
	await everyLook(page, "phase2-dashboard");
	// Synthetic nonzero insets prove padding ownership, not iOS device behavior.
	const insetRule = await page.evaluate(() => {
		const sheet = [...document.styleSheets].find(sheet => sheet.href?.includes("/css/app.css"));
		return sheet.insertRule("html { --safe-top: 10px; --safe-right: 20px; --safe-bottom: 30px; --safe-left: 40px; }");
	});
	for (const width of [1440, 375]) {
		await page.setViewportSize({ width, height: 740 });
		await expect(page.locator(".app-sidebar")).toHaveCSS("padding-left", "56px");
		await expect(page.locator(".app-sidebar")).toHaveCSS("padding-top", "26px");
		await expect(page.locator(".app-topbar")).toHaveCSS("padding-top", width <= 768 ? "8px" : "18px");
		await expect(page.getByRole("main")).toHaveCSS("padding-left", width <= 768 ? "56px" : "24px");
		await expect(page.getByRole("main")).toHaveCSS("padding-right", width <= 768 ? "36px" : "44px");
		await expect(page.locator(".app-footer")).toHaveCSS("padding-bottom", "30px");
	}
	await page.evaluate(index => [...document.styleSheets].find(sheet => sheet.href?.includes("/css/app.css")).deleteRule(index), insetRule);
	await page.setViewportSize({ width: 320, height: 740 });
	// A user-sized root doubles text and rem dimensions, including the responsive threshold.
	await page.evaluate(() => [...document.styleSheets].find(sheet => sheet.href?.includes("/css/app.css"))
		.insertRule("html { font-size: 200%; }"));
	await expect(page.locator("body")).toHaveCSS("font-size", "28px");
	expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBe(0);
	await expect(page.getByRole("button", { name: "Menu" })).toBeVisible();
});

test("phase 2: chrome follows initial, stored, toggled, system and forced colors", async ({ page }) => {
	await page.emulateMedia({ colorScheme: "dark" });
	await page.goto("/claim");
	const meta = page.locator('meta[name="theme-color"]');
	await expect(meta).toHaveAttribute("content", "#080c10");
	await expect(page.locator('meta[name="viewport"]')).toHaveAttribute("content", /viewport-fit=cover/);
	const toggle = page.getByRole("button", { name: /^Theme:/ });
	await toggle.click();
	await expect(meta).toHaveAttribute("content", "#fff");
	await page.reload();
	await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
	await expect(meta).toHaveAttribute("content", "#fff");
	await toggle.click();
	await expect(meta).toHaveAttribute("content", "#080c10");
	await toggle.click();
	await page.emulateMedia({ colorScheme: "light" });
	await expect(meta).toHaveAttribute("content", "#fff");
	await page.emulateMedia({ colorScheme: "dark" });
	await expect(meta).toHaveAttribute("content", "#080c10");
	await page.emulateMedia({ forcedColors: "active" });
	await expect.poll(async () => meta.getAttribute("content")).toBe(await page.locator("html").evaluate(node => getComputedStyle(node).backgroundColor));
	await expect(page.locator(".auth-card")).toHaveCSS("border-top-style", "solid");
	expect(await page.evaluate(() => getComputedStyle(document.body, "::before").display)).toBe("none");
	await page.getByLabel("One-time token").focus();
	await expect(page.getByLabel("One-time token")).toHaveCSS("outline-width", "3px");
	await page.emulateMedia({ forcedColors: "none", media: "print" });
	expect(await page.evaluate(() => getComputedStyle(document.body, "::before").display)).toBe("none");
});

test("phase 2: native fields, label targets, status shapes and toast kinds", async ({ page }) => {
	await claim(page);
	await page.goto("/login");
	await signIn(page);
	await expect(page).toHaveURL(/\/dashboard$/);
	await expect(page.locator(".ui-status").first()).toBeVisible();
	const states = await page.locator(".ui-status").evaluateAll(nodes => nodes.map(node => ({
		word: node.textContent,
		shape: getComputedStyle(node, "::before").content,
		width: getComputedStyle(node, "::before").width,
		border: getComputedStyle(node, "::before").borderStyle,
	})));
	await expect(page.locator(".ui-service-list > li").first()).toHaveCSS("border-bottom-width", "1px");
	await expect(page.locator(".ui-service-list").first().locator("li").last()).toHaveCSS("border-bottom-width", "0px");
	expect(states.length).toBeGreaterThan(0);
	for (const state of states) {
		expect(state.word.trim()).not.toBe("");
		expect(state.shape).toBe('""');
		expect(state.width).toBe("8px");
		expect(state.border).toBe("solid");
	}
	const shapes = await page.locator(".ui-status").first().evaluate(node => {
		const original = node.className;
		const result = {};
		for (const kind of ["success", "warning", "danger", "neutral"]) {
			node.className = `ui-status ui-status-${kind}`;
			const shape = getComputedStyle(node, "::before");
			result[kind] = { radius: shape.borderRadius, transform: shape.transform, background: shape.backgroundColor };
		}
		node.className = original;
		return result;
	});
	expect(shapes.success.radius).toBe("999px");
	expect(shapes.neutral.radius).toBe("999px");
	expect(shapes.neutral.background).toBe("rgba(0, 0, 0, 0)");
	expect(shapes.danger.radius).toBe("0px");
	expect(shapes.danger.transform).toBe("none");
	expect(shapes.warning.transform).toBe("matrix(0.707107, 0.707107, -0.707107, 0.707107, 0, 0)");
	await page.goto("/wizard");
	await page.getByLabel("Host name of the mail server").fill("mail.jfm-fixture.de");
	await page.getByLabel("Mail domain").fill("jfm-fixture.de");
	await page.getByLabel("Password of the postmaster mailbox").fill(PASSWORD);
	await page.getByLabel("Responsible person").fill("Fixture Person");
	await page.getByRole("button", { name: "Continue" }).click();
	await expect(page.getByRole("heading", { name: "Step 2 of 3: Certificate" })).toBeVisible();
	// The textarea contract shares .ui-input; this wizard has only native input/select controls.
	await page.evaluate(() => {
		const field = document.createElement("div");
		field.className = "ui-field";
		const label = document.createElement("label");
		label.htmlFor = "phase2-textarea";
		label.textContent = "Synthetic notes";
		const input = document.createElement("textarea");
		input.className = "ui-input";
		input.id = "phase2-textarea";
		field.append(label, input);
		document.querySelector('[data-form="setup-tls"]').append(field);
	});
	for (const scheme of ["light", "dark"]) {
		await page.emulateMedia({ colorScheme: scheme });
		for (const viewport of [SIZES.wide, SIZES.narrow]) {
			await page.setViewportSize(viewport);
			for (const control of [page.getByLabel("Directory"), page.getByLabel("Contact address for the certificate authority"), page.getByLabel("Synthetic notes")]) {
				await expect(control).toHaveCSS("font-size", "16px");
				await expect(control).toHaveCSS("min-height", "44px");
				await control.focus();
				await page.keyboard.press("Tab");
				await page.keyboard.press("Shift+Tab");
				await expect(control).toBeFocused();
				await expect(control).toHaveCSS("outline-width", "3px");
				expect(await control.evaluate(node => {
					const box = node.getBoundingClientRect();
					return document.elementFromPoint(box.x + box.width / 2, box.y + box.height / 2) === node;
				})).toBe(true);
			}
			const choices = await page.locator('input:is([type="checkbox"], [type="radio"])').evaluateAll(nodes => nodes.map(node => ({
				width: node.getBoundingClientRect().width,
				height: node.getBoundingClientRect().height,
				label: node.labels[0].getBoundingClientRect().height,
				accent: getComputedStyle(node).accentColor,
				accentToken: getComputedStyle(document.querySelector("#list-title")).color,
			})));
			for (const choice of choices) {
				expect(choice.width).toBe(20);
				expect(choice.height).toBe(20);
				expect(choice.label).toBeGreaterThanOrEqual(44);
				expect(choice.accent).toBe(choice.accentToken);
			}
			await expect(page.locator("fieldset")).toHaveCSS("border-top-width", "0px");
			await expect(page.locator("legend")).toHaveCSS("font-size", "13px");
			await expect(page.getByRole("button", { name: "Continue" })).toHaveCSS("font-size", "13px");
			await expect(page.getByRole("button", { name: "Continue" })).toHaveCSS("font-weight", "600");
			await scan(page);
		}
	}
	await page.getByLabel("I accept the terms").check();
	await expect(page.getByLabel("I accept the terms")).toBeChecked();
	for (const [kind, token] of [["success", "success"], ["info", "info"], ["warning", "warning"], ["error", "danger"]]) {
		await page.evaluate(kind => window.jfmToast.show({ kind, title: `${kind} outcome`, text: "Synthetic result" }), kind);
		const toast = page.locator(`[data-toast="${kind}"]`);
		await expect(toast).toContainText(`${kind} outcome`);
		await expect(toast).toHaveCSS("border-inline-start-width", "4px");
		const expected = await page.evaluate(token => {
			const pair = getComputedStyle(document.documentElement).getPropertyValue(`--color-${token}-fg`).match(/#[\da-f]+/g);
			const value = pair[1].slice(1);
			return `rgb(${[0, 2, 4].map(i => parseInt(value.slice(i, i + 2), 16)).join(", ")})`;
		}, token);
		await expect(toast).toHaveCSS("border-inline-start-color", expected);
		await expect(page.locator(".ui-toast-region")).toHaveCSS("position", "static");
		await page.setViewportSize(SIZES.wide);
		await expect(page.locator(".ui-toast-region")).toHaveCSS("position", "fixed");
		await page.setViewportSize(SIZES.narrow);
		await toast.getByRole("button", { name: "Close notification" }).click();
	}
	await everyLook(page, "phase2-native-fields");
});

async function everyLook(page, name) {
	for (const scheme of ["light", "dark"]) {
		await page.emulateMedia({ colorScheme: scheme });
		for (const [size, viewport] of Object.entries(SIZES)) {
			await page.setViewportSize(viewport);
			await scan(page);
			if (SHOTS) await page.screenshot({ path: join(SHOTS, `${name}-${scheme}-${size}.png`), fullPage: true });
		}
		// 400 % zoom of a 1280 px window: no horizontal scrolling.
		await page.setViewportSize({ width: 320, height: 256 });
		expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBe(0);
	}
	await page.setViewportSize(SIZES.wide);
}

for (const name of ["claim", "login", "dashboard", "password-modal", "users", "users-change", "audit"]) {
	test(`page look: ${name} in both themes and viewports`, async ({ page }) => {
		if (name === "claim") {
			await page.goto("/claim");
			await expect(page.getByLabel("One-time token")).toBeVisible();
		} else {
			await claim(page);
			await page.goto("/login");
			if (name !== "login") {
				await signIn(page);
				await expect(page).toHaveURL(/\/dashboard$/);
				if (name === "password-modal") {
					await page.getByRole("button", { name: "Change password", exact: true }).click();
					await expect(page.getByRole("dialog", { name: "Change password" })).toBeVisible();
				} else if (name === "users" || name === "users-change") {
					await page.goto("/users");
					if (name === "users-change") await page.getByRole("link", { name: "Change admin" }).click();
				} else if (name === "audit") {
					await page.goto("/audit");
					await expect(page.getByRole("row").filter({ hasText: "auth.claim" })).toContainText("accepted");
				}
			}
		}
		await everyLook(page, name);
	});
}

test("claim, login, page navigation, logout through the dialog", async ({ page }) => {
	const visited = [];
	page.on("request", (request) => visited.push(request.url()));
	page.on("framenavigated", (frame) => visited.push(frame.url()));
	await page.goto("/claim");
	await expect(page.getByLabel("One-time token")).toBeVisible();
	await page.goto("/");
	await expect(page).toHaveURL(/\/claim$/);
	await claim(page);
	await page.goto("/login");
	await page.goto("/claim");
	await expect(page.getByText("already claimed")).toBeVisible();
	await page.goto("/dashboard");
	await expect(page).toHaveURL(/\/login\?next=%2Fdashboard$/);
	await signIn(page);
	await expect(page).toHaveURL(/\/dashboard$/);
	const csrf = await page.evaluate(async () => (await (await fetch("/api/v1/auth/session")).json()).csrf_token);
	expect(csrf).toBeTruthy();
	const exposed = async () => visited.join() + page.url() +
		(await page.evaluate(() => JSON.stringify([{ ...localStorage }, { ...sessionStorage }, document.cookie])));
	for (const secret of [TOKEN, PASSWORD, csrf]) expect(await exposed()).not.toContain(secret);
	await expect(page.getByText("Claimed", { exact: true })).toBeVisible();
	await expect(page.getByText("Unknown", { exact: true })).toHaveCount(2);
	// The content scrolls under the pointer even beside the width-limited content.
	await page.setViewportSize({ width: 1920, height: 300 });
	await page.mouse.move(1900, 150);
	await page.mouse.wheel(0, 200);
	await expect.poll(() => page.getByRole("main").evaluate((main) => main.scrollTop)).toBeGreaterThan(0);
	await page.setViewportSize(SIZES.wide);
	await page.getByRole("button", { name: "Change password", exact: true }).click();
	await page.getByRole("dialog", { name: "Change password" }).getByRole("button", { name: "Cancel" }).click();
	await page.goto("/users");
	await page.getByRole("link", { name: "Change admin" }).click();
	await page.goto("/audit");
	await expect(page.getByRole("row").filter({ hasText: "auth.claim" })).toContainText("accepted");
	await page.emulateMedia({ colorScheme: "dark" });
	await page.setViewportSize(SIZES.wide);

	const opener = page.getByRole("button", { name: "Log out" });
	await opener.focus();
	await page.keyboard.press("Enter");
	const dialog = page.getByRole("dialog", { name: "Log out?" });
	await expect(dialog.getByRole("button", { name: "Cancel" })).toBeFocused();
	await scan(page);
	await page.keyboard.press("Escape");
	await expect(dialog).toBeHidden();
	await expect(opener).toBeFocused();
	await opener.click();
	await dialog.getByRole("button", { name: "Log out" }).click();
	await expect(page).toHaveURL(/reason=logged-out/);
	for (const secret of [TOKEN, PASSWORD, csrf]) expect(await exposed()).not.toContain(secret);
});

test("wrong password, foreign return target and throttling", async ({ page }) => {
	await claim(page);
	await page.goto("/login?next=https://evil.example.test/");
	await signIn(page, "wrong-password-value");
	await expect(page.getByRole("alert")).toHaveText("Invalid name or password");
	await expect(page.getByLabel("Password")).toHaveValue("");
	await signIn(page);
	await expect(page).toHaveURL(/127\.0\.0\.1:\d+\/dashboard$/);
	await page.goto("/login");
	for (let attempt = 0; attempt < 6; attempt += 1) {
		const answered = page.waitForResponse("**/api/v1/auth/login");
		await signIn(page, "wrong-password-value");
		await answered;
		await expect(page.getByRole("button", { name: "Sign in" })).not.toHaveAttribute("aria-busy", "true");
	}
	await expect(page.getByRole("alert")).toContainText(/Too many attempts\. Try again in \d+ (second|minute)/);
});

test("recoverable login failures retain the password and a timed-out request releases submit", async ({ page }) => {
	await claim(page);
	await page.goto("/login");
	let status = 429;
	await page.route("**/api/v1/auth/login", route => route.fulfill({ status, json: { detail: "Try again" } }));
	for (const code of [429, 503]) {
		status = code;
		await signIn(page);
		await expect(page.getByRole("alert")).toBeVisible();
		await expect(page.getByLabel("Password")).toHaveValue(PASSWORD);
		await expect(page.getByRole("button", { name: "Sign in" })).not.toHaveAttribute("aria-busy", "true");
	}
	await page.unroute("**/api/v1/auth/login");
	await page.evaluate(() => {
		const fetch = window.fetch;
		window.fetch = (url, options) => String(url).endsWith("/auth/login")
			? Promise.reject(new TypeError("Simulated transport failure")) : fetch(url, options);
	});
	await signIn(page);
	await expect(page.getByRole("alert")).toContainText("did not answer");
	await expect(page.getByLabel("Password")).toHaveValue(PASSWORD);
	await page.reload();
	await page.clock.install();
	let held = false;
	let release;
	const answer = new Promise(resolve => { release = resolve; });
	await page.route("**/api/v1/auth/login", async route => {
		held = true;
		await answer;
		await route.abort();
	});
	try {
		await signIn(page);
		await expect.poll(() => held).toBe(true);
		await page.clock.runFor(30001);
		await expect(page.getByRole("button", { name: "Sign in" })).not.toHaveAttribute("aria-busy", "true");
		await expect(page.getByLabel("Password")).toHaveValue(PASSWORD);
	} finally {
		release();
	}
});

test("recoverable user changes retain the administrator password", async ({ page }) => {
	await claim(page);
	await signIn(page);
	await expect(page).toHaveURL(/\/dashboard$/);
	await page.goto("/users");
	await page.getByRole("button", { name: "Add user" }).click();
	const dialog = page.getByRole("dialog", { name: "Add user" });
	await dialog.getByLabel("Name", { exact: true }).fill("new-reader");
	await dialog.getByLabel("First password").fill(PASSWORD);
	await dialog.getByLabel("Scope", { exact: true }).selectOption("all");
	await dialog.getByLabel("Your own password").fill(PASSWORD);
	await page.route("**/api/v1/users", route => route.fulfill({ status: 503, json: { detail: "Try again" } }));
	await dialog.getByRole("button", { name: "Create user" }).click();
	await expect(dialog.getByRole("alert")).toContainText("temporarily unavailable");
	await expect(dialog.getByLabel("Your own password")).toHaveValue(PASSWORD);
	await expect(dialog.getByRole("button", { name: "Create user" })).not.toHaveAttribute("aria-busy", "true");
});

test("password change keeps the session and reports success", async ({ page }) => {
	await claim(page);
	await signIn(page);
	await expect(page).toHaveURL(/\/dashboard$/);
	const opener = page.getByRole("button", { name: "Change password", exact: true });
	await opener.click();
	const dialog = page.getByRole("dialog", { name: "Change password" });
	const change = dialog.getByRole("button", { name: "Change password", exact: true });
	await expect(page).toHaveURL(/\/dashboard$/);
	await expect(page.getByLabel("Current password")).toBeFocused();
	await scan(page);
	await change.click();
	await expect(page.getByLabel("Current password")).toBeFocused();
	await expect(page.getByLabel("Current password")).toHaveAttribute("aria-invalid", "true");
	await page.getByLabel("Current password").fill("wrong-password-value");
	await page.getByLabel("New password", { exact: true }).fill(`${PASSWORD}-next`);
	await page.getByLabel("Repeat new password").fill(`${PASSWORD}-next`);
	await change.click();
	await expect(page.getByRole("alert")).toHaveText("The current password is wrong.");
	await expect(page.getByLabel("Current password")).toHaveAttribute("aria-invalid", "true");
	await expect(page.getByLabel("Current password")).toHaveAttribute("aria-describedby", /own-password-error/);
	await page.getByLabel("Current password").fill(PASSWORD);
	await change.click();
	await expect(page.getByRole("status").getByText("Password changed")).toBeVisible();
	await expect(dialog).toBeHidden();
	await expect(opener).toBeFocused();
	await expect(page).toHaveURL(/\/dashboard$/);
	await page.getByRole("link", { name: "Dashboard" }).click();
	await expect(page).toHaveURL(/\/dashboard$/);
});

test("password modal clears secrets on cancel and Escape and restores focus", async ({ page }) => {
	await claim(page);
	await signIn(page);
	await expect(page).toHaveURL(/\/dashboard$/);
	await page.goto("/settings");
	const opener = page.getByRole("button", { name: "Change password", exact: true });
	const dialog = page.getByRole("dialog", { name: "Change password" });
	for (const cancel of [true, false]) {
		await opener.click();
		await dialog.getByLabel("Current password").fill(PASSWORD);
		await dialog.getByLabel("New password", { exact: true }).fill(`${PASSWORD}-next`);
		if (cancel) await dialog.getByRole("button", { name: "Cancel" }).click();
		else await page.keyboard.press("Escape");
		await expect(dialog).toBeHidden();
		await expect(opener).toBeFocused();
		await expect(page).toHaveURL(/\/settings$/);
		await opener.click();
		await expect(dialog.getByLabel("Current password")).toHaveValue("");
		await expect(dialog.getByLabel("New password", { exact: true })).toHaveValue("");
		await expect(dialog.getByRole("alert")).toBeHidden();
		await expect(dialog.getByLabel("New password", { exact: true })).toHaveAttribute("aria-describedby", "own-password-rule");
		await dialog.getByRole("button", { name: "Cancel" }).click();
	}
});

test("password modal cancellation releases preparation without posting the cancelled password", async ({ page }) => {
	await claim(page);
	await signIn(page);
	await expect(page).toHaveURL(/\/dashboard$/);
	const opener = page.getByRole("button", { name: "Change password", exact: true });
	const dialog = page.getByRole("dialog", { name: "Change password" });
	const fill = async password => {
		await dialog.getByLabel("Current password").fill(PASSWORD);
		await dialog.getByLabel("New password", { exact: true }).fill(password);
		await dialog.getByLabel("Repeat new password").fill(password);
	};
	let releaseSession;
	const waitingSession = new Promise(resolve => { releaseSession = resolve; });
	let held = false;
	let posts = 0;
	await page.route("**/api/v1/auth/session", async route => {
		if (!held) {
			held = true;
			await waitingSession;
			await route.fulfill({ status: 503, json: { detail: "Old preparation failed" } }).catch(() => {});
		} else await route.continue();
	});
	page.on("request", request => {
		if (request.method() === "POST" && request.url().endsWith("/auth/password")) posts += 1;
	});
	await opener.click();
	await fill(`${PASSWORD}-abandoned`);
	await dialog.getByRole("button", { name: "Change password", exact: true }).click();
	await expect.poll(() => held).toBe(true);
	await dialog.getByRole("button", { name: "Cancel" }).click();
	await opener.click();
	await fill(`${PASSWORD}-fresh`);
	await expect(dialog.getByRole("button", { name: "Change password", exact: true })).toHaveText("Change password");
	await dialog.getByRole("button", { name: "Change password", exact: true }).click();
	await expect(dialog).toBeHidden();
	await expect(page.getByRole("status").getByText("Password changed")).toBeVisible();
	expect(posts).toBe(1);
	releaseSession();
	await opener.click();
	await expect(dialog.getByRole("alert")).toBeHidden();
	await dialog.getByRole("button", { name: "Cancel" }).click();
});

test("closing a dispatched password change cannot duplicate it or overwrite a newer dialog", async ({ page }) => {
	await claim(page);
	await signIn(page);
	await expect(page).toHaveURL(/\/dashboard$/);
	const opener = page.getByRole("button", { name: "Change password", exact: true });
	const dialog = page.getByRole("dialog", { name: "Change password" });
	const fill = async next => {
		await dialog.getByLabel("Current password").fill(PASSWORD);
		await dialog.getByLabel("New password", { exact: true }).fill(next);
		await dialog.getByLabel("Repeat new password").fill(next);
	};
	let release;
	let dispatched = false;
	let posts = 0;
	const response = new Promise(resolve => { release = resolve; });
	await page.route("**/api/v1/auth/password", async route => {
		posts += 1;
		dispatched = true;
		await response;
		await route.continue();
	});
	await opener.click();
	await fill(`${PASSWORD}-dispatched`);
	await dialog.getByRole("button", { name: "Change password", exact: true }).click();
	await expect.poll(() => dispatched).toBe(true);
	await dialog.getByRole("button", { name: "Cancel" }).click();
	await opener.click();
	await fill(`${PASSWORD}-newer`);
	await dialog.getByRole("button", { name: "Changing password", exact: true }).click();
	expect(posts).toBe(1);
	release();
	await expect(page.getByRole("status").getByText("Password changed")).toBeVisible();
	await expect(dialog).toBeVisible();
	await expect(dialog.getByLabel("New password", { exact: true })).toHaveValue(`${PASSWORD}-newer`);
	await expect(dialog.getByRole("alert")).toBeHidden();
	await expect(dialog.getByRole("button", { name: "Change password", exact: true })).toBeVisible();
	expect(posts).toBe(1);
	await dialog.getByRole("button", { name: "Cancel" }).click();
});

test("password modal reopens before the queued close event without clearing new input", async ({ page }) => {
	await claim(page);
	await signIn(page);
	await expect(page).toHaveURL(/\/dashboard$/);
	await page.getByRole("button", { name: "Change password", exact: true }).click();
	await page.evaluate(() => {
		const dialog = document.querySelector("[data-own-password-dialog]");
		dialog.close();
		document.querySelector("[data-password-open]").click();
		dialog.querySelector('[name="current_password"]').value = "new-opening-value";
	});
	const dialog = page.getByRole("dialog", { name: "Change password" });
	await expect(dialog).toBeVisible();
	await expect(dialog.getByLabel("Current password")).toHaveValue("new-opening-value");
	await dialog.getByRole("button", { name: "Cancel" }).click();
});

test("mandatory password change opens a non-cancellable modal and preserves the reset gate", async ({ page }) => {
	await claim(page);
	await signIn(page);
	await expect(page).toHaveURL(/\/dashboard$/);
	await page.goto("/users");
	await page.getByRole("button", { name: "Add user" }).click();
	const create = page.getByRole("dialog", { name: "Add user" });
	await create.getByLabel("Name", { exact: true }).fill("temporary-reader");
	await create.getByLabel("First password", { exact: true }).fill(PASSWORD);
	await create.getByLabel("Scope", { exact: true }).selectOption("all");
	await create.getByLabel("Your own password", { exact: true }).fill(PASSWORD);
	await create.getByRole("button", { name: "Create user" }).click();
	await expect(create).toBeHidden();
	await page.getByRole("button", { name: "Log out", exact: true }).click();
	await page.getByRole("dialog", { name: "Log out?" }).getByRole("button", { name: "Log out" }).click();
	await expect(page).toHaveURL(/\/login(?:\?reason=logged-out)?$/);
	await page.getByLabel("Name", { exact: true }).fill("temporary-reader");
	await page.getByLabel("Password", { exact: true }).fill(PASSWORD);
	await page.getByRole("button", { name: "Sign in" }).click();
	await expect(page).toHaveURL(/\/password$/);
	const dialog = page.getByRole("dialog", { name: "Change password" });
	await expect(dialog).toBeVisible();
	await expect(dialog.getByRole("button", { name: "Cancel" })).toHaveCount(0);
	await page.keyboard.press("Escape");
	await expect(dialog).toBeVisible();
	await page.goto("/dashboard");
	await expect(page).toHaveURL(/\/password$/);
	let refuseLogout = true;
	let validCsrf = false;
	await page.route("**/api/v1/auth/logout", async route => {
		validCsrf = Boolean(route.request().headers()["x-csrf-token"]);
		if (refuseLogout) await route.fulfill({ status: 503, json: { detail: "Try again" } });
		else await route.continue();
	});
	await dialog.getByRole("button", { name: "Log out", exact: true }).focus();
	await page.keyboard.press("Enter");
	await expect(dialog.getByRole("alert")).toHaveText("The service is temporarily unavailable. Try again shortly.");
	await expect(dialog.getByRole("button", { name: "Log out", exact: true })).toBeEnabled();
	expect(validCsrf).toBe(true);
	refuseLogout = false;
	await dialog.getByRole("button", { name: "Log out", exact: true }).click();
	await expect(page).toHaveURL(/\/login\?reason=logged-out$/);
	await page.getByLabel("Name", { exact: true }).fill("temporary-reader");
	await page.getByLabel("Password", { exact: true }).fill(PASSWORD);
	await page.getByRole("button", { name: "Sign in" }).click();
	await expect(page).toHaveURL(/\/password$/);
	await dialog.getByLabel("Current password").fill(PASSWORD);
	await dialog.getByLabel("New password", { exact: true }).fill(`${PASSWORD}-changed`);
	await dialog.getByLabel("Repeat new password").fill(`${PASSWORD}-changed`);
	await dialog.getByRole("button", { name: "Change password", exact: true }).click();
	await expect(page).toHaveURL(/\/dashboard$/);
	await expect(dialog).toBeHidden();
});

test("audit uses the shared table and compact filters without losing date or entry details", async ({ page }) => {
	await claim(page);
	await signIn(page);
	await expect(page).toHaveURL(/\/dashboard$/);
	await page.goto("/audit");
	const table = page.getByRole("region", { name: "Audit entries", exact: true }).getByRole("table");
	await expect(table.getByRole("columnheader")).toHaveText(["Time", "Kind", "Result", "User", "From", "Tenant", "Details"]);
	await expect(table.getByRole("row").filter({ hasText: "auth.claim" })).toContainText("accepted");
	await expect(table.getByRole("row").filter({ hasText: "auth.login" })).toContainText("admin");
	const claimed = table.getByRole("row").filter({ hasText: "auth.claim" });
	await expect(claimed.getByText("Object: admin", { exact: true })).toBeHidden();
	await claimed.locator("summary").focus();
	await page.keyboard.press("Enter");
	await expect(claimed.getByText("Object: admin", { exact: true })).toBeVisible();
	await expect(claimed.getByRole("cell")).toHaveCount(6);
	const filters = page.getByRole("form", { name: "Audit filters" });
	const today = new Date().toISOString().slice(0, 10);
	await filters.getByLabel("From (UTC)").fill(today);
	await filters.getByLabel("To (UTC)").fill(today);
	await filters.getByLabel("Kind", { exact: true }).selectOption("auth.claim");
	await filters.getByRole("button", { name: "Filter" }).click();
	await expect(page).toHaveURL(new RegExp(`since=${today}&until=${today}`));
	await expect(table.getByRole("rowheader")).toHaveText(["auth.claim"]);
	await expect(filters.getByLabel("From (UTC)")).toHaveValue(today);
	await page.getByRole("link", { name: "Reset", exact: true }).click();
	await expect(page).toHaveURL(/\/audit$/);
	await page.setViewportSize(SIZES.wide);
	const width = await page.locator(".ui-audit").evaluate(node => node.getBoundingClientRect().width);
	expect(width).toBeGreaterThan(900);
	const height = await filters.evaluate(node => node.getBoundingClientRect().height);
	expect(height).toBeLessThan(150);
	await everyLook(page, "audit-table");
	await filters.getByLabel("Kind", { exact: true }).selectOption("dkim.retire");
	await filters.getByRole("button", { name: "Filter" }).click();
	await expect(table).toContainText("No entry matches.");
});

test("an expired session leads back to login and returns to the page", async ({ page, manager }) => {
	await claim(page);
	await signIn(page);
	await expect(page).toHaveURL(/\/dashboard$/);
	await page.getByRole("button", { name: "Change password", exact: true }).click();
	await manager.steer("expire");
	await page.getByLabel("Current password").fill(PASSWORD);
	await page.getByLabel("New password", { exact: true }).fill(`${PASSWORD}-next`);
	await page.getByLabel("Repeat new password").fill(`${PASSWORD}-next`);
	await page.getByRole("dialog", { name: "Change password" }).getByRole("button", { name: "Change password" }).click();
	await expect(page.getByText("Your session has ended")).toBeVisible();
	await expect(page).toHaveURL(/next=%2Fdashboard&reason=expired/);
	await signIn(page);
	await expect(page).toHaveURL(/\/dashboard$/);
});

test("an unreachable privileged service is shown as unavailable", async ({ page, manager }) => {
	await claim(page);
	await signIn(page);
	await expect(page).toHaveURL(/\/dashboard$/);
	await manager.steer("broker-down");
	await page.reload();
	await expect(page.getByText("Unavailable", { exact: true })).toHaveCount(3);
	await expect(page.getByText("installation state is unavailable")).toBeVisible();
	await everyLook(page, "dashboard-outage");
	await page.goto("/claim");
	await expect(page.getByText("installation state is unavailable")).toBeVisible();
});

test("a transfer the operator has to resolve and a failed service are shown", async ({ page, manager }) => {
	await claim(page);
	await signIn(page);
	await expect(page).toHaveURL(/\/dashboard$/);
	await expect(page.getByText("No changes waiting", { exact: true })).toBeVisible();
	await manager.steer("change");
	await expect
		.poll(async () => {
			await page.reload();
			return page.getByText("Needs the operator", { exact: true }).count();
		})
		.toBe(1);
	await expect(page.getByText("Virus scanner (ClamAV) Failed")).toBeVisible();
	const engines = page.getByRole("region", { name: "Mail engines" });
	await expect(engines.getByRole("listitem").filter({ hasText: "(Dovecot) Failed" })).toContainText("Mail cannot be delivered");
	await expect(engines.getByText("A mail engine has failed.")).toBeVisible();
	await expect(engines.getByRole("listitem").filter({ hasText: "(Rspamd) Starting" })).toBeVisible();
	await expect(page.getByText("example.test")).toHaveCount(0);
	await everyLook(page, "dashboard-problem");
});

test("keyboard: skip link, theme choice and narrow navigation", async ({ page }) => {
	await claim(page);
	await signIn(page);
	await expect(page).toHaveURL(/\/dashboard$/);
	await page.locator("body").press("Tab");
	await expect(page.getByRole("link", { name: "Skip to content" })).toBeFocused();
	await page.keyboard.press("Enter");
	await expect(page.getByRole("main")).toBeFocused();
	const theme = page.getByRole("button", { name: /^Theme:/ });
	await theme.click();
	await theme.click();
	await page.reload();
	await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
	await page.setViewportSize(SIZES.narrow);
	const menu = page.getByRole("button", { name: "Menu" });
	await expect(page.getByRole("button", { name: "Change password" })).toBeHidden();
	await menu.press("Enter");
	await expect(menu).toHaveAttribute("aria-expanded", "true");
	await page.keyboard.press("Tab");
	await expect(page.getByRole("link", { name: "Dashboard" })).toBeFocused();
	await page.keyboard.press("Escape");
	await expect(menu).toBeFocused();
	await expect(menu).toHaveAttribute("aria-expanded", "false");
});

// The claim answers are synthetic: a repaired claim needs broker states this server does not produce.
test("claim answers: field errors, length, interrupted repair and other administrators", async ({ page }) => {
	const answers = [];
	await page.route("**/api/v1/auth/claim", async (route) => {
		if (route.request().method() !== "POST") return route.continue();
		const [status, body] = answers.shift();
		return route.fulfill({ status, json: body });
	});
	await page.goto("/claim");
	const submit = page.getByRole("button", { name: "Claim" });
	await page.getByLabel("One-time token").fill(TOKEN);
	await page.getByLabel("Administrator name").fill("admin");
	await page.getByLabel("Password", { exact: true }).fill("x".repeat(65));
	await page.getByLabel("Repeat password").fill("x".repeat(65));
	await submit.click();
	await expect(page.getByRole("alert")).toContainText("at most 64");
	await page.getByLabel("Password", { exact: true }).fill(PASSWORD);
	await page.getByLabel("Repeat password").fill(`${PASSWORD}-typo`);
	await submit.click();
	await expect(page.getByRole("alert")).toContainText("not the same");
	await page.getByLabel("Repeat password").fill(PASSWORD);
	const expectAlert = async (status, detail, text) => {
		answers.push([status, { detail }]);
		await submit.click();
		await expect(page.getByRole("alert")).toContainText(text);
	};
	await expectAlert(403, "Claim refused", "claim was refused");
	await expect(page.getByLabel("One-time token")).toHaveAttribute("aria-invalid", "true");
	await expectAlert(422, "The name must be 3 to 64 characters", "The name must be");
	await expect(page.getByLabel("Administrator name")).toHaveAttribute("aria-invalid", "true");
	await expectAlert(503, "Claim not completed; run the operator command recover", "operator runs the recover command");
	await expectAlert(403, "Claim refused", "Check the token");
	await expect(page.getByLabel("One-time token")).toHaveAttribute("aria-invalid", "true");
	await expectAlert(409, "This installation already has an owner", "recover command");
	answers.push([201, { name: "admin", other_administrators: ["second.admin"] }]);
	await submit.click();
	await expect(page.getByRole("listitem").filter({ hasText: "second.admin" })).toBeVisible();
	await scan(page);
	expect(page.url()).not.toContain("second.admin");
	// The claim answer is faked, so the server still redirects the sign-in page to the claim.
	const signInPage = page.waitForRequest(/\/login\?reason=claimed$/);
	await page.getByRole("link", { name: "Continue to sign in" }).click();
	await signInPage;
});

test("tenant, domain and mailbox: create, set the password, become effective, disable", async ({ page, manager }) => {
	await claim(page);
	await signIn(page);
	await expect(page).toHaveURL(/\/dashboard$/);
	await manager.steer("hold");
	await page.getByRole("link", { name: "Domains" }).click();
	await expect(page.getByText("No tenant exists yet")).toBeVisible();
	await page.getByLabel("Tenant name").fill("Example <b>");
	await page.getByRole("button", { name: "Create tenant" }).click();
	await expect(page.getByText("No domains yet")).toBeVisible();
	await page.getByLabel("Domain name").fill("nodot");
	await page.getByRole("button", { name: "Add domain" }).click();
	await expect(page.getByLabel("Domain name")).toBeFocused();
	await expect(page.getByLabel("Domain name")).toHaveAttribute("aria-invalid", "true");
	await expect(page.getByRole("alert")).toContainText("Enter a domain");
	await page.getByLabel("Domain name").fill("Mail.Example.Test");
	await page.getByRole("button", { name: "Add domain" }).click();
	await expect(page.getByRole("heading", { name: "mail.example.test" })).toBeVisible();
	await expect(page.getByText("Before this domain can be enabled, postmaster@mail.example.test")).toBeVisible();
	await page.getByRole("button", { name: "Enable mail.example.test" }).click();
	// The steps on the page answer the refusal; no second message repeats them.
	await expect(page.getByText("Before this domain can be enabled, postmaster@mail.example.test")).toBeFocused();
	await expect(page.getByText("would not be delivered")).toHaveCount(0);
	await expect(page.getByRole("listitem").filter({ hasText: /^Point postmaster@mail\.example\.test and abuse@mail\.example\.test to it\.$/ })).toHaveCSS("display", "list-item");
	await everyLook(page, "domains");

	await page.getByRole("link", { name: "Mailboxes" }).click();
	await expect(page.getByText("No mailboxes yet")).toBeVisible();
	await page.getByLabel("Name before the @").fill("user");
	await manager.steer("bump");
	await page.getByRole("button", { name: "Create mailbox" }).click();
	await expect(page.getByRole("alert")).toContainText("changed in the meantime");
	await page.getByRole("button", { name: "Create mailbox" }).click();
	const list = page.getByRole("region", { name: /^Mailboxes of/ });
	await expect(list.getByText("Quota: 2 GiB. No password.")).toBeVisible();

	const set = list.getByRole("button", { name: "Set password" });
	await set.click();
	const dialog = page.getByRole("dialog", { name: "Set password" });
	await expect(dialog.getByLabel("New password")).toBeFocused();
	await dialog.getByLabel("New password").fill("short");
	await dialog.getByRole("button", { name: "Set password" }).click();
	await expect(dialog.getByRole("alert")).toContainText("8 to 64");
	await scan(page);
	await page.keyboard.press("Escape");
	await expect(set).toBeFocused();
	await set.click();
	await expect(dialog.getByLabel("New password")).toHaveValue("");
	await dialog.getByLabel("New password").fill(PASSWORD);
	await dialog.getByRole("button", { name: "Set password" }).click();
	await expect(dialog).toBeHidden();
	await expect(list.getByText("Pending", { exact: true })).toBeVisible();
	expect(await page.content()).not.toContain(PASSWORD);

	await page.getByRole("link", { name: "Domains" }).click();
	let lost = false;
	await page.route("**/api/v1/tenants/*/aliases", async (route) => {
		// The second role address fails once; the page must say so and offer the rest again.
		if (lost || !route.request().postData()?.includes("abuse")) return route.continue();
		lost = true;
		return route.fulfill({ status: 503, json: {} });
	});
	const point = page.getByRole("button", { name: "Point role addresses to this mailbox for mail.example.test" });
	await point.click();
	await expect(page.getByRole("alert").filter({ hasText: "abuse: The outcome is unknown" })).toBeVisible();
	await point.click();
	await expect(page.getByText("Both role addresses are set up.")).toBeVisible();
	await page.getByRole("button", { name: "Enable mail.example.test" }).click();
	await expect(page.getByRole("button", { name: "Disable mail.example.test" })).toBeVisible();
	await manager.steer("transfer");
	await page.getByRole("link", { name: "Mailboxes" }).click();
	await expect(list.getByText("Effective", { exact: true })).toBeVisible();
	await everyLook(page, "mailboxes");

	const disable = list.getByRole("button", { name: "Disable" });
	await disable.click();
	const question = page.getByRole("dialog", { name: "Disable user@mail.example.test?" });
	await expect(question).toContainText("Stored mail stays. Sessions already open stay open");
	await expect(question.getByRole("button", { name: "Cancel" })).toBeFocused();
	await scan(page);
	await question.getByRole("button", { name: "Disable" }).click();
	await expect(page.getByText("would not be delivered. First give these addresses another target")).toBeVisible();
	await expect(disable).toBeVisible();

	await page.getByRole("link", { name: "Domains" }).click();
	await page.getByRole("button", { name: "Disable mail.example.test" }).click();
	await page.getByRole("dialog").getByRole("button", { name: "Disable" }).click();
	await expect(page.getByRole("button", { name: "Enable mail.example.test" })).toBeVisible();
	await page.getByRole("link", { name: "Mailboxes" }).click();
	await manager.steer("fail");
	await expect(list.getByText("Failed", { exact: true })).toBeVisible();
	await page.reload();
	await expect(list.getByText("Failed", { exact: true })).toBeVisible();
	await everyLook(page, "mailboxes-failed");
});

// Two tenants, the first with a domain and two mailboxes, created through the REST routes.
async function seeded(page, manager) {
	await claim(page);
	await signIn(page);
	await expect(page).toHaveURL(/\/dashboard$/);
	await manager.steer("hold");
	return page.evaluate(async () => {
		const { csrf_token: csrf } = await (await fetch("/api/v1/auth/session")).json();
		const post = async (path, body) => (await fetch(`/api/v1/${path}`, {
			method: "POST",
			headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
			body: JSON.stringify(body),
		})).json();
		const alpha = await post("tenants", { name: "Alpha", idempotency_key: "alpha" });
		await post("tenants", { name: "Beta", idempotency_key: "beta" });
		const domain = await post(`tenants/${alpha.id}/domains`, { name: "alpha.example.test", expected_revision: 0, idempotency_key: "d" });
		for (const [revision, localPart] of [[1, "anna"], [2, "bert"]]) {
			await post(`tenants/${alpha.id}/mailboxes`, {
				domain_id: domain.resource_id, local_part: localPart, quota_bytes: 0, expected_revision: revision, idempotency_key: localPart,
			});
		}
		return alpha.id;
	});
}

test("the shown tenant is changed whatever the picker says, and logout can be cancelled", async ({ page, manager }) => {
	const tenant = await seeded(page, manager);
	await page.goto(`/mailboxes?tenant=${tenant}`);
	await page.getByRole("button", { name: "Log out" }).click();
	const logout = page.getByRole("dialog", { name: "Log out?" });
	await logout.getByRole("button", { name: "Cancel" }).click();
	await expect(logout).toBeHidden();
	await page.getByLabel("Tenant", { exact: true }).selectOption({ label: "Beta" });
	await page.getByRole("button", { name: "Disable anna@alpha.example.test" }).click();
	await page.getByRole("dialog").getByRole("button", { name: "Disable" }).click();
	await expect(page.getByRole("button", { name: "Enable anna@alpha.example.test" })).toBeVisible();
});

test("a repeat after a lost answer is the same request, also after the list was reloaded", async ({ page, manager }) => {
	const tenant = await seeded(page, manager);
	const bodies = [];
	await page.route("**/api/v1/tenants/*/mailboxes", async (route) => {
		if (route.request().method() !== "POST") return route.continue();
		bodies.push(route.request().postData());
		if (bodies.length > 1) return route.continue();
		// The manager stores the mailbox; its answer is lost on the way back.
		await route.fetch();
		return route.fulfill({ status: 503, json: {} });
	});
	await page.goto(`/mailboxes?tenant=${tenant}`);
	await page.getByLabel("Name before the @").fill("carl");
	const create = page.getByRole("button", { name: "Create mailbox" });
	await create.click();
	await expect(page.getByRole("heading", { name: "carl@alpha.example.test" })).toBeVisible();
	await expect.soft(page.getByRole("alert")).toContainText("outcome is unknown. Repeating is safe");
	await create.click();
	await expect(page.getByLabel("Name before the @")).toHaveValue("");
	expect(bodies[1]).toBe(bodies[0]);

	// A lost answer, then someone else enables the mailbox: the repeat must not report success.
	let lost = false;
	await page.route("**/api/v1/tenants/*/mailboxes/*/enabled", async (route) => {
		if (lost) return route.continue();
		lost = true;
		await route.fetch();
		return route.fulfill({ status: 503, json: {} });
	});
	const disable = page.getByRole("button", { name: "Disable anna@alpha.example.test" });
	const enable = page.getByRole("button", { name: "Enable anna@alpha.example.test" });
	const confirm = page.getByRole("dialog").getByRole("button", { name: "Disable" });
	await disable.click();
	await confirm.click();
	await expect(enable).toBeVisible();
	const path = await enable.getAttribute("data-enable");
	await page.evaluate(async ([owner, target]) => {
		const { csrf_token: csrf } = await (await fetch("/api/v1/auth/session")).json();
		const listed = await (await fetch(`/api/v1/tenants/${owner}/mailboxes`)).json();
		await fetch(`/api/v1/tenants/${owner}/${target}`, {
			method: "POST",
			headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
			body: JSON.stringify({ enabled: true, expected_revision: listed.revision, idempotency_key: "elsewhere" }),
		});
	}, [tenant, path]);
	await expect(disable).toBeVisible();
	await disable.click();
	await confirm.click();
	await expect(page.getByText("changed in the meantime. Check it")).toBeVisible();
	await expect(page.getByText("Disabling was stored.")).toHaveCount(0);
	await disable.click();
	await confirm.click();
	await expect(enable).toBeVisible();
});

test("a repeated alias create or retarget after a lost answer is the same request", async ({ page, manager }) => {
	const tenant = await seeded(page, manager);
	const bodies = [];
	// The manager stores the change; the first answer of each kind is lost on the way back.
	const loseFirst = async (route) => {
		if (route.request().method() !== "POST") return route.continue();
		const url = route.request().url();
		const seen = bodies.some((sent) => sent.url === url);
		bodies.push({ url, body: route.request().postData() });
		if (seen) return route.continue();
		await route.fetch();
		return route.fulfill({ status: 503, json: {} });
	};
	await page.route("**/api/v1/tenants/*/aliases", loseFirst);
	await page.route("**/api/v1/tenants/*/aliases/*/targets", loseFirst);
	await page.goto(`/aliases?tenant=${tenant}`);
	await page.getByLabel("Name before the @").fill("team");
	await page.getByRole("textbox", { name: "Targets" }).fill("anna@alpha.example.test");
	const create = page.getByRole("button", { name: "Create alias" });
	await create.click();
	await expect(page.getByRole("heading", { name: "team@alpha.example.test" })).toBeVisible();
	await create.click();
	await expect(page.getByLabel("Name before the @")).toHaveValue("");
	await expect(page.getByRole("alert")).toBeHidden();
	expect(bodies[1].body).toBe(bodies[0].body);

	await page.getByRole("button", { name: "Change targets of team@alpha.example.test" }).click();
	const dialog = page.getByRole("dialog", { name: "Change targets" });
	await dialog.getByRole("textbox").fill("bert@alpha.example.test");
	const save = dialog.getByRole("button", { name: "Save targets" });
	await save.click();
	await expect(dialog.getByRole("alert")).toContainText("outcome is unknown");
	// Another administrator changes the targets before the repeat; it must not overwrite them.
	await page.evaluate(async (owner) => {
		const { csrf_token: csrf } = await (await fetch("/api/v1/auth/session")).json();
		const listed = await (await fetch(`/api/v1/tenants/${owner}/aliases`)).json();
		await fetch(`/api/v1/tenants/${owner}/aliases/${listed.items[0].id}/targets`, {
			method: "POST",
			headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
			body: JSON.stringify({ targets: ["anna@alpha.example.test"], expected_revision: listed.revision, idempotency_key: "elsewhere" }),
		});
	}, tenant);
	await page.unroute("**/api/v1/tenants/*/aliases/*/targets", loseFirst);
	const repeat = page.waitForRequest("**/targets");
	await save.click();
	expect((await repeat).postData()).toBe(bodies[2].body);
	await expect(dialog).toBeHidden();
	await expect(page.getByText("something was changed since")).toBeVisible();
	await expect(page.getByText("Targets: anna@alpha.example.test")).toBeVisible();

	// The same warning when the dialog was closed before the repeat was answered.
	await page.reload();
	await page.getByRole("button", { name: "Change targets of team@alpha.example.test" }).click();
	await dialog.getByRole("textbox").fill("bert@alpha.example.test");
	let release;
	const held = new Promise((resolve) => {
		release = resolve;
	});
	let attempts = 0;
	await page.route("**/api/v1/tenants/*/aliases/*/targets", async (route) => {
		if (route.request().headers()["x-elsewhere"]) return route.continue();
		attempts += 1;
		if (attempts === 1) {
			await route.fetch();
			return route.fulfill({ status: 503, json: {} });
		}
		await held;
		return route.continue();
	});
	await save.click();
	await expect(dialog.getByRole("alert")).toContainText("outcome is unknown");
	await page.evaluate(async (owner) => {
		const { csrf_token: csrf } = await (await fetch("/api/v1/auth/session")).json();
		const listed = await (await fetch(`/api/v1/tenants/${owner}/aliases`)).json();
		await fetch(`/api/v1/tenants/${owner}/aliases/${listed.items[0].id}/targets`, {
			method: "POST",
			headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf, "X-Elsewhere": "1" },
			body: JSON.stringify({ targets: ["anna@alpha.example.test"], expected_revision: listed.revision, idempotency_key: "elsewhere-again" }),
		});
	}, tenant);
	await save.click();
	await dialog.getByRole("button", { name: "Cancel" }).click();
	await expect(dialog).toBeHidden();
	release();
	await expect(page.getByText("They were stored, and something was changed since.")).toBeVisible();
});

test("a repeated role address command says that something was changed since, or that nothing is known", async ({ page, manager }) => {
	await claim(page);
	await signIn(page);
	await expect(page).toHaveURL(/\/dashboard$/);
	await manager.steer("hold");
	await manager.steer("change");
	await page.goto("/mailboxes?tenant=one");
	await page.getByLabel("Name before the @").fill("user");
	await page.getByRole("button", { name: "Create mailbox" }).click();
	const set = page.getByRole("button", { name: "Set password" });
	await set.click();
	const dialog = page.getByRole("dialog", { name: "Set password" });
	await dialog.getByLabel("New password").fill(PASSWORD);
	await dialog.getByRole("button", { name: "Set password" }).click();
	await expect(dialog).toBeHidden();
	await page.goto("/domains?tenant=one");

	let listDown = true;
	let posts = 0;
	await page.route("**/domains?tenant=*", (route) => (listDown ? route.fulfill({ status: 503 }) : route.continue()));
	await page.route("**/api/v1/tenants/*/aliases", async (route) => {
		if (route.request().method() !== "POST") return route.continue();
		posts += 1;
		if (posts === 1) {
			await route.fetch();
			return route.fulfill({ status: 503, json: {} });
		}
		listDown = false;
		return route.continue();
	});
	const point = page.getByRole("button", { name: "Point role addresses to this mailbox for example.test" });
	await point.click();
	await expect(page.getByRole("alert").filter({ hasText: "postmaster: The outcome is unknown" })).toBeVisible();
	await manager.steer("bump");
	await point.click();
	await expect(page.getByText("They were stored, and something was changed since.")).toBeVisible();

	// A stored change whose list cannot be read again is not reported as saved.
	await page.goto("/aliases?tenant=one");
	await page.route("**/aliases?tenant=*", (route) => route.fulfill({ status: 503 }));
	await page.getByRole("button", { name: "Change targets of postmaster@example.test" }).click();
	const targets = page.getByRole("dialog", { name: "Change targets" });
	await targets.getByRole("button", { name: "Save targets" }).click();
	await expect(page.getByText("The targets were stored. The list could not be refreshed; reload the page.")).toBeVisible();
	await expect(page.getByText("Outcome unknown")).toHaveCount(0);
});

test("a role address that is a mailbox without a password is named instead of offered", async ({ page, manager }) => {
	const tenant = await seeded(page, manager);
	await page.evaluate(async (owner) => {
		const { csrf_token: csrf } = await (await fetch("/api/v1/auth/session")).json();
		const listed = await (await fetch(`/api/v1/tenants/${owner}/domains`)).json();
		await fetch(`/api/v1/tenants/${owner}/mailboxes`, {
			method: "POST",
			headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
			body: JSON.stringify({ domain_id: listed.items[0].id, local_part: "postmaster", quota_bytes: 0,
				expected_revision: listed.revision, idempotency_key: "postmaster" }),
		});
	}, tenant);
	await page.goto(`/domains?tenant=${tenant}`);
	await expect(page.getByText("postmaster@alpha.example.test is a mailbox that cannot receive mail.")).toBeVisible();
	await expect(page.getByRole("link", { name: "Set its password or enable it" })).toBeVisible();
	// Only abuse@ can be pointed, so the steps name it alone.
	await expect(page.getByRole("listitem").filter({ hasText: /^Point abuse@alpha\.example\.test to it\.$/ })).toBeVisible();
	await scan(page);
});

test("a late answer does not reach the dialog opened for another mailbox", async ({ page, manager }) => {
	const tenant = await seeded(page, manager);
	let release;
	const held = new Promise((done) => (release = done));
	await page.route("**/api/v1/tenants/*/mailboxes/*/password", async (route) => {
		await held;
		return route.continue();
	});
	await page.goto(`/mailboxes?tenant=${tenant}`);
	const dialog = page.getByRole("dialog", { name: "Set password" });
	await page.getByRole("button", { name: "Set password for anna@alpha.example.test" }).click();
	await dialog.getByLabel("New password").fill(PASSWORD);
	const sent = page.waitForRequest("**/password");
	await dialog.getByRole("button", { name: "Set password" }).click();
	await sent;
	await dialog.getByRole("button", { name: "Cancel" }).click();
	await page.getByRole("button", { name: "Set password for bert@alpha.example.test" }).click();
	release();
	await expect(page.getByRole("status")).toContainText("The password of anna@alpha.example.test was stored.");
	await expect(dialog).toBeVisible();
	await expect(dialog).toContainText("bert@alpha.example.test");
	await expect(dialog.getByRole("alert")).toBeHidden();

	// A refusal reloads the list first; the dialog may have changed hands by then.
	await page.unroute("**/api/v1/tenants/*/mailboxes/*/password");
	await page.route("**/api/v1/tenants/*/mailboxes/*/password", (route) =>
		route.fulfill({ status: 409, json: { code: "stale_revision", detail: "The tenant was changed." } }));
	let show;
	const listed = new Promise((done) => (show = done));
	await page.route("**/mailboxes?tenant=*", async (route) => {
		await listed;
		return route.continue();
	});
	await dialog.getByLabel("New password").fill(PASSWORD);
	const reloading = page.waitForRequest("**/mailboxes?tenant=*");
	await dialog.getByRole("button", { name: "Set password" }).click();
	await reloading;
	await dialog.getByRole("button", { name: "Cancel" }).click();
	await page.getByRole("button", { name: "Set password for anna@alpha.example.test" }).click();
	show();
	await expect(page.getByText("bert@alpha.example.test: The tenant was changed.")).toBeVisible();
	await expect(dialog.getByRole("alert")).toBeHidden();
});

test("exhausted configuration polling reveals a polite status without moving focus", async ({ page, manager }) => {
	const tenant = await seeded(page, manager);
	await page.goto(`/mailboxes?tenant=${tenant}`);
	const list = page.locator("[data-list]");
	const notice = list.locator("[data-poll-stopped]");
	await expect(notice).toHaveAttribute("role", "status");
	await expect(notice).toBeHidden();
	const listHtml = await list.evaluate(node => {
		const copy = node.cloneNode(true);
		copy.dataset.pending = "true";
		return copy.outerHTML;
	});
	await page.clock.install();
	await page.route("**/mailboxes?tenant=*", async route => {
		const response = await route.fetch();
		await route.fulfill({ response, body: (await response.text()).replace(/<section[^>]*data-list[\s\S]*?<\/section>/, listHtml) });
	});
	await page.reload();
	await page.getByLabel("Name before the @").focus();
	for (const seconds of [1, 1, 2, 3, 5, 8, 13, 21]) {
		const refreshed = page.waitForResponse(response => response.url().includes("/mailboxes?tenant=") && response.status() === 200);
		await page.clock.runFor(seconds * 1000);
		await refreshed;
	}
	await expect(notice).toHaveText("Still pending. Reload the page to check again.");
	await expect(notice).toBeVisible();
	await expect(page.getByLabel("Name before the @")).toBeFocused();
});

test("optional sending-limit errors preserve field hints and clear on correction", async ({ page, manager }) => {
	const tenant = await seeded(page, manager);
	await page.goto(`/mailboxes?tenant=${tenant}`);
	const create = page.locator('[data-form="mailbox"]');
	await create.getByLabel("Name before the @").fill("limit-test");
	await create.getByLabel("Recipients per hour").fill("0");
	await create.getByRole("button", { name: "Create mailbox" }).click();
	await expect(create.getByLabel("Recipients per hour")).toHaveAttribute("aria-invalid", "true");
	await expect(create.getByLabel("Recipients per hour")).toHaveAttribute("aria-describedby", "limit-rule form-error-mailbox");
	await create.getByLabel("Recipients per hour").fill("100");
	await create.getByRole("button", { name: "Create mailbox" }).click();
	await expect(page.getByRole("heading", { name: "limit-test@alpha.example.test" })).toBeVisible();
	await expect(create.getByLabel("Recipients per hour")).toHaveAttribute("aria-invalid", "false");
	await expect(create.getByLabel("Recipients per hour")).toHaveAttribute("aria-describedby", "limit-rule");
	await page.getByRole("button", { name: "Sending limit for limit-test@alpha.example.test" }).click();
	const dialog = page.getByRole("dialog", { name: "Sending limit", exact: true });
	await dialog.getByLabel("Recipients per day").fill("fraction");
	await dialog.getByRole("button", { name: "Store limit" }).click();
	await expect(dialog.getByLabel("Recipients per day")).toHaveAttribute("aria-invalid", "true");
	await expect(dialog.getByLabel("Recipients per day")).toHaveAttribute("aria-describedby", "edit-limit-rule form-error-limits");
	await dialog.getByLabel("Recipients per day").fill("500");
	await dialog.getByRole("button", { name: "Store limit" }).click();
	await expect(dialog).toBeHidden();
});

test("aliases: several targets, errors at the field, retarget and delete by keyboard", async ({ page, manager }) => {
	const tenant = await seeded(page, manager);
	await page.goto(`/aliases?tenant=${tenant}`);
	await expect(page.getByText("No aliases yet")).toBeVisible();
	const create = page.getByRole("button", { name: "Create alias" });
	const name = page.getByLabel("Name before the @");
	const targets = page.getByRole("textbox", { name: "Targets" });
	await name.fill("team");
	await targets.fill("anna@alpha.example.test\nx@example.net");
	await create.click();
	await expect(targets).toBeFocused();
	await expect(targets).toHaveAttribute("aria-invalid", "true");
	await expect(page.getByRole("alert")).toContainText("External addresses");
	await targets.fill("anna@alpha.example.test\nbert@alpha.example.test");
	await create.click();
	await expect(page.getByText("Targets: anna@alpha.example.test, bert@alpha.example.test")).toBeVisible();
	await name.fill("all");
	await targets.fill("team@alpha.example.test");
	await create.click();
	await expect(page.getByText("Used by: all@alpha.example.test")).toBeVisible();
	await everyLook(page, "aliases");

	const change = page.getByRole("button", { name: "Change targets of team@alpha.example.test" });
	await change.focus();
	await page.keyboard.press("Enter");
	const dialog = page.getByRole("dialog", { name: "Change targets" });
	await expect(dialog.getByRole("textbox")).toHaveValue("anna@alpha.example.test\nbert@alpha.example.test");
	await dialog.getByRole("textbox").fill("all@alpha.example.test");
	await dialog.getByRole("button", { name: "Save targets" }).click();
	await expect(dialog.getByRole("alert")).toContainText("lead back");
	await scan(page);
	await dialog.getByRole("textbox").fill("bert@alpha.example.test");
	await dialog.getByRole("button", { name: "Save targets" }).click();
	await expect(dialog).toBeHidden();
	await expect(page.getByText("Targets: bert@alpha.example.test")).toBeVisible();

	await page.getByRole("button", { name: "Delete team@alpha.example.test" }).click();
	const question = page.getByRole("dialog", { name: "Delete team@alpha.example.test?" });
	await expect(question).toContainText("It is a target of all@alpha.example.test");
	await question.getByRole("button", { name: "Delete" }).click();
	await expect(page.getByText("Remove this address from the targets of all@alpha.example.test")).toBeVisible();
	await page.getByRole("button", { name: "Delete all@alpha.example.test" }).click();
	await expect(page.getByRole("button", { name: "Cancel" })).toBeFocused();
	await scan(page);
	await page.getByRole("dialog").getByRole("button", { name: "Delete" }).click();
	await expect(page.getByRole("heading", { name: "all@alpha.example.test" })).toHaveCount(0);
});

test("a reload after a confirmed change is not overtaken into an unknown outcome", async ({ page, manager }) => {
	const tenant = await seeded(page, manager);
	await page.clock.install({ time: new Date("2026-01-02T12:00:00Z") });
	await page.clock.pauseAt(new Date("2026-01-02T12:00:01Z"));
	await page.goto(`/aliases?tenant=${tenant}`);
	for (const name of ["team", "other"]) {
		await page.getByLabel("Name before the @").fill(name);
		await page.getByRole("textbox", { name: "Targets" }).fill("anna@alpha.example.test");
		await page.getByRole("button", { name: "Create alias" }).click();
		await expect(page.getByRole("heading", { name: `${name}@alpha.example.test` })).toBeVisible();
	}

	// The list is pending, so it is polled; the first fetch after a save is held back.
	let holdNext = false;
	let held = null;
	let fetches = 0;
	await page.route("**/aliases?tenant=*", async (route) => {
		if (route.request().resourceType() !== "fetch") return route.continue();
		fetches += 1;
		if (!holdNext) return route.continue();
		holdNext = false;
		await new Promise((release) => {
			held = release;
		});
		return route.continue();
	});
	const saveTargets = async () => {
		await page.getByRole("button", { name: "Change targets of team@alpha.example.test" }).click();
		holdNext = true;
		await page.getByRole("dialog", { name: "Change targets" }).getByRole("button", { name: "Save targets" }).click();
		await expect.poll(() => held !== null).toBe(true);
	};

	// No poll starts while the reload is under way.
	await saveTargets();
	const before = fetches;
	await page.clock.runFor(40_000);
	expect(fetches).toBe(before);
	held();
	held = null;
	await expect(page.getByText("The targets were stored.")).toBeVisible();

	// A second command, refused for its old revision, reloads as well and overtakes the first reload.
	await page.clock.runFor(10_000);
	await saveTargets();
	await page.getByRole("button", { name: "Delete other@alpha.example.test" }).click();
	await page.getByRole("dialog").getByRole("button", { name: "Delete" }).click();
	await expect(page.getByText("Not deleted")).toBeVisible();
	held();
	await expect(page.getByText("The targets were stored.")).toBeVisible();
	await expect(page.getByText("Outcome unknown")).toHaveCount(0);
	await expect(page.getByText("could not be refreshed")).toHaveCount(0);
});

test("DKIM keys: create after a lost answer, copy both forms, retire with confirmation, unavailable", async ({ page, context, manager, browserName }) => {
	if (browserName === "chromium") await context.grantPermissions(["clipboard-read", "clipboard-write"]);
	const tenant = await seeded(page, manager);
	// Keep reconciliation behind the replay; the other ordering has its own case.
	await page.clock.install({ time: new Date("2026-01-02T12:00:00Z") });
	await page.clock.pauseAt(new Date("2026-01-02T12:00:01Z"));
	await page.goto(`/domains?tenant=${tenant}`);
	await page.getByRole("link", { name: "DKIM keys of alpha.example.test" }).click();
	await expect(page.getByText("No DKIM key for this domain.")).toBeVisible();
	await expect(page.getByText("No signing selector is selected.")).toBeVisible();

	await manager.steer("dkim-lose");
	const create = page.getByRole("button", { name: "Create key" });
	await create.click();
	await expect(page.getByRole("alert")).toContainText("outcome is unknown");
	await create.click();
	await expect(page.getByText("was created. Signing is not active yet.")).toBeVisible();
	const keys = page.locator("[data-dkim-key]");
	await expect(keys).toHaveCount(1);
	const selector = await keys.getAttribute("data-dkim-key");
	expect(selector).toMatch(/^jfm-[0-9a-f]{8}$/);

	const clipboard = async () => {
		if (browserName === "chromium") return page.evaluate(() => navigator.clipboard.readText());
		await page.evaluate(() => {
			const input = document.createElement("textarea");
			input.id = "clipboard-verification";
			document.body.append(input);
			input.focus();
		});
		await page.keyboard.press("Control+V");
		const value = await page.locator("#clipboard-verification").inputValue();
		await page.locator("#clipboard-verification").evaluate((input) => input.remove());
		return value;
	};
	const value = page.getByRole("button", { name: `Copy value of ${selector}` });
	await value.focus();
	await page.keyboard.press("Enter");
	await expect(page.getByText("Value is in the clipboard.")).toBeVisible();
	const whole = await clipboard();
	expect(whole).toMatch(/^v=DKIM1; k=rsa; p=[A-Za-z0-9+/]+=*$/);
	await page.getByRole("button", { name: `Copy value as quoted strings of ${selector}` }).click();
	await expect.poll(async () => [...(await clipboard()).matchAll(/"([^"]*)"/g)].map((match) => match[1]).join("")).toBe(whole);
	await page.getByRole("button", { name: `Copy name of ${selector}` }).click();
	await expect.poll(clipboard).toBe(`${selector}._domainkey.alpha.example.test`);
	let loseSigning = true;
	const signingRequests = [];
	await page.route(/\/dkim\/signing$/, async (route) => {
		signingRequests.push(route.request().postDataJSON());
		const response = await route.fetch();
		if (loseSigning) { loseSigning = false; await route.fulfill({ status: 503, json: { detail: "Committed response unavailable" } }); }
		else await route.fulfill({ response });
	});
	await page.getByRole("button", { name: `Use for signing ${selector}`, exact: true }).click();
	await expect(page.getByText("Outcome unknown", { exact: true })).toBeVisible();
	await page.getByRole("button", { name: `Use for signing ${selector}`, exact: true }).click();
	await expect.poll(() => signingRequests.length).toBe(2);
	expect(signingRequests[1]).toEqual(signingRequests[0]);
	await expect(page.getByText(new RegExp(`Signing selector requested: ${selector}`))).toBeVisible();
	await page.getByRole("button", { name: `Stop signing ${selector}`, exact: true }).click();
	await expect(page.getByText("No signing selector is selected.")).toBeVisible();
	await page.clock.resume();
	await everyLook(page, "domains-dkim");

	await page.getByLabel("Selector (optional)").fill(selector);
	await create.click();
	await expect(page.getByRole("alert")).toContainText("already exists");

	const retire = page.getByRole("button", { name: `Retire ${selector}` });
	await retire.focus();
	await page.keyboard.press("Enter");
	const dialog = page.getByRole("dialog", { name: `Retire ${selector}?` });
	await expect(dialog).toContainText("kept for 30 days");
	await expect(dialog.getByRole("button", { name: "Cancel" })).toBeFocused();
	await everyLook(page, "domains-dkim-retire");
	await dialog.getByRole("button", { name: "Retire" }).click();
	await expect(keys).toContainText("Retired on 2026-01-02");
	await expect(retire).toHaveCount(0);

	await manager.steer("dkim-down");
	await page.reload();
	await expect(page.getByText("Not observable.")).toBeVisible();
	await expect(page.getByRole("heading", { name: "alpha.example.test", exact: true })).toBeVisible();
	await everyLook(page, "domains-dkim-outage");
});

test("DKIM keys: refresh after a lost signing answer reconciles before replay", async ({ page, manager }) => {
	const tenant = await seeded(page, manager);
	await page.clock.install({ time: new Date("2026-01-02T12:00:00Z") });
	await page.clock.pauseAt(new Date("2026-01-02T12:00:01Z"));
	await page.goto(`/domains?tenant=${tenant}`);
	await page.getByRole("link", { name: "DKIM keys of alpha.example.test" }).click();
	await page.getByLabel("Selector (optional)").fill("refresh-first");
	await page.getByRole("button", { name: "Create key" }).click();
	await expect(page.getByText("The key refresh-first was created.")).toBeVisible();
	const signingRequests = [];
	await page.route(/\/dkim\/signing$/, async route => {
		signingRequests.push(route.request().postDataJSON());
		const response = await route.fetch();
		if (signingRequests.length === 1) await route.fulfill({ status: 503, json: { detail: "Committed response unavailable" } });
		else await route.fulfill({ response });
	});
	const use = page.getByRole("button", { name: "Use for signing refresh-first", exact: true });
	await use.click();
	await expect(page.getByText("Outcome unknown", { exact: true })).toBeVisible();
	await expect(use).toBeEnabled();
	await page.clock.runFor(1000);
	await expect(page.getByText(/Signing selector requested: refresh-first/)).toBeVisible();
	await expect(use).toHaveCount(0);
	expect(signingRequests).toHaveLength(1);
	await page.getByRole("button", { name: "Stop signing refresh-first", exact: true }).click();
	await expect(page.getByText("No signing selector is selected.")).toBeVisible();
	expect(signingRequests).toHaveLength(2);
	expect(signingRequests[1].selector).toBeNull();
	expect(signingRequests[1].idempotency_key).not.toBe(signingRequests[0].idempotency_key);
});

test("DKIM keys: another selector does not discard an unanswered attempt", async ({ page, manager }) => {
	const tenant = await seeded(page, manager);
	await page.goto(`/domains?tenant=${tenant}`);
	await page.getByRole("link", { name: "DKIM keys of alpha.example.test" }).click();
	const selector = page.getByLabel("Selector (optional)");
	const create = page.getByRole("button", { name: "Create key" });
	await manager.steer("dkim-lose");
	await selector.fill("first");
	await create.click();
	await expect(page.getByRole("alert")).toContainText("outcome is unknown");
	await selector.fill("second");
	await create.click();
	await expect(page.getByText("The key second was created.")).toBeVisible();
	await selector.fill("first");
	await create.click();
	await expect(page.getByText("The key first was created.")).toBeVisible();
	await expect(page.locator("[data-dkim-key]")).toHaveCount(2);
});

test("the list pages run their script without a tenant", async ({ page }) => {
	const errors = [];
	page.on("pageerror", (error) => errors.push(error.message));
	await claim(page);
	await signIn(page);
	await expect(page).toHaveURL(/\/dashboard$/);
	for (const path of ["/domains", "/mailboxes", "/aliases"]) {
		await page.goto(path);
		await expect(page.getByText("No tenant exists yet.")).toBeVisible();
	}
	await page.goto("/domains");
	await expect(page.locator('[data-form="tenant"] [type="submit"]')).toBeEnabled();
	expect(errors).toEqual([]);
});

test("settings: resulting size, rejected value, save and stale revision", async ({ page, context }) => {
	await claim(page);
	await signIn(page);
	await expect(page).toHaveURL(/\/dashboard$/);
	await page.goto("/settings");
	await everyLook(page, "settings");
	const input = page.getByLabel("Largest attachment in MB");
	const save = page.getByRole("button", { name: "Save", exact: true });
	await expect(input).toHaveValue("17");
	await input.fill("99");
	await save.click();
	await expect(page.getByRole("alert").filter({ hasText: "Enter a whole number from 1" })).toBeVisible();
	await expect(input).toHaveAttribute("aria-invalid", "true");
	const other = await context.newPage();
	await other.goto("/settings");
	await input.fill("10");
	await expect(page.locator("[data-message-size]")).toHaveText("14.7 MiB");
	await save.click();
	await expect(page.getByText("Largest attachment: 10 MB")).toBeVisible();
	await expect(page.getByText("Saved. Mail engine:")).toBeVisible();
	await other.getByLabel("Largest attachment in MB").fill("5");
	await other.getByRole("button", { name: "Save", exact: true }).click();
	await expect(other.getByRole("alert").filter({ hasText: "changed in the meantime" })).toBeVisible();
	await expect(other.getByText("Largest attachment: 10 MB")).toBeVisible();
});

test("settings: input edited before the save response remains dirty", async ({ page }) => {
	await claim(page);
	await signIn(page);
	await expect(page).toHaveURL(/\/dashboard$/);
	await page.goto("/settings");
	const input = page.getByLabel("Largest attachment in MB");
	const save = page.getByRole("button", { name: "Save", exact: true });
	const sent = [];
	let release;
	const answer = new Promise(resolve => { release = resolve; });
	await page.route("**/api/v1/settings/mail-size", async route => {
		sent.push(route.request().postDataJSON().attachment_mb);
		if (sent.length === 1) await answer;
		await route.continue();
	});
	try {
		await input.fill("10");
		await save.click();
		await expect.poll(() => sent.length).toBe(1);
		await input.fill("5");
		release();
		await expect(save).not.toHaveAttribute("aria-busy", "true");
		await expect(input).toHaveValue("5");
		await page.getByRole("button", { name: "Close notification" }).click();
		await save.click();
		await expect.poll(() => sent).toEqual([10, 5]);
		await expect(page.getByText("Largest attachment: 5 MB")).toBeVisible();
	} finally {
		release();
	}
});

test("mailbox domain errors are associated with the select", async ({ page, manager }) => {
	const tenant = await seeded(page, manager);
	await page.goto(`/mailboxes?tenant=${tenant}`);
	const form = page.locator('[data-form="mailbox"]');
	await page.route("**/api/v1/tenants/*/mailboxes", route => route.fulfill({
		status: 422, json: { detail: "The domain was not found", code: "not_found", field: "domain_id" },
	}));
	await form.getByLabel("Name before the @").fill("new-user");
	await form.getByRole("button", { name: "Create mailbox" }).click();
	await expect(form.getByLabel("Domain", { exact: true })).toHaveAttribute("aria-invalid", "true");
	await expect(form.getByLabel("Domain", { exact: true })).toHaveAttribute("aria-describedby", "form-error-mailbox");
	await expect(form.getByRole("alert")).toHaveText("The domain was not found");
});

test("settings: trusted proxies and a new address confirmed through itself", async ({ page }) => {
	await claim(page);
	await signIn(page);
	await expect(page).toHaveURL(/\/dashboard$/);
	await page.goto("/settings");
	await page.getByRole("tab", { name: "Web access" }).click();
	const old = new URL(page.url()).origin;
	const next = old.replace("127.0.0.1", "localhost");
	const proxies = page.getByLabel("Proxy IP addresses");
	const timestamps = ["2026-12-24T12:34:56Z", "2026-12-24T12:34:56.123456Z", "invalid", null];
	await page.evaluate((values) => {
		const sample = document.createElement("section");
		sample.id = "locale-regression";
		for (const value of values) {
			const time = document.createElement("time");
			time.dataset.ts = "";
			time.textContent = "unchanged";
			if (value !== null) time.setAttribute("datetime", value);
			sample.append(time);
		}
		document.body.append(sample);
		window.jfmLocale.init(sample);
	}, timestamps);
	const formatted = page.locator("#locale-regression time");
	for (const index of [0, 1]) {
		await expect(formatted.nth(index)).toHaveAttribute("title", timestamps[index]);
		await expect(formatted.nth(index)).toContainText("24.12.2026");
		await expect(formatted.nth(index)).toContainText("12:34");
	}
	for (const index of [2, 3]) {
		await expect(formatted.nth(index)).toHaveText("unchanged");
		await expect(formatted.nth(index)).not.toHaveAttribute("title");
	}
	await proxies.fill("127.0.0.1");
	await page.getByRole("button", { name: "Save", exact: true }).click();
	await expect(page.getByRole("alert").filter({ hasText: "Loopback" })).toBeVisible();
	await proxies.fill("192.0.2.1");
	await page.getByRole("button", { name: "Save", exact: true }).click();
	await expect(page.getByText("Trusted proxies: 192.0.2.1")).toBeVisible();
	const address = page.getByLabel("New public address");
	await address.fill("http://mail.example.test");
	await page.getByRole("button", { name: "Save", exact: true }).click();
	await expect(page.getByRole("alert").filter({ hasText: "Use the https address" })).toBeVisible();
	expect(new URL(page.url()).origin).toBe(old);
	await address.fill(next);
	await page.getByRole("button", { name: "Save", exact: true }).click();
	await expect(page.getByText("Waiting for confirmation")).toBeVisible();
	await page.getByRole("button", { name: "Cancel the pending change" }).click();
	await expect(page.getByText("Waiting for confirmation")).toHaveCount(0);
	expect(new URL(page.url()).origin).toBe(old);
	await page.getByLabel("New public address").fill(next);
	await page.getByRole("button", { name: "Save", exact: true }).click();
	await expect(page.getByText("Waiting for confirmation")).toBeVisible();
	await expect(page.locator("[data-list] time[data-ts]")).toHaveAttribute("title", /Z$/);
	expect(await page.locator("[data-list] time[data-ts]").textContent()).not.toBe(await page.locator("[data-list] time[data-ts]").getAttribute("datetime"));
	await page.goto(`${next}/login?next=/settings`);
	await signIn(page);
	await expect(page.getByRole("heading", { name: "Confirm this address" })).toBeVisible();
	await expect(page.locator("#confirm-title + p time[data-ts]")).toHaveAttribute("title", /Z$/);
	await everyLook(page, "settings-confirm");
	await page.getByRole("button", { name: "Confirm this address" }).click();
	await page.getByRole("tab", { name: "Web access" }).click();
	await expect(page.getByRole("heading", { name: "Change the public address" })).toBeVisible();
	expect((await page.request.get(`${old}/login`)).status()).toBe(400);
});

test("setup wizard from the dashboard to the certificate problem, in every look", async ({ page, manager }) => {
	await claim(page);
	await page.goto("/login");
	await signIn(page);
	await page.getByRole("link", { name: "Set up this installation" }).click();
	await page.getByLabel("Host name of the mail server").fill("mail.jfm-fixture.de");
	await page.getByLabel("Mail domain").fill("jfm-fixture.de");
	await page.getByLabel("Password of the postmaster mailbox").fill(PASSWORD);
	await page.getByLabel("Responsible person").fill("Fixture Person");
	await everyLook(page, "setup-identity");
	await page.getByRole("button", { name: "Continue" }).click();
	await expect(page.getByRole("heading", { name: "Step 2 of 3: Certificate" })).toBeVisible();
	await expect(page.getByText("After installing manual mode")).toBeVisible();
	await page.getByRole("radio", { name: "Manually:" }).check();
	const manualSent = page.waitForRequest("**/api/v1/setup/tls");
	await page.getByRole("button", { name: "Continue" }).click();
	expect((await manualSent).postDataJSON()).toMatchObject({ tls_mode: "manual", accept_terms: false, directory: "letsencrypt" });
	await expect(page.getByRole("heading", { name: "Step 3 of 3: Summary" })).toBeVisible();
	await page.getByRole("link", { name: "Change the certificate settings" }).click();
	await page.getByRole("radio", { name: "Automatically" }).check();
	await page.getByRole("button", { name: "Continue" }).click();
	await expect(page.getByLabel("Contact address for the certificate authority")).toBeFocused();
	await page.getByLabel("Contact address for the certificate authority").fill("admin@jfm-fixture.de");
	const automaticSent = page.waitForRequest("**/api/v1/setup/tls");
	await page.getByRole("button", { name: "Continue" }).click();
	expect((await automaticSent).postDataJSON()).toMatchObject({ tls_mode: "acme-http-01", accept_terms: false, contact: "admin@jfm-fixture.de" });
	await expect(page.getByLabel("I accept the terms")).toBeFocused();
	await page.getByLabel("I accept the terms").check();
	await everyLook(page, "setup-tls");
	// The page offers only accepted choices, so these refusals are injected.
	for (const [field, control] of [["directory", page.getByLabel("Directory")], ["tls_mode", page.getByRole("radio").first()]]) {
		await page.route("**/api/v1/setup/tls", (route) => route.fulfill({ status: 422, json: { detail: "Refused choice", field } }), { times: 1 });
		await page.getByRole("button", { name: "Continue" }).click();
		await expect(control).toHaveAttribute("aria-invalid", "true");
		await expect(control).toHaveAttribute("aria-describedby", /form-error-setup-tls/);
		await expect(control).toBeFocused();
	}
	await page.getByRole("button", { name: "Continue" }).click();
	await expect(page.getByText("mail.jfm-fixture.de")).toBeVisible();
	await everyLook(page, "setup-summary");
	await page.getByRole("button", { name: "Set up and start" }).click();
	await expect(page.getByText("Mail reception is not switched on yet.")).toBeVisible();
	await expect(page.getByRole("button", { name: "Complete the setup" })).toBeHidden();
	await manager.steer("certificate-failed");
	await expect(page.getByText("The certificate authority cannot reach port 80.")).toBeVisible();
	await everyLook(page, "setup-status");
	// The poll replaces the certificate section; what can be pressed stays usable.
	await manager.steer("incomplete");
	await page.reload();
	await manager.steer("certificate-pending");
	await page.reload();
	await manager.steer("certificate-failed");
	await expect(page.getByText("The certificate authority cannot reach port 80.")).toBeVisible();
	await expect(page.getByRole("button", { name: "Complete the setup" })).toBeEnabled();
});

test("manual setup upload keeps PEM on refusal and sends the installed revision", async ({ page }) => {
	await claim(page);
	await page.goto("/login");
	await signIn(page);
	await expect(page).toHaveURL(/\/dashboard$/);
	await page.goto("/wizard");
	await page.getByLabel("Host name of the mail server").fill("mail.jfm-fixture.de");
	await page.getByLabel("Mail domain").fill("jfm-fixture.de");
	await page.getByLabel("Password of the postmaster mailbox").fill(PASSWORD);
	await page.getByLabel("Responsible person").fill("Fixture Person");
	await page.getByRole("button", { name: "Continue" }).click();
	await page.getByRole("radio", { name: "Manually:" }).check();
	await page.getByRole("button", { name: "Continue" }).click();
	await page.getByRole("button", { name: "Set up and start" }).click();
	const chain = page.getByLabel("Certificate chain (PEM)");
	const key = page.getByLabel("Private key (PEM)");
	await chain.fill("synthetic certificate");
	await key.fill("synthetic private key");
	// Broker publication is mocked here; owning Python tests verify the real API/staging boundary.
	await page.route("**/api/v1/setup/certificate", route => route.fulfill({ status: 422, json: { detail: "Invalid pair", field: "key" } }), { times: 1 });
	await page.getByRole("button", { name: "Upload certificate" }).click();
	await expect(key).toHaveAttribute("aria-invalid", "true");
	await expect(key).toHaveAttribute("aria-describedby", /form-error-setup-certificate/);
	await expect(key).toBeFocused();
	await expect(key).toHaveValue("synthetic private key");
	await expect(chain).toHaveValue("synthetic certificate");
	await page.route("**/api/v1/setup/certificate", async route => {
		expect(route.request().postDataJSON()).toEqual({ chain: "synthetic certificate", key: "synthetic private key", expected_version: 2, expected_revision: 1 });
		await route.fulfill({ status: 200, json: { revision: 1 } });
	}, { times: 1 });
	await page.getByRole("button", { name: "Upload certificate" }).click();
	await expect(key).toHaveValue("");
	await page.route("**/api/v1/setup/seal", async route => {
		expect(route.request().postDataJSON()).toEqual({ expected_version: 2, expected_revision: 1 });
		await route.fulfill({ status: 409, json: { detail: "Mail configuration is not ready" } });
	}, { times: 1 });
	await page.getByRole("button", { name: "Finish setup and start mail" }).click();
	await expect(page.getByText("Mail configuration is not ready")).toBeVisible();
	await expect(page.getByRole("button", { name: "Finish setup and start mail" })).toBeEnabled();
});

test("dashboard widgets: dialog, keyboard, drag, saved layout and one column", async ({ page }) => {
	await claim(page);
	await signIn(page);
	await expect(page).toHaveURL(/\/dashboard$/);
	await page.setViewportSize(SIZES.wide);
	const widget = (name) => page.locator(`[data-widget="${name}"]`);
	const saved = () => page.waitForResponse((reply) => reply.url().endsWith("/dashboard/layout") && reply.status() === 200);
	await page.getByRole("button", { name: "Edit dashboard" }).click();
	await page.getByRole("button", { name: "Edit Widgets" }).click();
	await scan(page);
	const dialog = page.getByRole("dialog", { name: "Edit Widgets" });
	await expect(dialog.locator('input[type="number"]')).toHaveCount(0);
	await dialog.getByRole("button", { name: "Remove widget: Storage" }).click();
	await expect(widget("storage")).toBeHidden();
	await expect(dialog.getByRole("button", { name: "Add widget: Storage" })).toBeVisible();
	await dialog.getByRole("button", { name: "Cancel" }).click();
	await page.getByLabel("Arrange widget").selectOption("engines");
	await page.getByRole("button", { name: "Wider", exact: true }).click();
	await page.getByRole("button", { name: "Wider", exact: true }).click();
	await expect(widget("engines")).toHaveAttribute("gs-w", "6");
	let done = saved();
	await page.getByRole("button", { name: "Done", exact: true }).click();
	await done;
	await page.reload();
	await expect(widget("storage")).toBeHidden();
	await expect(widget("engines")).toHaveAttribute("gs-w", "6");
	await page.getByRole("button", { name: "Edit dashboard" }).click();
	const handle = await widget("interface").getByRole("heading").boundingBox();
	await page.mouse.move(handle.x + 5, handle.y + 5);
	await page.mouse.down();
	await page.mouse.move(handle.x - 850, handle.y + 5, { steps: 20 });
	await page.mouse.up();
	await expect(widget("interface")).toHaveAttribute("gs-x", "0");
	done = saved();
	await page.getByRole("button", { name: "Done" }).click();
	await done;
	await page.reload();
	await expect(widget("interface")).toHaveAttribute("gs-x", "0");
	await page.setViewportSize(SIZES.narrow);
	await expect(page.locator("[data-dashboard]")).not.toHaveClass(/grid-stack/);
	const lefts = await page.locator("[data-widget]:visible").evaluateAll((tiles) => tiles.map((tile) => tile.getBoundingClientRect().left));
	expect(new Set(lefts).size).toBe(1);
	await everyLook(page, "dashboard-arranged");
});

test("dashboard widgets: Escape rolls back the whole edit without saving", async ({ page }) => {
	await claim(page);
	await signIn(page);
	await expect(page).toHaveURL(/\/dashboard$/);
	await page.setViewportSize(SIZES.wide);
	let saves = 0;
	page.on("request", request => {
		if (request.method() === "PUT" && request.url().endsWith("/dashboard/layout")) saves += 1;
	});
	await expect(page.getByRole("button", { name: "Edit dashboard" })).toBeVisible();
	await expect(page.locator("[data-widget]")).toHaveCount(9);
	for (const inDialog of [true, false]) {
		await page.getByRole("button", { name: "Edit dashboard" }).click();
		const original = await page.locator("[data-widget]").evaluateAll(items => items.map(item => ({
			id: item.dataset.widget, hidden: item.hidden,
			x: item.getAttribute("gs-x"), y: item.getAttribute("gs-y"), w: item.getAttribute("gs-w"),
		})));
		await page.getByRole("button", { name: "Edit Widgets" }).click();
		const dialog = page.getByRole("dialog", { name: "Edit Widgets" });
		await dialog.getByRole("button", { name: "Remove widget: Storage" }).click();
		if (!inDialog) await dialog.getByRole("button", { name: "Cancel" }).click();
		await page.keyboard.press("Escape");
		await expect(dialog).toBeHidden();
		await expect(page.getByRole("button", { name: "Edit dashboard" })).toBeFocused();
		await expect(page.getByRole("button", { name: "Done", exact: true })).toBeHidden();
		expect(await page.locator("[data-widget]").evaluateAll(items => items.map(item => ({
			id: item.dataset.widget, hidden: item.hidden,
			x: item.getAttribute("gs-x"), y: item.getAttribute("gs-y"), w: item.getAttribute("gs-w"),
		})))).toEqual(original);
	}
	expect(saves).toBe(0);
	await page.getByRole("button", { name: "Edit dashboard" }).click();
	await page.getByRole("button", { name: "Reset layout" }).click();
	const saved = page.waitForResponse(reply => reply.url().endsWith("/dashboard/layout") && reply.status() === 200);
	await page.getByRole("button", { name: "Done", exact: true }).click();
	await saved;
	expect(saves).toBe(1);
	await page.reload();
	await expect(page.locator('[data-widget="storage"]')).toBeVisible();
});
