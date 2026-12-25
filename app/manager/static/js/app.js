//
// app/manager/static/js/app.js
// Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
// SPDX-License-Identifier: MPL-2.0
//

"use strict";
(function initializeApp(root) {
	const doc = root.document;
	const page = doc.body.dataset.page;
	const RETURN_TARGETS = new Set(["/dashboard", "/domains", "/mailboxes", "/aliases", "/settings", "/password", "/wizard", "/users", "/audit"]);
	const NOTICES = {
		expired: "Your session has ended. Sign in again.",
		"logged-out": "You are signed out.",
		claimed: "The administrator was created. Sign in.",
	};
	const MAX_PASSWORD = 64;
	const REQUEST_TIMEOUT = 30000;
	const UNREACHABLE = "The manager did not answer. Check the connection and try again.";
	const find = (selector) => doc.querySelector(selector);
	const query = new URLSearchParams(root.location.search);

	async function api(path, { method = "GET", body, csrf, signal } = {}) {
		const controller = new root.AbortController();
		const timeout = root.setTimeout(() => controller.abort(), REQUEST_TIMEOUT);
		const headers = {};
		if (body !== undefined) headers["Content-Type"] = "application/json";
		if (csrf) headers["X-CSRF-Token"] = csrf;
		try {
			const response = await root.fetch(`/api/v1/${path}`, {
				method,
				headers,
				credentials: "same-origin",
				body: body === undefined ? undefined : JSON.stringify(body),
				signal: signal ? root.AbortSignal.any([signal, controller.signal]) : controller.signal,
			});
			let data = {};
			if (response.headers.get("content-type")?.startsWith("application/json")) data = await response.json();
			return { status: response.status, data, retryAfter: Number(response.headers.get("retry-after")) || 0 };
		} catch {
			return { status: 0, data: {}, retryAfter: 0 };
		} finally {
			root.clearTimeout(timeout);
		}
	}

	function waiting(seconds) {
		if (!seconds) return "Too many attempts. Try again later.";
		const [amount, unit] = seconds < 120 ? [seconds, "second"] : [Math.ceil(seconds / 60), "minute"];
		const format = new Intl.NumberFormat("en", { style: "unit", unit, unitDisplay: "long" });
		return `Too many attempts. Try again in ${format.format(amount)}.`;
	}

	function failure(reply) {
		if (reply.status === 0) return UNREACHABLE;
		if (reply.status === 429) return waiting(reply.retryAfter);
		if (reply.status === 503) return "The service is temporarily unavailable. Try again shortly.";
		return typeof reply.data.detail === "string" ? reply.data.detail : "The request failed.";
	}

	function expired() {
		const next = RETURN_TARGETS.has(root.location.pathname) ? root.location.pathname : "/dashboard";
		root.location.assign(`/login?next=${encodeURIComponent(next)}&reason=expired`);
	}

	const newKey = () => [...root.crypto.getRandomValues(new Uint8Array(16))].map((byte) => byte.toString(16).padStart(2, "0")).join("");

	// Returns the CSRF token; it is read for each action and never stored.
	async function csrfToken(signal) {
		const reply = await api("auth/session", { signal });
		if (reply.status === 401) expired();
		return reply.status === 200 ? { csrf: reply.data.csrf_token } : { reply };
	}

	function bindForm(name, submit) {
		const form = find(`[data-form="${name}"]`);
		const button = form.querySelector('[type="submit"]');
		const error = form.querySelector("[data-error]");
		const inputs = [...form.querySelectorAll("input[name], textarea[name], select[name]")];
		const submitted = inputs.filter(input => input.required || input.hasAttribute("data-optional"));
		const report = (message, invalid = []) => {
			error.textContent = message;
			error.hidden = !message;
			for (const input of inputs) {
				const marked = invalid.includes(input);
				input.setAttribute("aria-invalid", String(marked));
				const rule = input.dataset.rule ?? input.getAttribute("aria-describedby") ?? "";
				input.dataset.rule = rule;
				const described = marked ? `${rule} ${error.id}`.trim() : rule;
				if (described) input.setAttribute("aria-describedby", described);
				else input.removeAttribute("aria-describedby");
			}
			invalid[0]?.focus();
		};
		let active = null;
		const finish = (attempt) => {
			if (active !== attempt) return;
			active = null;
			button.removeAttribute("aria-busy");
			button.textContent = attempt.label;
		};
		form.addEventListener("submit", async (event) => {
			event.preventDefault();
			if (active) return;
			const empty = inputs.filter((input) => input.required && !input.value);
			if (empty.length) {
				report("Fill in all fields.", empty);
				return;
			}
			// Counted in code points, as the server does.
			const long = inputs.filter((input) => input.type === "password" && [...input.value].length > MAX_PASSWORD);
			if (long.length) {
				report(`Use at most ${MAX_PASSWORD} characters for a password.`, long);
				return;
			}
			const attempt = { controller: new root.AbortController(), cancellable: true, label: button.textContent };
			active = attempt;
			button.textContent = button.dataset.pending;
			button.setAttribute("aria-busy", "true");
			report("");
			try {
				await submit(Object.fromEntries(submitted.map((input) => [input.name, input.value])), report, form, attempt);
			} finally {
				finish(attempt);
			}
		});
		button.disabled = false;
		return () => {
			if (!active?.cancellable) return;
			const attempt = active;
			attempt.controller.abort();
			finish(attempt);
		};
	}

	async function loginPage() {
		const notice = NOTICES[query.get("reason")];
		if (notice) {
			find("[data-notice]").textContent = notice;
			find("[data-notice]").hidden = false;
		}
		bindForm("login", async (values, report, form) => {
			const reply = await api("auth/login", { method: "POST", body: values });
			if (reply.status === 200 || reply.status === 401) form.elements.password.value = "";
			if (reply.status !== 200) {
				report(failure(reply));
				form.elements.password.focus();
				return;
			}
			const next = query.get("next");
			root.location.assign(RETURN_TARGETS.has(next) ? next : "/dashboard");
		});
		const claim = await api("auth/claim");
		find("[data-claim-hint]").hidden = !(claim.data.claim === "unclaimed" && claim.data.available);
	}

	// A mistyped new password would lock its owner out; the repeat never leaves the page.
	function repeated(values, field, form, report) {
		const { password_repeat: again, ...content } = values;
		if (again === values[field]) return content;
		report("The two passwords are not the same.", [form.elements.namedItem("password_repeat")]);
		return null;
	}

	async function claimPage() {
		const state = find("[data-claim-state]");
		// Kept in memory only: a repeat after an interrupted claim must carry the same key.
		const requestKey = newKey();
		let uncertain = false;
		bindForm("claim", async (values, report, form) => {
			const content = repeated(values, "password", form, report);
			if (!content) return;
			const reply = await api("auth/claim", { method: "POST", body: { ...content, request_key: requestKey } });
			const field = (name) => [form.elements.namedItem(name)];
			const detail = String(reply.data.detail ?? "");
			if (reply.status === 201) {
				form.reset();
				const others = reply.data.other_administrators ?? [];
				if (others.length) showOthers(form, others);
				else root.location.assign("/login?reason=claimed");
			} else if (reply.status === 0 || (reply.status === 503 && detail.startsWith("Claim "))) {
				uncertain = true;
				// The server says whether a repeat can succeed; without an answer a repeat is the first step.
				report(
					reply.status === 0 || detail.includes("repeat with the same request key")
						? "The claim may be incomplete. Keep this page open and select Claim again with the same token. " +
								"If that is refused, or the page was reloaded, the operator runs the recover command."
						: "The claim may be incomplete and the new password may not be set. The operator runs the recover command.",
				);
			} else if (reply.status === 403 && detail.startsWith("This address")) {
				report(detail);
			} else if (uncertain && reply.status === 403) {
				// Recover refuses an unclaimed installation, so a mistyped token stays a possible cause.
				report(
					"The claim was refused. Check the token. If it is correct, the earlier attempt may be incomplete: " +
						"the operator runs the recover command.",
					field("token"),
				);
			} else if (uncertain && reply.status === 409) {
				report("The earlier attempt may be incomplete and the new password may not be set. The operator runs the recover command.");
			} else if (reply.status === 403) {
				report("The claim was refused. Check the token; it is valid for 60 minutes.", field("token"));
			} else if (reply.status === 409) report("This installation already has an owner. Sign in instead.");
			else if (reply.status === 422 && detail.startsWith("The name")) report(detail, field("name"));
			else if (reply.status === 422 && detail.startsWith("The password")) report(detail, field("password"));
			else if (reply.status === 422 && detail === "Invalid claim request") report("The token is not valid.", field("token"));
			else report(failure(reply));
		});
		const { protocol, hostname } = root.location;
		if (protocol === "http:" && !["localhost", "127.0.0.1", "[::1]"].includes(hostname)) {
			state.textContent = "This page was opened over plain http, where the installation cannot be claimed. " +
				"Open it through the https address of your reverse proxy.";
			return;
		}
		const reply = await api("auth/claim");
		if (reply.status !== 200 || !reply.data.available) {
			state.textContent = "The installation state is unavailable. Reload the page to check again.";
		} else if (reply.data.claim === "unclaimed") {
			state.hidden = true;
			find('[data-form="claim"]').hidden = false;
		} else {
			state.textContent = "This installation is already claimed.";
			find("[data-claimed]").hidden = false;
		}
	}

	function showOthers(form, names) {
		const panel = find("[data-others]");
		for (const name of names) {
			const item = doc.createElement("li");
			item.textContent = name;
			panel.querySelector("ul").append(item);
		}
		form.hidden = true;
		panel.hidden = false;
		panel.querySelector("h2").focus();
	}

	function passwordDialog() {
		const dialog = find("[data-own-password-dialog]");
		const opener = find("[data-password-open]");
		const form = dialog.querySelector("form");
		const forced = form.dataset.forced === "true";
		for (const input of form.querySelectorAll("input[required]")) {
			input.dataset.rule = input.getAttribute("aria-describedby") ?? "";
		}
		let opening = 0;
		const clear = () => {
			form.reset();
			const error = form.querySelector("[data-error]");
			error.hidden = true;
			error.textContent = "";
			for (const input of form.querySelectorAll("input[required]")) {
				input.setAttribute("aria-invalid", "false");
				const rule = input.dataset.rule;
				if (rule) input.setAttribute("aria-describedby", rule);
				else input.removeAttribute("aria-describedby");
			}
		};
		const open = () => {
			if (dialog.open) return;
			opening += 1;
			clear();
			dialog.showModal();
			form.elements.current_password.focus();
		};
		opener.addEventListener("click", open);
		dialog.querySelector("[data-dialog-cancel]")?.addEventListener("click", () => dialog.close());
		dialog.querySelector("[data-password-logout]")?.addEventListener("click", async (event) => {
			const button = event.currentTarget;
			if (button.disabled) return;
			button.disabled = true;
			try {
				const session = await csrfToken();
				const reply = session.csrf ? await api("auth/logout", { method: "POST", body: {}, csrf: session.csrf }) : session.reply;
				if (reply.status === 204) root.location.assign("/login?reason=logged-out");
				else {
					const error = form.querySelector("[data-error]");
					error.textContent = failure(reply);
					error.hidden = false;
				}
			} finally {
				button.disabled = false;
			}
		});
		dialog.addEventListener("cancel", (event) => {
			if (forced) event.preventDefault();
		});
		dialog.addEventListener("close", () => {
			if (dialog.open) return;
			opening += 1;
			cancelPreparing();
			clear();
			if (!forced) opener.focus();
		});
		const cancelPreparing = bindForm("password", async (values, report, form, attempt) => {
			const sent = opening;
			const content = repeated(values, "new_password", form, report);
			if (!content) return;
			const session = await csrfToken(attempt.controller.signal);
			if (!session.csrf) {
				if (sent === opening && dialog.open) report(failure(session.reply));
				return;
			}
			if (sent !== opening || !dialog.open) return;
			// A dispatched password change may succeed even if its response is lost; do not cancel or duplicate it.
			attempt.cancellable = false;
			const reply = await api("auth/password", { method: "POST", body: content, csrf: session.csrf });
			if (reply.status === 200) {
				if (sent === opening && dialog.open) dialog.close();
				root.jfmToast.success("Password changed", "Other sessions were signed out.");
				if (forced) root.location.assign("/dashboard");
			} else if (reply.status === 401 && reply.data.detail === "Authentication required") expired();
			else if (sent !== opening || !dialog.open) root.jfmToast.error("Password not changed", failure(reply));
			else if (reply.status === 401) report("The current password is wrong.", [form.elements.namedItem("current_password")]);
			else if (reply.status === 422 && String(reply.data.detail).startsWith("The password")) {
				report(reply.data.detail, [form.elements.namedItem("new_password")]);
			} else report(failure(reply));
		});
		opener.disabled = false;
		if (forced) open();
	}

	function shell() {
		const toggle = find("[data-nav-toggle]");
		const nav = doc.getElementById("main-nav");
		const narrow = root.matchMedia("(max-width: 48rem)");
		let open = false;
		const sync = () => {
			toggle.hidden = !narrow.matches;
			nav.hidden = narrow.matches && !open;
			toggle.setAttribute("aria-expanded", String(open));
		};
		toggle.addEventListener("click", () => {
			open = !open;
			sync();
		});
		nav.addEventListener("keydown", (event) => {
			if (event.key !== "Escape" || !narrow.matches) return;
			open = false;
			sync();
			toggle.focus();
		});
		narrow.addEventListener("change", sync);
		sync();

		const dialog = find("[data-logout-dialog]");
		const opener = find("[data-logout]");
		const confirm = find("[data-logout-confirm]");
		opener.addEventListener("click", () => dialog.showModal());
		dialog.querySelector("[data-dialog-cancel]").addEventListener("click", () => dialog.close());
		dialog.addEventListener("close", () => opener.focus());
		confirm.addEventListener("click", async () => {
			confirm.disabled = true;
			const session = await csrfToken();
			const reply = session.csrf ? await api("auth/logout", { method: "POST", csrf: session.csrf }) : session.reply;
			confirm.disabled = false;
			if (reply?.status === 204) root.location.assign("/login?reason=logged-out");
			else if (reply) {
				dialog.close();
				root.jfmToast.error("Not signed out", failure(reply));
			}
		});

		// Asking the server counts as activity, so it happens only on return to the tab, never on a timer.
		const check = async () => {
			if (doc.visibilityState !== "visible") return;
			if ((await api("auth/session")).status === 401) expired();
		};
		doc.addEventListener("visibilitychange", check);
		const ends = find("[data-session-expires]");
		if (ends) root.setTimeout(check, Math.max(Date.parse(ends.getAttribute("datetime")) - Date.now(), 0) + 1000);
		root.addEventListener("pageshow", (event) => {
			if (event.persisted) check();
		});
	}

	root.jfmApp = { api, failure, expired, csrfToken, bindForm, newKey, REQUEST_TIMEOUT };

	if (page === "login") loginPage();
	else if (page === "claim") claimPage();
	else {
		shell();
		passwordDialog();
	}
})(window);
