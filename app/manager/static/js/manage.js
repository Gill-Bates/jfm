//
// app/manager/static/js/manage.js
// Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
// SPDX-License-Identifier: MPL-2.0
//

"use strict";
(function initializeManagement(root) {
	const doc = root.document;
	const { api, failure, expired, csrfToken, bindForm, newKey, REQUEST_TIMEOUT } = root.jfmApp;
	const POLL_SECONDS = [1, 1, 2, 3, 5, 8, 13, 21];
	const find = (selector, scope = doc) => scope.querySelector(selector);
	const UNKNOWN = "The outcome is unknown. Repeating is safe: the same request is not applied twice.";
	// Statuses that say what became of the request; after any other one the attempt is kept.
	const DEFINITE = new Set([200, 201, 404, 409, 422]);
	const unanswered = new Map();
	const dnsRequests = new Set();
	const dnsNotices = new Map();
	const dnsButtons = new Map();
	let polls = 0;
	let timer = 0;

	// A state change of one object is replaced by the next one; each new object is its own attempt.
	const slot = (path, content) => (content.name ?? content.local_part ?? content.selector) === undefined ? path : `${path} ${JSON.stringify(content)}`;

	// An unanswered attempt is resent unchanged: a newer revision or key would apply it a second time.
	async function send(path, content, revisioned = true) {
		const session = await csrfToken();
		if (!session.csrf) return session.reply;
		const id = slot(path, content);
		let body = unanswered.get(id);
		const repeated = Boolean(body) && Object.entries(content).every(([name, value]) => JSON.stringify(body[name]) === JSON.stringify(value));
		if (!repeated) {
			const domain = find("[data-domain-catalog]") && /^domains\/([^/]+)\//.exec(path)?.[1];
			const source = domain ? find(`[data-domain="${domain}"]`) : find("[data-list]");
			const revision = revisioned && !/\/(confirm|cancel)$/.test(path) ? { expected_revision: Number(source.dataset.revision) } : {};
			body = /\/(confirm|cancel)$/.test(path) ? {} : { ...content, ...revision, idempotency_key: newKey() };
			unanswered.set(id, body);
		}
		const reply = await api(path, { method: "POST", body, csrf: session.csrf });
		if (DEFINITE.has(reply.status) && unanswered.get(id) === body) unanswered.delete(id);
		if (reply.status === 401) expired();
		return { ...reply, repeated, unknown: reply.status === 0 || reply.status >= 500 };
	}

	// The list of the shown tenant comes from the server again; nothing is concluded from the click.
	let refreshes = 0;
	let newest = null;
	function refresh() {
		newest = fetchList();
		return newest;
	}

	async function fetchList() {
		const shown = find("[data-list]");
		if (!shown) return;
		const run = ++refreshes;
		const url = new URL(root.location.href);
		if (shown.dataset.tenant) url.searchParams.set("tenant", shown.dataset.tenant);
		let next = null;
		const controller = new root.AbortController();
		const timeout = root.setTimeout(() => controller.abort(), REQUEST_TIMEOUT);
		try {
			const response = await root.fetch(url, { credentials: "same-origin", signal: controller.signal });
			if (response.redirected) expired();
			if (response.ok) next = find("[data-list]", new root.DOMParser().parseFromString(await response.text(), "text/html"));
		} catch {
			next = null;
		} finally {
			root.clearTimeout(timeout);
		}
		// An overtaken fetch has the outcome of the one that overtook it.
		if (run !== refreshes) return newest;
		if (!next) return false;
		const current = find("[data-list]");
		const active = current.contains(doc.activeElement) ? doc.activeElement.dataset.key ?? doc.activeElement.id : "";
		const expanded = [...current.querySelectorAll("details[open]")].map(node => node.querySelector("[data-dns-domain]")?.dataset.dnsDomain).filter(Boolean);
		current.replaceWith(doc.adoptNode(next));
		for (const panel of next.querySelectorAll("[data-dns-domain]")) {
			const domain = panel.dataset.dnsDomain;
			if (!dnsRequests.has(domain)) continue;
			const button = find("[data-dns-check]", panel);
			if (button) { button.disabled = true; button.setAttribute("aria-busy", "true"); dnsButtons.get(domain).add(button); }
			const notice = find("[data-dns-notice]", panel);
			if (notice) { notice.textContent = dnsNotices.get(domain); notice.hidden = false; }
		}
		for (const node of next.querySelectorAll("[data-dns-domain]")) if (expanded.includes(node.dataset.dnsDomain)) node.closest("details").open = true;
		root.jfmLocale?.init(next);
		if (active) (find(`[data-key="${active}"]`, next) ?? find("#list-title", next)).focus();
		return true;
	}

	function poll() {
		root.clearTimeout(timer);
		const list = find("[data-list]");
		if (list?.dataset.pending !== "true") return;
		if (polls >= POLL_SECONDS.length) {
			const notice = find("[data-poll-stopped]", list);
			notice.hidden = false;
			notice.textContent = "Still pending. Reload the page to check again.";
			return;
		}
		timer = root.setTimeout(async () => {
			polls += 1;
			await refresh();
			poll();
		}, POLL_SECONDS[polls] * 1000);
	}

	async function reload() {
		root.clearTimeout(timer);
		const shown = await refresh();
		polls = 0;
		poll();
		return shown;
	}

	async function changed(message) {
		await reload();
		root.jfmToast.success("Saved", message);
	}

	// After these the shown list may be behind the server.
	async function settle(reply) {
		if (reply.unknown || reply.data.code === "stale_revision") await reload();
	}

	const describe = (reply) => reply.unknown && reply.data.code !== "dkim_unresolved" ? UNKNOWN : failure(reply);

	function explain(reply, report, form) {
		const field = reply.data.field && form.elements.namedItem(reply.data.field);
		report(describe(reply), field ? [field] : []);
	}

	async function refused(reply, report, form) {
		await settle(reply);
		explain(reply, report, form);
	}

	// The tenant of the shown list, whatever the picker says by now.
	const tenantPath = () => `tenants/${encodeURIComponent(find("[data-list]").dataset.tenant)}`;
	const objectPath = (path) => find("[data-domain-catalog]") ? path : `${tenantPath()}/${path}`;
	const form = (name) => find(`[data-form="${name}"]`);

	if (form("tenant")) {
		bindForm("tenant", async (values, report, element) => {
			const reply = await send("tenants", { name: values.name }, false);
			if (reply.status === 201) root.location.assign(`/domains?tenant=${encodeURIComponent(reply.data.id)}`);
			else await refused(reply, report, element);
		});
	}
	if (form("domain")) {
		bindForm("domain", async (values, report, element) => {
			const name = values.name;
			const reply = await send("domains", { name }, false);
			if (reply.status !== 201) {
				await refused(reply, report, element);
				if (!find("[data-create-dialog]").open) root.jfmToast.warning("Not added", describe(reply));
				return;
			}
			if (element.elements.name.value === name) {
				element.reset();
				find("[data-create-dialog]").close();
			}
			await changed("The domain was stored. Native effectiveness is not yet observed.");
		});
	}
	// Empty means the default; undefined means the text is no usable number and was reported.
	function sendLimits(element, report) {
		const content = {};
		for (const name of ["per_hour", "per_day"]) {
			const input = element.elements[name];
			const text = input.value.trim();
			if (text && !(/^\d+$/.test(text) && Number(text) >= 1 && Number(text) <= 100000)) {
				report("Enter a whole number from 1 to 100000, or leave it empty for the default.", [input]);
				return undefined;
			}
			content[name] = text ? Number(text) : null;
		}
		return content;
	}

	if (form("mailbox")) {
		bindForm("mailbox", async (values, report, element) => {
			const { quota, unit, domain_id: domain } = element.elements;
			const bytes = Number(quota.value) * Number(unit.value);
			if (!/^\d+$/.test(quota.value.trim()) || !Number.isSafeInteger(bytes)) {
				report("Enter the quota as a whole number; 0 means unlimited.", [quota]);
				return;
			}
			const limits = sendLimits(element, report);
			if (!limits) return;
			const content = { domain_id: domain.value, local_part: values.local_part, quota_bytes: bytes, ...limits };
			const reply = await send(`${tenantPath()}/mailboxes`, content);
			if (reply.status !== 201) return refused(reply, report, element);
			element.elements.local_part.value = "";
			await changed("The mailbox was stored. Set its password next.");
		});
	}

	if (form("dkim")) {
		bindForm("dkim", async (values, report, element) => {
			const path = objectPath(`domains/${encodeURIComponent(element.dataset.domain)}/dkim`);
			const reply = await send(path, { selector: values.selector.trim() }, false);
			if (reply.status !== 201) return refused(reply, report, element);
			element.reset();
			report("");
			const { selector, state } = reply.data;
			const shown = await reload();
			const since = state === "retired" || state === "deleted";
			const unchecked = state === "unknown" && reply.repeated;
			announce({ shown, since, unchecked }, `the key ${selector}`, `The key ${selector} was created. Signing is not active yet.`);
		});
	}

	const changedFields = (element) => [...element.querySelectorAll("input, select")].filter((input) =>
		input.tagName === "SELECT" ? !input.selectedOptions[0].defaultSelected : input.value !== input.defaultValue);
	const keep = (input, value) => {
		if (input.tagName === "SELECT") for (const option of input.options) option.defaultSelected = option.value === value;
		else input.defaultValue = value;
	};

	// One button saves a tab: each changed value on its own, in the order given, stopping at the first refusal.
	const settingsForm = (name, steps) => {
		if (!form(name)) return;
		bindForm(name, async (values, report, element) => {
			const changes = changedFields(element);
			const wanted = steps.filter((step) => changes.includes(element.elements[step.field]));
			if (!wanted.length) return report("Nothing was changed.");
			for (const step of wanted) {
				const input = element.elements[step.field];
				const value = values[step.field];
				const problem = step.check?.(value);
				if (problem) return report(problem, [input]);
				const reply = await send(step.path, step.content(value));
				if (reply.status !== 200) return refused(reply, report, element);
				const accepted = step.accepted ? step.accepted(reply.data) : value;
				if (input.value === value) input.value = accepted;
				keep(input, accepted);
				await reload();
			}
			// These change what the page offers, and a shorter lifetime can end this very session.
			if (wanted.some((step) => step.again)) return root.location.assign("/settings");
			root.jfmToast.success("Saved", "The settings were stored.");
		});
	};
	settingsForm("settings-general", [
		{
			field: "attachment_mb",
			path: "settings/mail-size",
			check: (value) => (/^\d+$/.test(value.trim()) ? "" : "Enter a whole number of MB."),
			content: (value) => ({ attachment_mb: Number(value) }),
		},
		{ field: "session_days", path: "settings/session-lifetime", again: true, content: (value) => ({ session_days: value ? Number(value) : null }) },
	]);
	settingsForm("settings-smtp", [
		{
			field: "smtp_sending_addresses", path: "settings/smtp-sending-addresses",
			content: (value) => ({ smtp_sending_addresses: addresses(value) }),
			accepted: (data) => data.smtp_sending_addresses.addresses.join(", "),
		},
	]);
	// The proxies go first: a started address change must not be held up by a refused proxy list.
	settingsForm("settings-access", [
		{ field: "trusted_proxies", path: "settings/trusted-proxies", again: true, content: (value) => ({ trusted_proxies: addresses(value) }) },
		{ field: "public_url", path: "settings/public-url", again: true, content: (value) => ({ public_url: value.trim() }) },
	]);

	const addressForm = (name, path) => {
		if (!form(name)) return;
		bindForm(name, async (_values, report, element) => {
			const reply = await send(path, {});
			if (reply.status !== 200) return refused(reply, report, element);
			root.location.assign("/settings");
		});
	};
	addressForm("public-url-confirm", "settings/public-url/confirm");
	addressForm("public-url-cancel", "settings/public-url/cancel");

	if (form("settings-general")) {
		const input = form("settings-general").elements.attachment_mb;
		const output = find("[data-message-size]");
		// The formula of app/manager/mailsize.py, shown before saving.
		input.addEventListener("input", () => {
			const bytes = Math.ceil((Number(input.value) * 1048576) / 57) * 78 + 1048576;
			output.textContent = /^\d+$/.test(input.value.trim()) ? `${(bytes / 1048576).toFixed(1)} MiB` : "-";
		});
	}

	if (form("settings-access")) {
		const input = form("settings-access").elements.trusted_proxies;
		const output = find("[data-client-after]");
		let previews = 0;
		input.addEventListener("change", async () => {
			const run = ++previews;
			const session = await csrfToken();
			if (!session.csrf) return;
			const body = { trusted_proxies: addresses(input.value) };
			const reply = await api("settings/trusted-proxies/preview", { method: "POST", body, csrf: session.csrf });
			if (run !== previews) return;
			output.textContent = reply.status === 200 ? reply.data.client_after : failure(reply);
		});
	}

	async function retire(path, name) {
		const reply = await send(objectPath(path), {}, false);
		if (reply.status === 200) return changed(`The key ${name} was retired.`);
		await reload();
		if (reply.unknown) root.jfmToast.warning("Outcome unknown", describe(reply));
		else root.jfmToast.error("Not retired", failure(reply));
	}

	async function checkDns(button) {
		const domain = button.dataset.dnsCheck;
		if (dnsRequests.has(domain)) return;
		dnsRequests.add(domain);
		dnsButtons.set(domain, new Set([button]));
		button.disabled = true;
		button.setAttribute("aria-busy", "true");
		const noticeForDomain = (message) => {
			dnsNotices.set(domain, message);
			const panel = [...doc.querySelectorAll("[data-dns-domain]")].find(node => node.dataset.dnsDomain === domain);
			const notice = panel?.querySelector("[data-dns-notice]");
			if (notice) { notice.textContent = message; notice.hidden = false; }
		};
		noticeForDomain("Requesting a check. Cached results remain unchanged until an attempt completes.");
		try {
			const session = await csrfToken();
			const reply = session.csrf ? await api(`domains/${encodeURIComponent(domain)}/dns/check`, { method: "POST", body: {}, csrf: session.csrf }) : session.reply;
			if (reply.status === 401) return expired();
			if (reply.status === 202) {
				const shown = await reload();
				noticeForDomain(shown ? "Check requested, not passed. Reload to read newer cached results." : "Check requested, but the cached view could not be refreshed. Reload to try again.");
			} else {
				noticeForDomain(reply.status === 0 || reply.status >= 500 ? "The request outcome is unknown. Reload cached results before requesting again." : failure(reply));
			}
		} finally {
			dnsRequests.delete(domain);
			dnsNotices.delete(domain);
			for (const current of dnsButtons.get(domain)) { current.disabled = false; current.removeAttribute("aria-busy"); }
			dnsButtons.delete(domain);
		}
	}

	async function copy(id, label) {
		try {
			await root.navigator.clipboard.writeText(doc.getElementById(id).textContent);
			root.jfmToast.success("Copied", `${label} is in the clipboard.`);
		} catch {
			root.jfmToast.error("Not copied", "Select the text and copy it by hand.");
		}
	}

	const addresses = (text) => text.split(/[\s,;]+/).filter(Boolean);
	if (form("alias")) {
		bindForm("alias", async (values, report, element) => {
			const { domain_id: domain, targets } = element.elements;
			const content = { domain_id: domain.value, local_part: values.local_part, targets: addresses(targets.value) };
			const reply = await send(`${tenantPath()}/aliases`, content);
			if (reply.status !== 201) return refused(reply, report, element);
			element.elements.local_part.value = "";
			targets.value = "";
			await changed("The alias was stored.");
		});
	}

	// A repeat can be answered with its first success although the tenant was changed since.
	const overtaken = (reply) => reply.repeated && Number(find("[data-list]").dataset.revision) !== reply.data.revision;

	// `unchecked`: a replayed answer whose present state could not be read.
	function announce({ shown, since = false, unchecked = false }, what, message) {
		if (since) root.jfmToast.warning(`Check ${what}`, "They were stored, and something was changed since.");
		else if (unchecked) root.jfmToast.warning("Outcome unknown", "Reload the page to see the current state.");
		else if (!shown) root.jfmToast.warning("Saved", `${message} The list could not be refreshed; reload the page.`);
		else root.jfmToast.success("Saved", message);
	}

	async function stored(reply, what, message) {
		const shown = await reload();
		announce({ shown, since: shown && overtaken(reply), unchecked: !shown && reply.repeated }, what, message);
	}

	// One command per role address; a repeat only sends what is still missing.
	async function pointRoles(button) {
		const domain = button.dataset.point;
		const mailbox = find(`#roles-${domain}`).value;
		const wanted = ["postmaster", "abuse"].filter((role) => role in button.dataset);
		const canonical = Boolean(find("[data-domain-catalog]"));
		const aliases = wanted.map((role) => [role, button.dataset[role]]);
		button.disabled = true;
		let problem = "";
		const outcome = { shown: true, since: false, unchecked: false };
		for (const [role, alias] of aliases) {
			const reply = alias
				? await send(canonical ? `domains/${domain}/aliases/${alias}/targets` : `${tenantPath()}/aliases/${alias}/targets`, { targets: [mailbox] })
				: await send(canonical ? `domains/${domain}/aliases` : `${tenantPath()}/aliases`, {
					...(canonical ? {} : { domain_id: domain }), local_part: role, targets: [mailbox],
				});
			if (reply.status !== 200 && reply.status !== 201) {
				problem = `${role}: ${reply.unknown ? UNKNOWN : failure(reply)} Try again.`;
				break;
			}
			outcome.shown = await reload();
			const revision = canonical ? find(`[data-domain="${domain}"]`)?.dataset.revision : find("[data-list]").dataset.revision;
			outcome.since ||= outcome.shown && Number(revision) !== reply.data.revision;
			outcome.unchecked ||= !outcome.shown && reply.repeated;
		}
		if (problem) await reload();
		button.disabled = false;
		const note = find(`[data-point-error="${domain}"]`);
		if (problem && note) {
			note.textContent = problem;
			note.hidden = false;
		} else if (problem) root.jfmToast.error("Not saved", problem);
		if (!problem || outcome.since) announce(outcome, "the role addresses", "The role addresses were stored.");
	}

	const dialogs = [...doc.querySelectorAll("[data-password-dialog], [data-disable-dialog], [data-targets-dialog], [data-limits-dialog]")];
	let opener = "";
	let target = null;
	let openings = 0;
	for (const dialog of dialogs) {
		find("[data-dialog-cancel]", dialog).addEventListener("click", () => dialog.close());
		dialog.addEventListener("close", () => {
			const password = find('input[type="password"]', dialog);
			if (password) {
				password.value = "";
				unanswered.delete(`${tenantPath()}/${target.path}`);
			}
			(find(`[data-key="${opener}"]`) ?? find("#list-title"))?.focus();
		});
	}

	const passwordDialog = find("[data-password-dialog]");
	let reportPassword = null;
	if (passwordDialog) {
		bindForm("mailbox-password", async (values, report, element) => {
			reportPassword = report;
			const { path, name } = target;
			const opening = openings;
			const reply = await send(`${tenantPath()}/${path}`, { password: values.password });
			if (reply.status !== 200) await settle(reply);
			// The answer belongs to the opening that sent it, not to whatever the dialog shows now.
			if (opening !== openings || !passwordDialog.open) {
				if (reply.status === 200) await changed(`The password of ${name} was stored.`);
				else {
					if (reply.unknown) root.jfmToast.warning("Outcome unknown", `The password of ${name} may have been stored.`);
					else root.jfmToast.error("Not saved", `${name}: ${failure(reply)}`);
				}
				return;
			}
			if (reply.status !== 200) return explain(reply, report, element);
			passwordDialog.close();
			await changed("The password was stored.");
		});
	}

	const limitsDialog = find("[data-limits-dialog]");
	let reportLimits = null;
	if (limitsDialog) {
		bindForm("mailbox-limits", async (_values, report, element) => {
			reportLimits = report;
			const { path, name } = target;
			const opening = openings;
			const content = sendLimits(element, report);
			if (!content) return;
			const reply = await send(`${tenantPath()}/${path}`, content);
			if (reply.status !== 200) await settle(reply);
			if (opening !== openings || !limitsDialog.open) {
				if (reply.status === 200) await changed(`The sending limit of ${name} was stored.`);
				else root.jfmToast.error("Not saved", `${name}: ${reply.unknown ? UNKNOWN : failure(reply)}`);
				return;
			}
			if (reply.status !== 200) return explain(reply, report, element);
			limitsDialog.close();
			await changed("The sending limit was stored.");
		});
	}

	const targetsDialog = find("[data-targets-dialog]");
	let reportTargets = null;
	if (targetsDialog) {
		bindForm("alias-targets", async (_values, report, element) => {
			reportTargets = report;
			const { path, name } = target;
			const opening = openings;
			const reply = await send(`${tenantPath()}/${path}`, { targets: addresses(element.elements.targets.value) });
			if (reply.status !== 200) await settle(reply);
			if (opening !== openings || !targetsDialog.open) {
				if (reply.status === 200) await stored(reply, `the targets of ${name}`, `The targets of ${name} were stored.`);
				else root.jfmToast.error("Not saved", `${name}: ${reply.unknown ? UNKNOWN : failure(reply)}`);
				return;
			}
			if (reply.status !== 200) return explain(reply, report, element);
			targetsDialog.close();
			await stored(reply, "the targets", "The targets were stored.");
		});
	}

	const disableDialog = find("[data-disable-dialog]");
	const confirm = find("[data-disable-confirm]");

	// A repeat can be answered with its first success although the object was changed since.
	async function confirmed(path, enabled, message) {
		if (!(await reload())) root.jfmToast.warning("Outcome unknown", "Reload the page to see the current state.");
		else if (find(`[data-list] [data-${enabled ? "disable" : "enable"}="${path}"]`)) root.jfmToast.success("Saved", message);
		else root.jfmToast.warning("Not saved", "This object was changed in the meantime. Check it and try again.");
	}

	async function setEnabled(path, enabled) {
		const reply = await send(objectPath(path), { enabled });
		const stored = enabled ? "Enabling was stored." : "Disabling was stored.";
		if (reply.status === 200) return reply.repeated ? confirmed(path, enabled, stored) : changed(stored);
		await settle(reply);
		// Where the page already says what enabling needs, a second message would only repeat it.
		const steps = reply.data.code === "mandatory_address_dependency" && find(`[data-list] [data-steps="${path}"]`);
		if (steps) steps.focus();
		else if (reply.unknown) root.jfmToast.warning("Outcome unknown", UNKNOWN);
		else root.jfmToast.error("Not saved", failure(reply));
	}

	async function remove(path, name) {
		const reply = await send(objectPath(path), {});
		if (reply.status === 200) return changed(`${name} was deleted.`);
		await settle(reply);
		if (reply.unknown) root.jfmToast.warning("Outcome unknown", UNKNOWN);
		else root.jfmToast.error("Not deleted", failure(reply));
	}

	confirm.addEventListener("click", async () => {
		confirm.disabled = true;
		disableDialog.close();
		if (target.retires) await retire(target.path, target.name);
		else await (target.deletes ? remove(target.path, target.name) : setEnabled(target.path, false));
		confirm.disabled = false;
	});

	function askToConfirm(title, text, action) {
		find("[data-disable-title]").textContent = title;
		find("[data-disable-text]").textContent = text;
		confirm.textContent = action;
		disableDialog.showModal();
	}

	doc.addEventListener("click", async (event) => {
		const button = event.target.closest(
			"[data-password], [data-limits], [data-disable], [data-enable], [data-delete], [data-targets], [data-point], [data-retire], [data-copy], [data-signing], [data-dns-check]",
		);
		if (!button) return;
		if (button.dataset.dnsCheck) return checkDns(button);
		if (button.dataset.signing) {
			button.disabled = true;
			const reply = await send(`domains/${button.dataset.signing}/dkim/signing`, {
				selector: button.dataset.selector || null, expected_revision: Number(button.dataset.revision),
			}, false);
			if (reply.status === 200) await changed("The signing selector was stored. Native signature effectiveness is not yet observed.");
			else if (reply.unknown) root.jfmToast.warning("Outcome unknown", describe(reply));
			else { await settle(reply); root.jfmToast.error("Not stored", failure(reply)); }
			button.disabled = false;
			return;
		}
		opener = button.dataset.key;
		if (button.dataset.point) return pointRoles(button);
		if (button.dataset.copy) return copy(button.dataset.copy, button.dataset.name);
		const { password, limits, hour, day, disable, enable, targets, name, kind, roles, rolesUnknown, usedBy, current } = button.dataset;
		const deletes = button.dataset.delete;
		const retires = button.dataset.retire;
		const path = password ?? limits ?? disable ?? enable ?? targets ?? deletes ?? retires;
		target = { path, name, deletes: Boolean(deletes), retires: Boolean(retires) };
		if (password) {
			openings += 1;
			find("[data-password-name]").textContent = name;
			reportPassword?.("");
			passwordDialog.showModal();
		} else if (limits) {
			openings += 1;
			find("[data-limits-name]").textContent = name;
			find('[name="per_hour"]', limitsDialog).value = hour;
			find('[name="per_day"]', limitsDialog).value = day;
			reportLimits?.("");
			limitsDialog.showModal();
		} else if (targets) {
			openings += 1;
			find("[data-targets-name]").textContent = name;
			find('[name="targets"]', targetsDialog).value = current.split(" ").join("\n");
			reportTargets?.("");
			targetsDialog.showModal();
		} else if (retires) {
			const text = "The key is then no longer usable for new signatures. It is kept for 30 days and then deleted. Keep its DNS record published until then. This cannot be undone.";
			askToConfirm(`Retire ${name}?`, text, "Retire");
		} else if (deletes) {
			const used = usedBy ? ` It is a target of ${usedBy}, so it cannot be deleted before they stop using it.` : "";
			askToConfirm(`Delete ${name}?`, `Mail to ${name} is no longer accepted. Stored mail stays.${used}`, "Delete");
		} else if (disable) {
			const text =
				(kind === "domain" ? "All mailboxes of this domain get" : "This mailbox gets") +
				" no new mail and no new logins. Stored mail stays. Sessions already open stay open for now." +
				(roles ? ` This mailbox receives the mail for ${roles}; disabling it is refused while no other target does.` : "") +
				(rolesUnknown === undefined ? "" : " Whether it receives mail for a role address is unknown.");
			askToConfirm(`Disable ${name}?`, text, "Disable");
		} else setEnabled(enable, true);
	});

	const version = () => Number(find("[data-list]").dataset.version);

	// The draft's version guards every step; a repeated request is safe without a request key.
	async function setupStep(path, content, next, report, element) {
		const session = await csrfToken();
		const reply = session.csrf
			? await api(`setup/${path}`, { method: "POST", body: { ...content, expected_version: version() }, csrf: session.csrf })
			: session.reply;
		if (reply.status === 200) return root.location.assign(`/wizard?step=${next}`);
		if (reply.status === 401) return expired();
		const field = reply.data.field && element.elements.namedItem(reply.data.field);
		// A radio group is a list of its buttons; each of them carries the error.
		const invalid = field instanceof root.RadioNodeList ? [...field] : field ? [field] : [];
		report(typeof reply.data.detail === "string" ? reply.data.detail : failure(reply), invalid);
	}

	if (form("setup-identity")) {
		bindForm("setup-identity", (_values, report, element) => {
			const { host_name: host, mail_domain: domain, password, responsible, abuse_target: abuse } = element.elements;
			const content = { host_name: host.value, mail_domain: domain.value, password: password.value, responsible: responsible.value, abuse_target: abuse.value };
			return setupStep("identity", content, "tls", report, element);
		});
	}
	if (form("setup-tls")) {
		bindForm("setup-tls", (_values, report, element) => {
			const { tls_mode: mode, directory, contact, accept_terms: terms } = element.elements;
			const content = { tls_mode: mode.value, directory: directory.value, contact: contact.value, accept_terms: terms.checked };
			return setupStep("tls", content, "summary", report, element);
		});
	}
	if (form("setup-confirm")) {
		bindForm("setup-confirm", (_values, report, element) => setupStep("confirm", {}, "status", report, element));
	}
	if (form("setup-certificate")) {
		bindForm("setup-certificate", (_values, report, element) => {
			const { chain, key } = element.elements;
			const content = { chain: chain.value, key: key.value, expected_revision: Number(find("[data-list]").dataset.revision) };
			const body = { ...content, expected_version: Number(doc.body.dataset.setupVersion) };
			if (new root.TextEncoder().encode(JSON.stringify(body)).length > 8192) {
				report("The encoded certificate request must fit 8192 bytes. Remove unnecessary PEM whitespace.", [chain, key]);
				return;
			}
			return setupStep("certificate", content, "status", report, element);
		});
	}
	if (form("setup-seal")) {
		bindForm("setup-seal", (_values, report, element) => setupStep("seal", {
			expected_revision: Number(find("[data-list]").dataset.revision),
		}, "status", report, element));
	}

	// Users: every change repeats the caller's own password, which is never kept.
	async function userAction(element, path, content, report) {
		const session = await csrfToken();
		const password = element.elements.current_password;
		const reply = session.csrf
			? await api(path, { method: "POST", body: { ...content, current_password: password.value }, csrf: session.csrf })
			: session.reply;
		if ([201, 204, 401].includes(reply.status)) password.value = "";
		if (reply.status === 201 || reply.status === 204) return root.location.assign("/users");
		if (reply.status === 401 && reply.data.detail === "Authentication required") return expired();
		if (reply.status === 401) return report("Your own password is wrong.", [password]);
		const field = reply.data.field && element.elements.namedItem(reply.data.field);
		report(failure(reply), field instanceof root.HTMLElement ? [field] : []);
	}

	const grant = (element) => ({
		role: element.elements.role.value,
		all_tenants: element.elements.scope.value === "all",
		tenant_ids: [...element.querySelectorAll('[name="tenant_ids"]:checked')].map((box) => box.value),
	});

	const userForm = (name, content) => {
		if (!form(name)) return;
		bindForm(name, (values, report, element) => userAction(element, element.dataset.path, content(values, element), report));
	};
	const revision = (element) => Number(element.dataset.revision);
	const tabList = doc.querySelector("[data-tabs]");
	if (tabList) {
		const tabs = [...tabList.querySelectorAll('[role="tab"]')];
		const key = "jfm-settings-tab";
		const select = (chosen) => {
			for (const tab of tabs) {
				const selected = tab === chosen;
				tab.setAttribute("aria-selected", String(selected));
				tab.tabIndex = selected ? 0 : -1;
				doc.getElementById(tab.getAttribute("aria-controls")).hidden = !selected;
			}
			try {
				root.sessionStorage.setItem(key, chosen.id);
			} catch {
				// Without storage the first tab opens again after a reload.
			}
		};
		let stored = "";
		try {
			stored = root.sessionStorage.getItem(key) ?? "";
		} catch {
			// As above.
		}
		for (const [index, tab] of tabs.entries()) {
			tab.addEventListener("click", () => select(tab));
			tab.addEventListener("keydown", (event) => {
				const step = { ArrowLeft: -1, ArrowRight: 1 }[event.key];
				if (!step) return;
				event.preventDefault();
				const next = tabs[(index + step + tabs.length) % tabs.length];
				select(next);
				next.focus();
			});
		}
		tabList.hidden = false;
		select(tabs.find((tab) => tab.id === stored) ?? tabs[0]);
	}

	const createDialog = doc.querySelector("[data-create-dialog]");
	if (createDialog) {
		const opener = find("[data-create-open]");
		opener.addEventListener("click", () => createDialog.showModal());
		opener.disabled = false;
		find("[data-dialog-cancel]", createDialog).addEventListener("click", () => createDialog.close());
		createDialog.addEventListener("close", () => {
			for (const input of createDialog.querySelectorAll('input[type="password"]')) input.value = "";
			opener.focus();
		});
	}
	userForm("user-create", (values, element) => ({ name: values.name, password: values.password, ...grant(element) }));
	userForm("user-grant", (_values, element) => ({ revision: revision(element), ...grant(element) }));
	userForm("user-enabled", (_values, element) => ({ revision: revision(element), enabled: element.dataset.enable === "true" }));
	userForm("user-password", (values, element) => ({ revision: revision(element), password: values.password }));
	userForm("user-delete", (_values, element) => ({ revision: revision(element) }));

	poll();
})(window);
