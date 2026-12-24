//
// app/manager/static/js/toast.js
// Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
// SPDX-License-Identifier: MPL-2.0
//

// Ported from dms-manager app/static/js/toast.js, MPL-2.0
// Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
//

// Central toast for transient action results; scripts call window.jfmToast. Errors and warnings stay until closed, others close themselves.
"use strict";
(function initializeToast(root) {
	const doc = root.document;
	const KINDS = new Set(["success", "info", "warning", "error"]);
	const PERSISTENT = new Set(["warning", "error"]);
	const DISMISS_MS = 6000;
	const regionFor = (kind) => doc?.querySelector(kind === "error" ? "[data-toast-alert]" : "[data-toast-status]");

	const show = (options) => {
		const kind = KINDS.has(options?.kind) ? options.kind : null;
		const text = typeof options?.text === "string" ? options.text : "";
		const title = typeof options?.title === "string" ? options.title : "";
		const region = kind ? regionFor(kind) : null;
		if (!region || !(title || text)) {
			return null;
		}
		const toast = doc.createElement("div");
		toast.className = `ui-toast ui-notification ui-notification-${kind}`;
		toast.dataset.toast = kind;
		const body = doc.createElement("div");
		body.className = "ui-toast-body";
		if (title) {
			const heading = doc.createElement("strong");
			heading.className = "ui-notification-title";
			heading.textContent = title;
			body.append(heading);
		}
		if (text) {
			const message = doc.createElement("span");
			message.className = "ui-notification-text";
			message.textContent = text;
			body.append(message);
		}
		const close = doc.createElement("button");
		close.type = "button";
		close.className = "ui-button ui-button-ghost ui-toast-close";
		close.setAttribute("aria-label", "Close notification");
		close.textContent = "Close";
		toast.append(body, close);

		let timer = null;
		let remaining = DISMISS_MS;
		let startedAt = null;
		let pointerPaused = false;
		let focusPaused = false;
		let dismissed = false;
		const remove = () => {
			if (dismissed) return;
			dismissed = true;
			if (timer !== null) root.clearTimeout(timer);
			timer = null;
			toast.remove();
		};
		const arm = () => {
			if (dismissed || pointerPaused || focusPaused || timer !== null) return;
			if (remaining <= 0) {
				remove();
				return;
			}
			startedAt = root.Date.now();
			timer = root.setTimeout(() => {
				timer = null;
				startedAt = null;
				remaining = 0;
				remove();
			}, remaining);
		};
		const pause = (source) => {
			if (dismissed) return;
			if (source === "pointer") pointerPaused = true;
			else focusPaused = true;
			if (timer !== null) {
				root.clearTimeout(timer);
				timer = null;
				remaining = Math.max(0, remaining - (root.Date.now() - startedAt));
				startedAt = null;
			}
		};
		close.addEventListener("click", remove);
		if (!PERSISTENT.has(kind)) {
			// WCAG 2.2.2: the countdown pauses while either the pointer or keyboard focus is on the toast.
			toast.addEventListener("pointerenter", () => pause("pointer"));
			toast.addEventListener("pointerleave", () => {
				pointerPaused = false;
				arm();
			});
			toast.addEventListener("focusin", () => pause("focus"));
			toast.addEventListener("focusout", () => {
				focusPaused = false;
				arm();
			});
			arm();
		}
		// One passing message at a time, so a stack of them never covers the page.
		if (!PERSISTENT.has(kind)) {
			for (const old of doc.querySelectorAll('[data-toast="success"], [data-toast="info"]')) old.remove();
		}
		region.append(toast);
		return toast;
	};

	root.jfmToast = {
		show,
		success: (title, text) => show({ kind: "success", title, text }),
		info: (title, text) => show({ kind: "info", title, text }),
		warning: (title, text) => show({ kind: "warning", title, text }),
		error: (title, text) => show({ kind: "error", title, text }),
	};

})(window);
