//
// app/manager/static/js/theme.js
// Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
// SPDX-License-Identifier: MPL-2.0
//

// Ported from dms-manager app/static/js/theme.js, MPL-2.0
// Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
//

(function initializeTheme() {
	"use strict";
	const STORAGE_KEY = "jfm-theme";
	const CHOICES = ["system", "light", "dark"];
	const MODES = {
		system: "System",
		light: "Light",
		dark: "Dark",
	};
	const ICONS = {
		system: "brightness_auto",
		light: "light_mode",
		dark: "dark_mode",
	};
	const doc = document;
	const root = doc.documentElement;
	const systemScheme = window.matchMedia("(prefers-color-scheme: dark)");
	const forcedColors = window.matchMedia("(forced-colors: active)");
	let choice = "system";
	try {
		const value = window.localStorage.getItem(STORAGE_KEY);
		if (CHOICES.includes(value)) {
			choice = value;
		}
	} catch {
		// Private browsing can make storage unavailable; the selection still works for this page.
	}

	function apply() {
		root.setAttribute("data-theme", choice);
		const chrome = getComputedStyle(root).getPropertyValue("--color-chrome").trim();
		const pair = chrome.match(/^light-dark\(([^,]+),\s*([^)]+)\)$/);
		const dark = choice === "dark" || (choice === "system" && systemScheme.matches);
		const color = forcedColors.matches ? getComputedStyle(root).backgroundColor : pair?.[dark ? 2 : 1].trim() ?? chrome;
		doc.querySelector('meta[name="theme-color"]').setAttribute("content", color);
		const next = MODES[CHOICES[(CHOICES.indexOf(choice) + 1) % CHOICES.length]];
		for (const button of doc.querySelectorAll("[data-theme-toggle]")) {
			button.querySelector("[data-theme-icon]").textContent = ICONS[choice];
			button.querySelector("[data-theme-label]").textContent = `Theme: ${MODES[choice]}`;
			button.setAttribute("title", `Switch to ${next}`);
		}
	}

	apply();
	systemScheme.addEventListener("change", apply);
	forcedColors.addEventListener("change", apply);
	doc.addEventListener("DOMContentLoaded", () => {
		for (const button of doc.querySelectorAll("[data-theme-toggle]")) {
			button.addEventListener("click", () => {
				choice = CHOICES[(CHOICES.indexOf(choice) + 1) % CHOICES.length];
				apply();
				try {
					window.localStorage.setItem(STORAGE_KEY, choice);
				} catch {
					// Keep the in-memory selection when persistence is unavailable.
				}
			});
		}
		apply();
	});
})();
