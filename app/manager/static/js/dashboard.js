//
// app/manager/static/js/dashboard.js
// Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
// SPDX-License-Identifier: MPL-2.0
//

"use strict";
(function initializeDashboard(root) {
	const doc = root.document;
	const app = root.jfmApp;
	const container = doc.querySelector("[data-dashboard]");
	if (!container) return;

	const CELL = 40;
	const GAP = 8;
	const KEYS = ["x", "y", "w", "h"];
	const columns = Number(container.dataset.columns);
	const items = [...container.querySelectorAll("[data-widget]")];
	// `h` is the chosen height; a taller content makes the tile grow without changing it.
	const state = new Map(items.map((el) => [el.dataset.widget, {
		...Object.fromEntries(KEYS.map((key) => [key, Number(el.getAttribute(`gs-${key}`))])),
		visible: !el.hidden,
	}]));
	const narrow = root.matchMedia("(max-width: 48rem)");
	const edit = doc.querySelector("[data-dashboard-edit]");
	const choose = doc.querySelector("[data-dashboard-widgets]");
	const dialog = doc.querySelector("[data-widget-dialog]");
	const form = dialog.querySelector("form");
	const error = dialog.querySelector("[data-error]");
	let grid = null;
	let editing = false;
	let arranging = false;
	let frame = 0;
	let saving = Promise.resolve();

	const id = (el) => el.dataset.widget;
	const ordered = () => [...items].sort((a, b) => state.get(id(a)).y - state.get(id(b)).y || state.get(id(a)).x - state.get(id(b)).x);

	function fit() {
		frame = 0;
		if (!grid) return;
		arranging = true;
		grid.batchUpdate();
		for (const el of items.filter((item) => item.gridstackNode)) {
			const card = el.querySelector(".grid-stack-item-content");
			const style = root.getComputedStyle(card);
			const chrome = ["paddingTop", "paddingBottom", "borderTopWidth", "borderBottomWidth"]
				.reduce((sum, key) => sum + parseFloat(style[key]), 2 * GAP);
			const rows = Math.ceil((card.firstElementChild.offsetHeight + chrome) / CELL);
			const height = Math.max(state.get(id(el)).h, rows);
			if (el.gridstackNode.h !== height) grid.update(el, { h: height, maxH: 0 });
		}
		grid.batchUpdate(false);
		arranging = false;
	}

	const scheduleFit = () => {
		frame ||= root.requestAnimationFrame(fit);
	};

	// The positions the grid settled on; the DOM follows them, so reading order matches what is seen.
	function readGrid() {
		for (const el of items) {
			const node = el.gridstackNode;
			// A grown tile can push another past the last row the server stores.
			if (node) Object.assign(state.get(id(el)), { x: node.x, y: Math.min(node.y, Number(container.dataset.maxRow)), w: node.w });
		}
	}

	function unmount() {
		if (!grid) return;
		grid.destroy(false);
		grid = null;
		container.classList.remove("grid-stack", "is-editing");
		container.classList.add("ui-grid");
		container.removeAttribute("style");
		for (const el of items) el.removeAttribute("style");
	}

	function render() {
		unmount();
		for (const el of ordered()) {
			const entry = state.get(id(el));
			el.hidden = !entry.visible;
			for (const key of KEYS) el.setAttribute(`gs-${key}`, String(entry[key]));
			container.append(el);
		}
		doc.querySelector("[data-dashboard-empty]").hidden = items.some((el) => !el.hidden);
		if (narrow.matches) return;
		// Hidden tiles stay outside the grid while it is built.
		const hidden = items.filter((el) => el.hidden);
		for (const el of hidden) el.remove();
		container.classList.remove("ui-grid");
		container.classList.add("grid-stack");
		container.classList.toggle("is-editing", editing);
		arranging = true;
		grid = root.GridStack.init({ column: columns, cellHeight: CELL, margin: GAP, staticGrid: !editing, animate: false }, container);
		arranging = false;
		container.append(...hidden);
		grid.on("dragstop", () => root.setTimeout(readGrid));
		let before = 0;
		grid.on("resizestart", (_event, el) => {
			before = el.gridstackNode.h;
		});
		grid.on("resizestop", (_event, el) => root.setTimeout(() => {
			readGrid();
			const { h } = el.gridstackNode;
			if (h !== before) state.get(id(el)).h = Math.min(h, Number(el.getAttribute("gs-max-h")));
		}));
		grid.on("change", () => {
			if (!arranging && editing) readGrid();
		});
		fit();
	}

	function save() {
		const widgets = [...state].map(([widget, entry]) => ({ id: widget, ...entry }));
		saving = saving.then(async () => {
			const session = await app.csrfToken();
			const reply = session.csrf
				? await app.api("dashboard/layout", { method: "PUT", body: { widgets }, csrf: session.csrf })
				: session.reply;
			if (reply.status === 200) root.jfmToast.success("Dashboard saved", "The layout is stored for your account.");
			else if (reply.status === 401) app.expired();
			else root.jfmToast.error("Dashboard not saved", app.failure(reply));
		});
	}

	function setEditing(value) {
		editing = value;
		edit.setAttribute("aria-pressed", String(value));
		edit.querySelector("[data-label]").textContent = value ? "Done" : "Edit dashboard";
		choose.hidden = !value;
		container.classList.toggle("is-editing", value && Boolean(grid));
		grid?.setStatic(!value);
	}

	edit.addEventListener("click", () => {
		if (editing) {
			readGrid();
			setEditing(false);
			render();
			save();
		} else setEditing(true);
	});

	const field = (widget, name) => dialog.querySelector(`[data-row="${widget}"] [name="${name}"]`);
	const offset = (key) => (key === "x" || key === "y" ? 1 : 0);

	choose.addEventListener("click", () => {
		for (const [widget, entry] of state) {
			field(widget, "visible").checked = entry.visible;
			for (const key of KEYS) {
				field(widget, key).value = String(entry[key] + offset(key));
				field(widget, key).removeAttribute("aria-invalid");
			}
		}
		for (const part of dialog.querySelectorAll("[data-place], [data-place-hint]")) part.hidden = narrow.matches;
		error.hidden = true;
		dialog.showModal();
	});

	form.addEventListener("submit", (event) => {
		event.preventDefault();
		const next = new Map();
		const invalid = [];
		for (const [widget, entry] of state) {
			const value = { ...entry, visible: field(widget, "visible").checked };
			for (const key of narrow.matches ? [] : KEYS) {
				const input = field(widget, key);
				const number = Number(input.value);
				const bad = !Number.isInteger(number) || number < Number(input.min) || number > Number(input.max) ||
					(key === "w" && Number(field(widget, "x").value) - 1 + number > columns);
				input.setAttribute("aria-invalid", String(bad));
				if (bad) invalid.push(input);
				value[key] = number - offset(key);
			}
			next.set(widget, value);
		}
		if (invalid.length) {
			error.textContent = `Use whole numbers inside the limits; a widget ends at column ${columns} at the latest.`;
			error.hidden = false;
			invalid[0].focus();
			return;
		}
		// A moved widget takes its new place before the one that stood there.
		const moved = (widget) => KEYS.some((key) => next.get(widget)[key] !== state.get(widget)[key]);
		const first = [...next.keys()].sort((a, b) => Number(moved(b)) - Number(moved(a)));
		for (const widget of first) Object.assign(state.get(widget), next.get(widget));
		items.sort((a, b) => first.indexOf(id(a)) - first.indexOf(id(b)));
		render();
		readGrid();
		if (grid) render();
		dialog.close();
		save();
	});

	dialog.querySelector("[data-dialog-cancel]").addEventListener("click", () => dialog.close());
	dialog.addEventListener("close", () => choose.focus());
	narrow.addEventListener("change", render);
	const observer = new root.ResizeObserver(scheduleFit);
	for (const el of items) observer.observe(el.querySelector(".ui-widget-body"));
	edit.hidden = false;
	render();
})(window);
