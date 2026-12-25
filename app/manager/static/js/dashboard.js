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
	const reset = doc.querySelector("[data-dashboard-reset]");
	const done = doc.querySelector("[data-dashboard-done]");
	const controls = doc.querySelector("[data-widget-controls]");
	const selection = doc.querySelector("[data-widget-selection]");
	const status = doc.querySelector("[data-dashboard-status]");
	const error = doc.querySelector("[data-dashboard-error]");
	const dialog = doc.querySelector("[data-widget-dialog]");
	let grid = null;
	let editing = false;
	let arranging = false;
	let frame = 0;
	let saving = false;
	let snapshot = null;

	const id = (el) => el.dataset.widget;
	const ordered = () => [...items].sort((a, b) => state.get(id(a)).y - state.get(id(b)).y || state.get(id(a)).x - state.get(id(b)).x);
	const defaults = new Map(items.map((el) => [id(el), {
		...Object.fromEntries(KEYS.map((key) => [key, Number(el.dataset[`default${key.toUpperCase()}`])])),
		visible: el.dataset.defaultVisible === "true",
	}]));

	function syncControls() {
		controls.hidden = !editing || narrow.matches;
		for (const option of selection.options) option.disabled = !state.get(option.value).visible;
		if (!state.get(selection.value)?.visible) selection.value = ordered().find((el) => state.get(id(el)).visible)?.dataset.widget || "";
		const entry = state.get(selection.value);
		for (const button of controls.querySelectorAll("[data-widget-action]")) {
			const limits = entry && {
				left: entry.x === 0, right: entry.x + entry.w === columns,
				up: entry.y === 0, down: entry.y === Number(container.dataset.maxRow),
				wider: entry.x + entry.w === columns, narrower: entry.w === Number(container.dataset.minSize),
				taller: entry.h === Number(container.dataset.maxHeight), shorter: entry.h === Number(container.dataset.minSize),
			};
			button.disabled = !entry || limits[button.dataset.widgetAction];
		}
		for (const button of dialog.querySelectorAll("[data-widget-toggle]")) {
			const widget = button.dataset.widgetToggle;
			const action = state.get(widget).visible ? "Remove" : "Add";
			button.textContent = action;
			button.setAttribute("aria-label", `${action} widget: ${items.find((el) => id(el) === widget).dataset.label}`);
		}
	}

	function fit() {
		frame = 0;
		if (!grid || container.querySelector(".ui-draggable-dragging, .ui-resizable-resizing")) return;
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
	function readGrid(reorder = false) {
		for (const el of items) {
			const node = el.gridstackNode;
			// A grown tile can push another past the last row the server stores.
			if (node) Object.assign(state.get(id(el)), { x: node.x, y: Math.min(node.y, Number(container.dataset.maxRow)), w: node.w });
		}
		if (reorder) container.append(...ordered());
		syncControls();
	}

	function unmount() {
		if (!grid) return;
		grid.destroy(false);
		grid = null;
		container.classList.remove("grid-stack", "grid-stack-static", `gs-${columns}`, "is-editing");
		container.classList.add("ui-grid");
		container.removeAttribute("style");
		for (const el of items) el.removeAttribute("style");
	}

	function render(order = null) {
		unmount();
		for (const el of ordered()) {
			const entry = state.get(id(el));
			el.hidden = !entry.visible;
			for (const key of KEYS) el.setAttribute(`gs-${key}`, String(entry[key]));
			container.append(el);
		}
		doc.querySelector("[data-dashboard-empty]").hidden = items.some((el) => !el.hidden);
		syncControls();
		if (narrow.matches) {
			if (order) container.append(...order);
			return;
		}
		// Hidden tiles stay outside the grid while it is built.
		const hidden = items.filter((el) => el.hidden);
		for (const el of hidden) el.remove();
		container.classList.remove("ui-grid");
		container.classList.add("grid-stack");
		container.classList.toggle("is-editing", editing);
		arranging = true;
		grid = root.GridStack.init({ column: columns, cellHeight: CELL, margin: GAP, float: true, staticGrid: !editing, animate: false }, container);
		arranging = false;
		container.append(...hidden);
		const mounted = grid;
		grid.on("dragstop", () => root.setTimeout(() => {
			if (grid === mounted && editing) readGrid(true);
		}));
		let before = 0;
		grid.on("resizestart", (_event, el) => {
			before = el.gridstackNode.h;
		});
		grid.on("resizestop", (_event, el) => root.setTimeout(() => {
			if (grid !== mounted || !editing) return;
			const { h } = el.gridstackNode;
			if (h !== before) state.get(id(el)).h = Math.min(h, Number(container.dataset.maxHeight));
			readGrid(true);
			scheduleFit();
		}));
		grid.on("change", () => {
			if (!arranging && editing) readGrid();
		});
		fit();
		container.append(...(order || ordered()));
	}

	async function save() {
		const widgets = [...state].map(([widget, entry]) => ({ id: widget, ...entry }));
		saving = true;
		edit.disabled = true;
		status.textContent = "Saving dashboard layout...";
		status.hidden = false;
		error.hidden = true;
		try {
			const session = await app.csrfToken();
			const reply = session.csrf
				? await app.api("dashboard/layout", { method: "PUT", body: { widgets }, csrf: session.csrf })
				: session.reply;
			if (reply.status === 200) {
				snapshot = null;
				status.textContent = "Dashboard layout saved.";
				root.jfmToast.success("Dashboard saved", "The layout is stored for your account.");
			}
			else if (reply.status === 401) app.expired();
			else {
				status.hidden = true;
				error.textContent = `${app.failure(reply)} Your changes remain here. Choose Edit dashboard, then Done to retry, or Escape to cancel.`;
				error.hidden = false;
				root.jfmToast.error("Dashboard not saved", app.failure(reply));
			}
		} catch {
			status.hidden = true;
			error.textContent = "The dashboard was not saved. Your changes remain here. Choose Edit dashboard, then Done to retry, or Escape to cancel.";
			error.hidden = false;
			root.jfmToast.error("Dashboard not saved", error.textContent);
		} finally {
			saving = false;
			edit.disabled = false;
			if (!doc.querySelector("dialog[open]")) edit.focus();
		}
	}

	function setEditing(value) {
		editing = value;
		edit.hidden = value;
		choose.hidden = !value;
		reset.hidden = !value;
		done.hidden = !value;
		doc.querySelector("[data-dashboard-hint]").hidden = !value;
		container.classList.toggle("is-editing", value && Boolean(grid));
		grid?.setStatic(!value);
		syncControls();
	}

	edit.addEventListener("click", () => {
		if (saving) return;
		if (grid) readGrid(true);
		snapshot ||= { layout: new Map([...state].map(([widget, entry]) => [widget, { ...entry }])), order: [...container.children] };
		status.hidden = true;
		setEditing(true);
		choose.focus();
	});

	choose.addEventListener("click", () => {
		syncControls();
		dialog.showModal();
	});

	for (const button of dialog.querySelectorAll("[data-widget-toggle]")) button.addEventListener("click", () => {
		const entry = state.get(button.dataset.widgetToggle);
		entry.visible = !entry.visible;
		render();
		if (grid) readGrid(true);
	});

	selection.addEventListener("change", syncControls);
	controls.addEventListener("click", (event) => {
		const button = event.target.closest("[data-widget-action]");
		if (!button || button.disabled || !editing || !grid) return;
		readGrid();
		if (button.disabled) return;
		const entry = state.get(selection.value);
		const [key, amount] = {
			left: ["x", -1], right: ["x", 1], up: ["y", -1], down: ["y", 1],
			wider: ["w", 1], narrower: ["w", -1], taller: ["h", 1], shorter: ["h", -1],
		}[button.dataset.widgetAction];
		entry[key] += amount;
		const el = items.find((item) => id(item) === selection.value);
		grid.update(el, { ...Object.fromEntries(KEYS.map((part) => [part, entry[part]])), maxH: 0 });
		fit();
		readGrid(true);
		status.textContent = `${el.dataset.label}: column ${entry.x + 1}, row ${entry.y + 1}, width ${entry.w}, height ${entry.h}. Not saved yet.`;
		status.hidden = false;
	});

	reset.addEventListener("click", () => {
		for (const [widget, entry] of defaults) Object.assign(state.get(widget), entry);
		render();
		status.textContent = "Default dashboard layout restored. Not saved yet.";
		status.hidden = false;
	});

	done.addEventListener("click", () => {
		if (!editing || saving) return;
		readGrid(true);
		setEditing(false);
		edit.focus();
		void save();
	});

	function cancelEditing() {
		if (!editing) return;
		const previous = snapshot;
		setEditing(false);
		for (const [widget, entry] of previous.layout) Object.assign(state.get(widget), entry);
		snapshot = null;
		render(previous.order);
		status.hidden = true;
		error.hidden = true;
		if (dialog.open) dialog.close();
		edit.focus();
	}

	dialog.querySelector("[data-dialog-cancel]").addEventListener("click", () => dialog.close());
	dialog.addEventListener("close", () => (editing ? choose : edit).focus());
	dialog.addEventListener("cancel", (event) => {
		event.preventDefault();
		cancelEditing();
	});
	doc.addEventListener("keydown", (event) => {
		if (!editing || event.key !== "Escape" || event.isComposing || event.ctrlKey || event.metaKey || event.altKey || event.shiftKey || event.defaultPrevented) return;
		if ([...doc.querySelectorAll("dialog[open]")].some((open) => open !== dialog)) return;
		event.preventDefault();
		cancelEditing();
	});
	narrow.addEventListener("change", () => render());
	const observer = new root.ResizeObserver(scheduleFit);
	for (const el of items) observer.observe(el.querySelector(".ui-widget-body"));
	edit.hidden = false;
	render();
})(window);
