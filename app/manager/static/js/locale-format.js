//
// app/manager/static/js/locale-format.js
// Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
// SPDX-License-Identifier: MPL-2.0
//

// Ported from dms-manager app/static/js/locale-format.js, MPL-2.0
// Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
//

// The server emits UTC; time[data-ts] is formatted in the browser locale and time zone, its text is the fallback.
"use strict";
(function initializeLocaleFormat(root) {
	const DATE_TIME = { dateStyle: "medium", timeStyle: "medium" };
	function parseUtc(text) {
		// Engines only guarantee millisecond fractions; audit stamps carry microseconds.
		const value = String(text || "").trim().replace(/(\.\d{3})\d+/, "$1");
		const hasOffset = /(?:Z|[+-]\d{2}:?\d{2})$/i.test(value);
		return new Date(hasOffset ? value : `${value.replace(" ", "T")}Z`);
	}
	function validDate(value) {
		const date = value instanceof Date ? value : parseUtc(value);
		return Number.isNaN(date.getTime()) ? null : date;
	}
	function formatDateTime(value) {
		return validDate(value)?.toLocaleString(undefined, DATE_TIME) ?? null;
	}
	function init(doc) {
		for (const node of doc.querySelectorAll("time[data-ts]")) {
			const value = node.getAttribute("datetime");
			const text = formatDateTime(value);
			if (text !== null) {
				node.textContent = text;
				node.title = value;
			}
		}
	}
	// Loaded at the end of the body, so the elements exist.
	init(root.document);
	root.jfmLocale = { init };
})(window);
