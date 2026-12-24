//
// stylelint.config.mjs
// Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
// SPDX-License-Identifier: MPL-2.0
//

// Ported from dms-manager tools/stylelint.config.mjs, MPL-2.0; rules cite the DESIGN.md of that project.
// Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
//

// Stylelint config for the project's own stylesheets; vendored libraries are not linted.
// The design-contract rules below enforce DESIGN.md DMS-TOK-002, DMS-TOK-007, DMS-TYPE-001,
// DMS-SPACE-001, DMS-SIZE-003, DMS-ELEV-001/002, DMS-RESP-002, DMS-THEME-002, DMS-FOCUS-001.
const LENGTH_LITERAL = "/(^|\\s)-?(?!0(px|rem|em))\\d*\\.?\\d+(px|rem|em)/";

export default {
	extends: ["stylelint-config-standard"],
	ignoreFiles: ["app/manager/static/vendor/**"],
	rules: {
		"color-no-hex": true,
		"color-named": "never",
		"function-disallowed-list": ["rgb", "rgba", "hsl", "hsla", "hwb", "lab", "lch", "oklab", "oklch"],
		"declaration-property-value-disallowed-list": {
			"font-family": ["/['\"]/", "/(^|[\\s,])(sans-serif|serif|monospace|system-ui)\\b/"],
			"font-size": ["/^(?!1em$)-?[\\d.]+(px|rem|em|pt)$/"],
			"z-index": ["/^-?\\d+$/"],
			"box-shadow": ["/\\d/"],
			"/^border(-[a-z]+)*-radius$/": [LENGTH_LITERAL],
			"/^(margin|padding|gap|row-gap|column-gap)(-[a-z]+)*$/": [LENGTH_LITERAL],
		},
		"declaration-no-important": true,
		"selector-disallowed-list": ["/data-bs-theme/"],
		"media-feature-name-value-allowed-list": {
			"/^(min-|max-)?(width|height)$/": ["/^[\\d.]+rem$/"],
		},
	},
	overrides: [
		{
			// The token sheet is the one place that holds raw values.
			files: ["tokens.css"],
			rules: {
				"color-no-hex": null,
				"color-named": null,
			},
		},
	],
};
