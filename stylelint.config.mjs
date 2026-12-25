//
// stylelint.config.mjs
// Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
// SPDX-License-Identifier: MPL-2.0
//

// Ported from dms-manager tools/stylelint.config.mjs, MPL-2.0.
// Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
//

// Stylelint config for the project's own stylesheets; vendored libraries are not linted.
// DESIGN.md DC-TOK-2/3 and DC-BP-1: whole semantic values, not literal fragments.
const TOKEN = "/^var\\(--[\\w-]+\\)$/";
const SPACING = "/^(0|auto|var\\(--[\\w-]+\\))(\\s+(0|auto|var\\(--[\\w-]+\\)))*$/";

export default {
	extends: ["stylelint-config-standard"],
	ignoreFiles: ["app/manager/static/vendor/**"],
	rules: {
		"color-no-hex": true,
		"color-named": "never",
		"function-disallowed-list": ["rgb", "rgba", "hsl", "hsla", "hwb", "lab", "lch", "oklab", "oklch"],
		"declaration-property-value-allowed-list": {
			"font": ["inherit", TOKEN],
			"font-family": [TOKEN],
			"font-size": [TOKEN],
			"z-index": [TOKEN],
			"box-shadow": ["none", TOKEN],
			"/^border(-[a-z]+)*-radius$/": [TOKEN],
			"/^(margin|padding|gap|row-gap|column-gap)(-[a-z]+)*$/": [SPACING],
		},
		"declaration-no-important": true,
		"selector-disallowed-list": ["/data-bs-theme/"],
		"media-feature-name-value-allowed-list": {
			"/^(min-|max-)?(width|height)$/": ["48rem"],
		},
	},
	overrides: [
		{
			// The token sheet is the one place that holds raw values.
			files: ["tokens.css"],
			rules: {
				"color-no-hex": null,
				"color-named": null,
				"declaration-property-value-allowed-list": null,
			},
		},
	],
};
