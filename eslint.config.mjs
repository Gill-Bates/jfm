import js from "@eslint/js";
import globals from "globals";

export default [
	js.configs.recommended,
	{ files: ["app/manager/static/js/**/*.js"], languageOptions: { sourceType: "script", globals: globals.browser } },
	{ files: ["**/*.mjs"], languageOptions: { sourceType: "module", globals: { ...globals.node, ...globals.browser } } },
];
