import js from "@eslint/js";
import tseslint from "typescript-eslint";
import globals from "globals";
import noHooksOutsideAdapters from "./eslint-rules/no-hooks-outside-adapters.js";

export default tseslint.config(
  { ignores: ["dist", "playwright-report", "test-results", "test/fixtures"] },
  js.configs.recommended,
  ...tseslint.configs.strictTypeChecked,
  {
    languageOptions: {
      globals: { ...globals.browser },
      parserOptions: { projectService: true, tsconfigRootDir: import.meta.dirname },
    },
    plugins: { sealant: { rules: { "no-hooks-outside-adapters": noHooksOutsideAdapters } } },
    rules: {
      "sealant/no-hooks-outside-adapters": "error",
      "@typescript-eslint/restrict-template-expressions": ["error", { allowNumber: true }],
      "no-restricted-syntax": [
        "error",
        {
          selector: "JSXAttribute[name.name='dangerouslySetInnerHTML']",
          message: "Never render HTML from data. Scan evidence is always text.",
        },
      ],
    },
  },
  {
    files: ["**/*.js"],
    extends: [tseslint.configs.disableTypeChecked],
    languageOptions: { globals: { ...globals.node } },
  },
  {
    // Playwright fixtures use a `use` callback that is not a React hook.
    files: ["e2e/**", "playwright.config.ts", "vite.config.ts"],
    rules: { "sealant/no-hooks-outside-adapters": "off" },
  },
);
