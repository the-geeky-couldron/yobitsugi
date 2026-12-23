// Flat config used for every eslint run. Security rules only.
// Plugins resolve from YOBITSUGI_NODE_MODULES (a directory containing node_modules/).
import { createRequire } from "node:module";
import path from "node:path";

const base = process.env.YOBITSUGI_NODE_MODULES || process.cwd();
const require = createRequire(path.join(base, "noop.js"));
const security = require("eslint-plugin-security");
const tsParser = require("@typescript-eslint/parser");

const rules = {
  ...security.configs.recommended.rules,
  // Flags every `obj[key]`; drowns real findings.
  "security/detect-object-injection": "off",
};

export default [
  { linterOptions: { reportUnusedDisableDirectives: "off" } },
  {
    files: ["**/*.{js,mjs,cjs,jsx}"],
    languageOptions: {
      ecmaVersion: "latest",
      parserOptions: { ecmaFeatures: { jsx: true } },
    },
    plugins: { security },
    rules,
  },
  {
    files: ["**/*.{ts,tsx,mts,cts}"],
    languageOptions: { parser: tsParser },
    plugins: { security },
    rules,
  },
];
