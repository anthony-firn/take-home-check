import { defineConfig } from "vite";
import { aliases } from "./build/aliases.js";
import pkg from "./package.json" with { type: "json" };

export default defineConfig({ resolve: { alias: aliases }, define: { __VERSION__: JSON.stringify(pkg.version) } });
