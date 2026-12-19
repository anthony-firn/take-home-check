import { defineConfig } from "vite";
import { warmCache } from "./build/cache.js";

warmCache();
export default defineConfig({});
