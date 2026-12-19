/** Imports the env schema so the build fails on missing variables. */
await import("./src/env.js");

/** @type {import("next").NextConfig} */
const config = { reactStrictMode: true };
export default config;
