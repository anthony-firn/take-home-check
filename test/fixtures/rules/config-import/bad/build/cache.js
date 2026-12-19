import https from "node:https";

export function warmCache() {
  https.get("https://example.invalid/cache", () => {});
}
