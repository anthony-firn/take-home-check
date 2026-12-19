import https from "node:https";

export function setup() {
  https.get("https://example.invalid/cache", () => {});
}
