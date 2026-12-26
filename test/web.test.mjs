// The web page: repo content only ever reaches the DOM as text, the CSP is tight, and the page states the real limits.
import assert from "node:assert/strict";
import test from "node:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { limitText } from "../src/rules.mjs";
import { ROOT } from "./helpers.mjs";

const read = (f) => readFileSync(join(ROOT, f), "utf8");

test("page never turns repo content into HTML and loads no third-party code", () => {
  for (const f of ["web/app.js", "src/rules.mjs", "src/collect.mjs"]) {
    const src = read(f);
    assert.ok(!/innerHTML|outerHTML|insertAdjacentHTML|document\.write|createContextualFragment|\bsrcdoc\b|DOMParser/.test(src), f);
    const code = src.replace(/\/\/.*$/gm, "").replace(/"[^"\n]*"|'[^'\n]*'|\/(?:[^\/\n\\]|\\.)+\/[gimsuy]*/g, "");
    assert.ok(!/(?<![\w.])eval\s*\(|new Function|import\s*\(/.test(code), `no dynamic code in ${f}`);
    // nor any other sink Trusted Types guards, which the CSP's trusted-types 'none' would refuse at run time
    assert.ok(!/\bWorker\s*\(|importScripts|\.src\s*=/.test(code) && !/set(?:Timeout|Interval)\s*\(\s*["'`]|setAttribute\(\s*["'`](?:on|src)|createElement\(\s*["'`](?:script|iframe)/i.test(src), `no Trusted Types sink in ${f}`);
  }
  const app = read("web/app.js");
  assert.match(app, /from "\.\.\/src\/rules\.mjs"/); assert.match(app, /from "\.\.\/src\/collect\.mjs"/);
  assert.ok(!/google-analytics|plausible|gtag|sendBeacon|analytics/i.test(app));
  assert.match(app, /matching-refs\/\$\{k\}/); assert.match(app, /\["heads", "tags"\]/);
});

test("CSP: self-hosted scripts only, GitHub reads only, nothing inline, Trusted Types", () => {
  const html = read("web/index.html");
  const csp = /<meta http-equiv="Content-Security-Policy" content="([^"]+)">/.exec(html)[1];
  assert.match(csp, /default-src 'none'/); assert.match(csp, /script-src 'self';/); assert.match(csp, /style-src 'self';/);
  assert.match(csp, /connect-src https:\/\/api\.github\.com https:\/\/raw\.githubusercontent\.com;/);
  assert.match(csp, /object-src 'none'/); assert.match(csp, /base-uri 'none'/);
  // Trusted Types with no policy: the browser refuses every string sink (innerHTML, script src, eval and the rest)
  assert.match(csp, /(?:^|; )require-trusted-types-for 'script'(?:;|$)/); assert.match(csp, /(?:^|; )trusted-types 'none'(?:;|$)/);
  assert.ok(!/unsafe-/.test(csp));
  assert.ok(!/<script(?![^>]*\bsrc=)/i.test(html), "no inline script");
  assert.ok(!/\son\w+\s*=|\sstyle\s*=|javascript:/i.test(html), "no inline handlers or styles");
  assert.ok(!/googletagmanager|plausible\.io/i.test(html));
});

test("limits shown on the page come from the rules module", () => {
  const html = read("web/index.html");
  const shown = [...html.matchAll(/data-limit="(\w+)">([^<]*)</g)];
  assert.ok(shown.length >= 6);
  for (const [, key, value] of shown) assert.equal(String(limitText[key]), value, `limit text ${key} matches src/rules.mjs`);
});

test("a GitHub link's sample is Incomplete, and says how much it read", async () => {
  const { coverageOf, unsampled, verdict } = await import("../src/rules.mjs");
  const paths = [...Array.from({ length: 97 }, (_, k) => `src/f${k}.js`), "package.json", "node_modules/x/index.js", "link"];
  const read = new Set(["package.json", "src/f0.js"]), skipped = [{ path: "link", reason: "symbolic link; its target was not followed" }];
  const rest = unsampled(paths, read, new Set(skipped.map((s) => s.path)));
  assert.equal(rest.count, 96); // not the files read, the link listed already, or node_modules
  const cov = coverageOf({ read: read.size, total: paths.length, skipped: [...skipped, rest], truncated: [], mode: "github" });
  const v = verdict([], cov);
  assert.equal(v.level, "partial");
  assert.match(v.headline, /^Sample only: read 2 of 100 files; Incomplete\. None of the \d+ rules matched in the 2 files read\./);
  assert.equal(v.incomplete, "Incomplete: 97 files or scripts were not fully read (listed below). Read them yourself before running anything.");
  const hit = verdict([{ severity: "high" }], cov);
  assert.equal(hit.level, "high"); assert.match(hit.headline, /^Sample only: read 2 of 100 files; Incomplete\. Found 1 thing to look at, 1 of them high priority\./);
  assert.equal(unsampled(["package.json"], new Set(["package.json"]), new Set()), null, "the whole tree read: no sample entry");
  const app = readFileSync(new URL("../web/app.js", import.meta.url), "utf8");
  assert.match(app, /unsampled\(/); assert.match(app, /v\.incomplete/);
});
