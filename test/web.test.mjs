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
  }
  const app = read("web/app.js");
  assert.match(app, /from "\.\.\/src\/rules\.mjs"/); assert.match(app, /from "\.\.\/src\/collect\.mjs"/);
  assert.ok(!/google-analytics|plausible|gtag|sendBeacon|analytics/i.test(app));
  assert.match(app, /matching-refs\/\$\{k\}/); assert.match(app, /\["heads", "tags"\]/);
});

test("CSP: self-hosted scripts only, GitHub reads only, nothing inline", () => {
  const html = read("web/index.html");
  const csp = /<meta http-equiv="Content-Security-Policy" content="([^"]+)">/.exec(html)[1];
  assert.match(csp, /default-src 'none'/); assert.match(csp, /script-src 'self';/); assert.match(csp, /style-src 'self';/);
  assert.match(csp, /connect-src https:\/\/api\.github\.com https:\/\/raw\.githubusercontent\.com;/);
  assert.match(csp, /object-src 'none'/); assert.match(csp, /base-uri 'none'/);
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
