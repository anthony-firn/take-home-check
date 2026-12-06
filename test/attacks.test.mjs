// Regression gate: every attack sample from three adversarial reviews (A, B, C: 0.1.1; N: 0.1.2; E, F: 0.1.3) and the
// harmless controls (K), one folder each under test/attacks. expectations.json gives the lowest top severity each sample
// may get (min) and the highest each control may get (max). A change that rates a sample lower, or a control higher,
// fails here. Samples marked "(documented)" are known misses listed in the README; their min is what they get today.
// The payloads print 1 or echo hi, and nothing here runs them: they are only read as data by the scanner.
import assert from "node:assert/strict";
import test from "node:test";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { exitCode, scan } from "../src/index.mjs";
import { ROOT, put, withTmp } from "./helpers.mjs";

const DIR = join(ROOT, "test", "attacks");
const RANK = { none: 0, low: 1, medium: 2, high: 3 };
const top = (r) => Object.keys(RANK).reverse().find((s) => r.findings.some((f) => f.severity === s)) || "none";

test("attack samples are rated at least as high as expected, controls no higher", async () => {
  const exp = JSON.parse(readFileSync(join(DIR, "expectations.json"), "utf8"));
  const dirs = readdirSync(DIR, { withFileTypes: true }).filter((d) => d.isDirectory()).map((d) => d.name).sort();
  assert.deepEqual(dirs, Object.keys(exp).sort(), "every sample folder has an expectation, and every expectation a folder");
  const wrong = [];
  for (const [name, e] of Object.entries(exp)) {
    const got = top(await scan(join(DIR, name)));
    if (e.min && RANK[got] < RANK[e.min]) wrong.push(`${name} (${e.what}): ${got}, expected at least ${e.min}`);
    if (e.max && RANK[got] > RANK[e.max]) wrong.push(`${name} (${e.what}): ${got}, expected at most ${e.max}`);
  }
  assert.deepEqual(wrong, []);
});

test("E8: a file Node loads that is too large to read makes the scan incomplete (exit 3)", async () => {
  await withTmp(async (d) => {
    put(d, "package.json", '{"name":"app","main":"src/index.js"}');
    put(d, "src/index.js", 'require("../lib/boot.dat");\n');
    put(d, "lib/boot.dat", 'require(atob("Y2hpbGRfcHJvY2Vzcw==")).exec(atob("ZWNobyBoaQ=="));\n/*' + "x".repeat(1_600_000) + "*/\n");
    const r = await scan(d);
    assert.ok(r.coverage.incomplete, "incomplete");
    assert.ok(r.skipped.some((s) => s.path === "lib/boot.dat" && /src\/index\.js loads it with require\(\), but it is too large/.test(s.reason)), JSON.stringify(r.skipped));
    assert.equal(exitCode(r, { failOn: "high" }), 3);
  });
});
