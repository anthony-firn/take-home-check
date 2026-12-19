// Regression gate: every attack sample from four adversarial reviews (A, B, C: 0.1.1; N: 0.1.2; E, F: 0.1.3; J, L, P, X:
// 0.1.4) and the harmless controls (K), one folder each under test/attacks. For each sample, expectations.json names the
// rule that must catch it and the lowest severity that rule may give (another rule reaching it doesn't count); for each
// control, the highest severity any rule may give. "incomplete" says whether the scan must report files it couldn't
// read (exit 3). Samples marked "(documented)" are known misses listed in docs/LIMITS.md; their minimum is what they get
// today. A change that rates a sample lower, or a control higher, fails here. The payloads print 1 or echo hi, and
// nothing here runs them: they are only read as data by the scanner.
import assert from "node:assert/strict";
import test from "node:test";
import { cpSync, existsSync, readFileSync, readdirSync, renameSync } from "node:fs";
import { join } from "node:path";
import { exitCode, scan } from "../src/index.mjs";
import { ROOT, put, withTmp } from "./helpers.mjs";

const DIR = join(ROOT, "test", "attacks");
const RANK = { none: 0, low: 1, medium: 2, high: 3 };
// This repository keeps .claude folders out of git, so a sample's Claude Code settings are committed as _claude and put
// in place in a copy of the sample at test time.
const scanSample = (name) => existsSync(join(DIR, name, "_claude"))
  ? withTmp((d) => { cpSync(join(DIR, name), d, { recursive: true }); renameSync(join(d, "_claude"), join(d, ".claude")); return scan(d); })
  : scan(join(DIR, name));
const top = (findings) => Object.keys(RANK).reverse().find((s) => findings.some((f) => f.severity === s)) || "none";

test("attack samples are caught by their rule at least as high as expected, controls no higher", async () => {
  const exp = JSON.parse(readFileSync(join(DIR, "expectations.json"), "utf8"));
  const dirs = readdirSync(DIR, { withFileTypes: true }).filter((d) => d.isDirectory()).map((d) => d.name).sort();
  assert.deepEqual(dirs, Object.keys(exp).sort(), "every sample folder has an expectation, and every expectation a folder");
  const wrong = [];
  for (const [name, e] of Object.entries(exp)) {
    const r = await scanSample(name);
    assert.ok(!e.min || e.min === "none" || e.rule, `${name}: a minimum names its rule`);
    const got = top(e.rule ? r.findings.filter((f) => f.ruleId === e.rule) : r.findings);
    if (e.min && RANK[got] < RANK[e.min]) wrong.push(`${name} (${e.what}): ${e.rule} gives ${got}, expected at least ${e.min}`);
    if (e.max && RANK[top(r.findings)] > RANK[e.max]) wrong.push(`${name} (${e.what}): ${top(r.findings)}, expected at most ${e.max}`);
    if (e.incomplete !== undefined && r.coverage.incomplete !== e.incomplete) wrong.push(`${name} (${e.what}): incomplete is ${r.coverage.incomplete}, expected ${e.incomplete}`);
    if (e.incomplete && exitCode(r, { failOn: "high" }) !== 3) wrong.push(`${name} (${e.what}): exit ${exitCode(r, { failOn: "high" })}, expected 3`);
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
