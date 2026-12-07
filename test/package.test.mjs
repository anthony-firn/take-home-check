// The package practises what it checks: no dependencies, no install scripts, and docs that match the rules.
import assert from "node:assert/strict";
import test from "node:test";
import { existsSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { RULES, SOURCES } from "../src/rules.mjs";
import { ROOT } from "./helpers.mjs";
import { rulesList, rulesTable } from "../scripts/readme-rules.mjs";
import { demoBlock } from "../scripts/demo-svg.mjs";

const pkg = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8"));

test("package.json: zero dependencies, no lifecycle scripts, a working bin, Apache-2.0", () => {
  for (const k of ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies", "bundledDependencies"]) assert.equal(pkg[k], undefined, k);
  // npx github:... installs from git, which runs install and prepare scripts (and builds a root binding.gyp): keep none.
  assert.deepEqual(Object.keys(pkg.scripts).sort(), ["demo-svg", "readme-rules", "test"]);
  for (const s of ["preinstall", "install", "postinstall", "preprepare", "prepare", "postprepare", "prepublish", "prepublishOnly", "prepack", "postpack", "dependencies"]) assert.equal(pkg.scripts[s], undefined, s);
  assert.ok(!existsSync(join(ROOT, "binding.gyp")), "no binding.gyp: npm would run node-gyp rebuild on install");
  assert.equal(pkg.gypfile, undefined);
  assert.equal(pkg.license, "Apache-2.0"); assert.match(readFileSync(join(ROOT, "LICENSE"), "utf8"), /Apache License\s+Version 2\.0/);
  const bin = join(ROOT, pkg.bin["take-home-check"]);
  assert.match(readFileSync(bin, "utf8"), /^#!\/usr\/bin\/env node\n/);
  if (process.platform !== "win32") assert.ok(statSync(bin).mode & 0o111, "bin is executable"); // Windows has no exec bit
  for (const f of Object.values(pkg.exports)) assert.ok(existsSync(join(ROOT, f)), f);
  assert.deepEqual(pkg.files, ["bin/", "src/", "action.yml"]);
  assert.match(pkg.scripts.test, /test\/\*\.test\.mjs/, "tests are listed explicitly, so fixture .js files are never run as tests");
});

test("README and docs/RULES.md rule tables match the rules (run npm run readme-rules after changing a rule)", () => {
  for (const [f, want] of [["README.md", rulesList()], ["docs/RULES.md", rulesTable()]]) {
    const block = /<!-- rules:start -->\n([\s\S]*?)<!-- rules:end -->/.exec(readFileSync(join(ROOT, f), "utf8"));
    assert.ok(block, `${f} has the generated rules block`);
    assert.equal(block[1], want, f);
    for (const r of RULES) assert.ok(block[1].includes(`\`${r.id}\``), `${f}: ${r.id}`);
  }
});

test("README's text demo is the CLI's real output (run npm run demo-svg after changing the output)", () => {
  const block = /<!-- demo:start -->\n([\s\S]*?)<!-- demo:end -->/.exec(readFileSync(join(ROOT, "README.md"), "utf8"));
  assert.ok(block, "README has the generated demo block");
  assert.equal(block[1], demoBlock());
});

test("docs run a pinned release from git until the npm package is published", () => {
  for (const f of ["README.md", "CONTRIBUTING.md", "CHANGELOG.md", "web/index.html", "src/cli.mjs", "scripts/demo-svg.mjs"]) {
    const t = readFileSync(join(ROOT, f), "utf8");
    assert.doesNotMatch(t, /npx (--yes )?take-home-check|npm (install|i) (-g )?take-home-check\b/, `${f}: no unpinned npm install`);
    for (const m of t.matchAll(/npx (?:--yes )?github:anthony-firn\/take-home-check([^\s`<]*)/g)) assert.match(m[1], /^#v\d+\.\d+\.\d+$/, `${f}: pinned to a release tag`);
  }
});

test("README, SECURITY, CHANGELOG and CONTRIBUTING exist; no personal data in the package", () => {
  for (const f of ["README.md", "SECURITY.md", "CHANGELOG.md", "CONTRIBUTING.md"]) assert.ok(existsSync(join(ROOT, f)), f);
  const shipped = ["README.md", "package.json", "action.yml", "src/rules.mjs", "src/cli.mjs"].map((f) => readFileSync(join(ROOT, f), "utf8")).join("\n");
  assert.doesNotMatch(shipped, /[\w.+-]+@[\w-]+\.[a-z]{2,}|\b\d{3}[-.]\d{3}[-.]\d{4}\b/i, "no email addresses or phone numbers");
  for (const s of SOURCES) assert.ok(readFileSync(join(ROOT, "README.md"), "utf8").includes(s.url), `README cites ${s.id}`);
});
