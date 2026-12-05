// The package practises what it checks: no dependencies, no install scripts, and docs that match the rules.
import assert from "node:assert/strict";
import test from "node:test";
import { existsSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { RULES, SOURCES } from "../src/rules.mjs";
import { ROOT } from "./helpers.mjs";
import { rulesTable } from "../scripts/readme-rules.mjs";

const pkg = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8"));

test("package.json: zero dependencies, no lifecycle scripts, a working bin, Apache-2.0", () => {
  for (const k of ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies", "bundledDependencies"]) assert.equal(pkg[k], undefined, k);
  for (const s of ["preinstall", "install", "postinstall", "prepare", "prepublish", "prepublishOnly", "prepack", "postpack"]) assert.equal(pkg.scripts[s], undefined, s);
  assert.equal(pkg.license, "Apache-2.0"); assert.match(readFileSync(join(ROOT, "LICENSE"), "utf8"), /Apache License\s+Version 2\.0/);
  const bin = join(ROOT, pkg.bin["take-home-check"]);
  assert.match(readFileSync(bin, "utf8"), /^#!\/usr\/bin\/env node\n/);
  assert.ok(statSync(bin).mode & 0o111, "bin is executable");
  for (const f of Object.values(pkg.exports)) assert.ok(existsSync(join(ROOT, f)), f);
  assert.deepEqual(pkg.files, ["bin/", "src/", "action.yml"]);
  assert.match(pkg.scripts.test, /test\/\*\.test\.mjs/, "tests are listed explicitly, so fixture .js files are never run as tests");
});

test("README rule table matches the rules (run npm run readme-rules after changing a rule)", () => {
  const readme = readFileSync(join(ROOT, "README.md"), "utf8");
  const block = /<!-- rules:start -->\n([\s\S]*?)<!-- rules:end -->/.exec(readme);
  assert.ok(block, "README has the generated rules block");
  assert.equal(block[1], rulesTable());
  for (const r of RULES) assert.ok(block[1].includes(`\`${r.id}\``), r.id);
});

test("README, SECURITY, CHANGELOG and CONTRIBUTING exist; no personal data in the package", () => {
  for (const f of ["README.md", "SECURITY.md", "CHANGELOG.md", "CONTRIBUTING.md"]) assert.ok(existsSync(join(ROOT, f)), f);
  const shipped = ["README.md", "package.json", "action.yml", "src/rules.mjs", "src/cli.mjs"].map((f) => readFileSync(join(ROOT, f), "utf8")).join("\n");
  assert.doesNotMatch(shipped, /[\w.+-]+@[\w-]+\.[a-z]{2,}|\b\d{3}[-.]\d{3}[-.]\d{4}\b/i, "no email addresses or phone numbers");
  for (const s of SOURCES) assert.ok(readFileSync(join(ROOT, "README.md"), "utf8").includes(s.url), `README cites ${s.id}`);
});
