// The package practises what it checks: no dependencies, no install scripts, and docs that match the rules.
import assert from "node:assert/strict";
import test from "node:test";
import { existsSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { RULES, SOURCES } from "../src/rules.mjs";
import { ROOT } from "./helpers.mjs";
import { rulesList, rulesTable } from "../scripts/readme-rules.mjs";
import { demoBlock } from "../scripts/demo-svg.mjs";
import { PINNED, currentPin, mergedTags, pinsIn, repin, staleBy } from "../scripts/release-pin.mjs";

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
    // The pinned files run a commit SHA; the changelog may still quote the tags older releases used.
    const pin = PINNED.includes(f) ? /^#[0-9a-f]{40}$/ : /^#(?:v\d+\.\d+\.\d+|[0-9a-f]{40})$/;
    for (const m of t.matchAll(/npx (?:--yes )?github:anthony-firn\/take-home-check([^\s`<]*)/g)) assert.match(m[1], pin, `${f}: pinned to a release`);
  }
});

test("README, web page and demo run one release by its full commit SHA, the commit its tag points at", (t) => {
  const pin = currentPin(); // throws if the pins or the tags beside them disagree, no sentence names the release, a command line has a # comment, or a line runs the tool by a tag alone
  assert.match(pin.tag, /^v\d+\.\d+\.\d+$/); assert.match(pin.sha, /^[0-9a-f]{40}$/);
  const readme = readFileSync(join(ROOT, "README.md"), "utf8");
  const runs = [...readme.matchAll(/npx github:anthony-firn\/take-home-check#(\S+)|uses: anthony-firn\/take-home-check@(\S+)|git -C take-home-check checkout (\S+)/g)];
  assert.ok(runs.length >= 5, "npx, git and the Action"); for (const m of runs) assert.equal(m[1] || m[2] || m[3], pin.sha, m[0]);
  assert.ok(readme.includes(`release ${pin.tag}, which is commit \`${pin.sha}\``), "the README names the release in a sentence");
  // Shell lines carry no # comment (zsh and cmd.exe pass it to the command as words), and the clone, the checkout of the
  // release commit and the run are one && chain, so a failed checkout runs nothing
  for (const [, block] of readme.matchAll(/```sh\n([\s\S]*?)```/g)) for (const line of block.split("\n")) assert.doesNotMatch(line, /(?:^|\s)#/, line);
  assert.match(readme, /\ngit clone https:\/\/github\.com\/anthony-firn\/take-home-check && git -C take-home-check checkout [0-9a-f]{40} && node take-home-check\/bin\/take-home-check\.mjs \S+\n/);
  // Windows PowerShell 5.1 has no &&: the same chain on $LASTEXITCODE, as $? is false in the ISE when git writes progress to stderr
  assert.match(readme, /\ngit clone https:\/\/github\.com\/anthony-firn\/take-home-check ; if \(\$LASTEXITCODE -eq 0\) \{ git -C take-home-check checkout [0-9a-f]{40} ; if \(\$LASTEXITCODE -eq 0\) \{ node take-home-check\/bin\/take-home-check\.mjs \S+ \} \}\n/);
  for (const f of PINNED) assert.ok(pinsIn(readFileSync(join(ROOT, f), "utf8")).length, `${f} has the pin`);
  const with_ = (f, change) => (g) => (g === f ? change(readFileSync(join(ROOT, g), "utf8")) : readFileSync(join(ROOT, g), "utf8"));
  assert.throws(() => currentPin(with_("README.md", (r) => r.replace("@" + pin.sha, "@" + "0".repeat(40)))), /the pins disagree/);
  assert.throws(() => currentPin(with_("docs/demo.svg", (r) => r.replace(pin.sha, "0".repeat(40)))), /the pins disagree/);
  assert.throws(() => currentPin(with_("README.md", (r) => r + "\nnpx github:anthony-firn/take-home-check#v9.9.9 .\n")), /by a tag alone/);
  assert.throws(() => currentPin(with_("README.md", (r) => r.replace(/(take-home-check#[0-9a-f]{40} \.\/the-take-home)/, `$1  # ${pin.tag}`))), /a # comment on a command line/);
  assert.throws(() => currentPin(with_("scripts/demo-svg.mjs", (r) => r.replace("./crypto-dashboard\";", `./crypto-dashboard # ${pin.tag}";`))), /a # comment on a command line/);
  assert.throws(() => currentPin(with_("README.md", (r) => r.replace(`@${pin.sha} # ${pin.tag}`, `@${pin.sha} # v9.9.9`))), /the release tags beside the pins disagree/);
  assert.throws(() => currentPin(with_("README.md", (r) => r.replace(", which is commit ", " is at "))), /no sentence naming the release/);
  // The release step rewrites only the pins, tag and SHA together
  const next = { tag: "v9.8.7", sha: "a".repeat(40) }, moved = repin(readme, pin, next);
  assert.equal(moved.split(pin.sha).length, 1); assert.equal(moved.split(next.sha).length, readme.split(pin.sha).length);
  assert.deepEqual(pinsIn(moved).map((p) => [p.tag, p.sha]), pinsIn(readme).map((p) => [p.tag && next.tag, next.sha]));
  assert.ok(moved.includes(`release v9.8.7, which is commit \`${next.sha}\``));
  assert.equal(repin("v0.2.10 and v0.2.1 " + pin.sha, { ...pin, tag: "v0.2.1" }, next), `v0.2.10 and v9.8.7 ${next.sha}`);
  assert.equal(repin(`actions/checkout@${"b".repeat(40)} # v0.2.1`, pin, next), `actions/checkout@${"b".repeat(40)} # v0.2.1`);
  // A forgotten re-pin: a release tag newer than the pinned one, merged into HEAD, fails, except on that release's own
  // commit (its pins move in the next commit)
  const v = (tag, sha) => ({ tag, sha });
  assert.equal(staleBy("v0.2.1", [v("v0.2.0", "a"), v("v0.2.1", "b"), v("v0.2.2", "c")], "d"), "v0.2.2");
  assert.equal(staleBy("v0.2.1", [v("v0.2.1", "b"), v("v0.2.2", "c")], "c"), "", "on the release commit itself");
  assert.equal(staleBy("v0.2.1", [v("v0.2.1", "b"), v("v0.10.0", "c")], "d"), "v0.10.0", "versions compare as numbers");
  assert.equal(staleBy("v0.2.1", [v("v0.1.9", "a"), v("v0.2.1", "b"), v("v0.2.1-rc.1", "c"), v("vnext", "e")], "d"), "");
  assert.equal(staleBy("v0.2.1", [], "d"), "");
  // Where the clone has the tag, it points at the pinned commit, and no newer release tag is merged. CI fetches tags, so
  // there a missing tag fails; its weekly run notices a tag moved on GitHub without a push.
  const got = spawnSync("git", ["-C", ROOT, "rev-parse", "--verify", "--quiet", `refs/tags/${pin.tag}^{commit}`], { encoding: "utf8" });
  if (got.status === 0) {
    assert.equal(got.stdout.trim(), pin.sha, `${pin.tag} points at ${got.stdout.trim()}, the pins name ${pin.sha}`);
    const { tags, head } = mergedTags(), stale = staleBy(pin.tag, tags, head);
    assert.equal(stale, "", `${stale} is released but the pins name ${pin.tag}: node scripts/release-pin.mjs ${stale}`);
  } else if (process.env.CI) assert.fail(`tag ${pin.tag} is not in this clone`);
  else t.skip(`tag ${pin.tag} is not in this clone`);
});

test("README, SECURITY, CHANGELOG and CONTRIBUTING exist; no personal data in the package", () => {
  for (const f of ["README.md", "SECURITY.md", "CHANGELOG.md", "CONTRIBUTING.md"]) assert.ok(existsSync(join(ROOT, f)), f);
  const shipped = ["README.md", "package.json", "action.yml", "src/rules.mjs", "src/cli.mjs"].map((f) => readFileSync(join(ROOT, f), "utf8")).join("\n");
  assert.doesNotMatch(shipped, /[\w.+-]+@[\w-]+\.[a-z]{2,}|\b\d{3}[-.]\d{3}[-.]\d{4}\b/i, "no email addresses or phone numbers");
  for (const s of SOURCES) assert.ok(readFileSync(join(ROOT, "README.md"), "utf8").includes(s.url), `README cites ${s.id}`);
});
