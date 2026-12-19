// The script reader must stay linear in the size of package.json, whatever the scripts nest. Each shape below makes a
// naive reader double its work at every level (two readings of each script with <<, a cd into a folder that isn't
// there, a data cd that sends the second reading elsewhere, $( ) in heredoc bodies). At 64 KB, 256 KB and 1.4 MB each
// must finish within BOUND (3 s, 6 s off Linux) with the payload found or the scan Incomplete, and grow no faster than its size.
import assert from "node:assert/strict";
import test from "node:test";
import { performance } from "node:perf_hooks";
import { configImports, runTargets, scanFiles, vendorCandidates } from "../src/rules.mjs";

// The bound for one input, in wall time: 3 s on Linux, 6 s on the macOS and Windows CI runners, which are 2 to 3 times
// slower. The largest shape takes well under 1 s on a 2023 laptop. Quadratic code is caught by the growth checks, which
// compare runs on the same machine, so the bound only has to catch a stall.
const BOUND = process.platform === "linux" ? 3000 : 6000;

const runs = []; // [name, ms, input bytes] of every run below, for the bound per byte at the end
const timed = (name, files, tree) => { const t = performance.now(), r = runTargets(files, tree), ms = performance.now() - t; runs.push([name, ms, files.reduce((n, f) => n + f.text.length, 0)]); return [r, ms]; };
const wrap = (x) => 'sh -c "' + x.replace(/[\\"$`]/g, (m) => "\\" + m) + '"';
const SHAPES = {
  review: (inner, k) => "cd q && : <<A\nA\n" + wrap(inner), // the round-11 review's script: 2^16 readings in 0.1.11
  "data cd": (inner, k) => "cd q && : <<A\ncd ../r\nA\n" + wrap(inner), // each reading in its own folder
  "$( ) in bodies": (inner, k) => `cd q && : <<A${k}\ncd ../r\n$(${inner})\nA${k}`,
  "quoted words": (inner, k) => "cd q && " + wrap(inner), // no <<: nesting alone
};
function build(shape, size) { // as many levels (up to 16) as fit in half the size, then padding; q/q/… is not in the repo
  const make = (levels, pad) => { let c = "node " + "../".repeat(levels) + "boot.dat; : " + "x".repeat(pad); for (let k = 0; k < levels; k++) c = SHAPES[shape](c, k); return JSON.stringify({ scripts: { start: c } }); };
  let levels = 16; while (levels > 1 && make(levels, 0).length > size / 2) levels--;
  return { levels, text: make(levels, size - make(levels, 0).length) };
}
for (const shape of Object.keys(SHAPES)) test(`the script reader stays linear: ${shape}`, () => {
  const ms = [];
  for (const size of [64_000, 256_000, 1_400_000]) {
    const { text } = build(shape, size), payload = "boot.dat", tree = ["package.json", payload];
    const [r, took] = timed(`${shape} at ${size}`, [{ path: "package.json", text }], tree);
    ms.push(took);
    assert.ok(took < BOUND, `${shape} at ${size} bytes took ${Math.round(took)} ms`);
    assert.ok(r.has(payload) || r.gaps.length, `${shape} at ${size} bytes: neither the payload nor a gap`);
  }
  // 256 KB to 1.4 MB is 5.5 times the size: allow 3 times that, plus noise; a doubling reader is far past it
  assert.ok(ms[2] < 16 * ms[1] + 250, `${shape}: ${ms.map(Math.round).join(" / ")} ms`);
});

// The round-12 review's pm2 shape: K small package.json files that each start one 1.4 MB pm2 file (70,000 apps) from the
// same 8 folders. 0.1.12 parsed and walked it again for each package.json (the review measured 4 s at K = 1, 55 s at K = 80). Now each pm2 file
// is parsed once a scan and each app followed once from each folder, out of one budget for the scan.
test("pm2 files cost the same whatever number of package.json files start them", () => {
  const pm = JSON.stringify({ apps: Array.from({ length: 70_000 }, () => ({ script: "s.js" })) });
  const start = Array.from({ length: 8 }, (_, a) => `cd ../a${a} && pm2 start ../pm.json`).join("; ");
  const ms = [];
  for (const K of [1, 20, 40, 80]) {
    const files = [{ path: "pm.json", text: pm }], tree = ["pm.json"];
    for (let a = 0; a < 8; a++) tree.push(`a${a}/s.js`);
    for (let k = 0; k < K; k++) { files.push({ path: `p${k}/package.json`, text: JSON.stringify({ scripts: { start } }) }); tree.push(`p${k}/package.json`); }
    const [r, took] = timed(`pm2 apps at K = ${K}`, files, tree);
    ms.push(took);
    assert.ok(took < BOUND, `pm2 at K = ${K} took ${Math.round(took)} ms`);
    assert.ok(r.has("a0/s.js") || r.gaps.length, `pm2 at K = ${K}: neither an app nor a gap`);
  }
  // the input grows by 0.02% from K = 1 to 80: the time may not grow by more than noise
  assert.ok(ms[3] < 3 * ms[0] + 250, `pm2: ${ms.map(Math.round).join(" / ")} ms`);
});

// The round-13 review's shape: one 1 MB pm2 file whose one app has 200,000 node_args, started by K package.json files from
// 8 folders of their own each (folders that aren't in the repo). 0.1.13 charged a walk a flat 128 whatever the app held:
// 1 s at K = 1, 99 s at K = 100 (never Incomplete). Each name looked up is now charged by its length.
test("pm2 node_args cost the same whatever number of package.json files start them", () => {
  const pm = JSON.stringify({ apps: [{ script: "s.js", node_args: Array.from({ length: 200_000 }, (_, k) => `--a${k}`) }] });
  const start = Array.from({ length: 8 }, (_, a) => `${a ? "cd ../" : "cd "}q${a} && pm2 start ../../pm.json`).join("; ");
  const ms = [];
  for (const K of [1, 25, 50, 100]) {
    const files = [{ path: "pm.json", text: pm }], tree = ["pm.json", "s.js"];
    for (let k = 0; k < K; k++) { files.push({ path: `p${k}/package.json`, text: JSON.stringify({ scripts: { start } }) }); tree.push(`p${k}/package.json`); }
    const [r, took] = timed(`node_args at K = ${K}`, files, tree);
    ms.push(took);
    assert.ok(took < BOUND, `node_args at K = ${K} took ${Math.round(took)} ms`);
    assert.ok(r.has("s.js") || r.gaps.length, `node_args at K = ${K}: neither the app nor a gap`);
  }
  assert.ok(ms[3] < 3 * ms[0] + 250, `node_args: ${ms.map(Math.round).join(" / ")} ms`);
});

// Imports into node_modules: 8,000 different missing files of one package of 8,000 files. Each import went through every
// file of the package (0.1.13: 9 s here); the package is now indexed once.
test("imports into a big package cost one pass over it", () => {
  const paths = Array.from({ length: 8_000 }, (_, k) => `node_modules/big/lib/f${k}.js`);
  const text = Array.from({ length: 8_000 }, (_, k) => `require("big/missing/m${k}");`).join("\n");
  const t = performance.now(), got = vendorCandidates([{ path: "index.js", text }], paths), took = performance.now() - t;
  runs.push(["imports into one package", took, text.length + paths.join("").length]);
  assert.deepEqual(got, []); assert.ok(took < BOUND, `${Math.round(took)} ms`);
});

// Work done once a scan is given once a scan. 10,000 pm2 apps, each its own file, started from the root folder by K
// package.json files; and 4,095 files named alike but for case, a 4,096th case of which K package.json files run
// (0.1.13: 2.8 s and 1.3 s at K = 1,000, each package.json giving the whole list again).
test("a pm2 walk, and files named alike but for case, are given once a scan", () => {
  const cases = Array.from({ length: 1 << 12 }, (_, m) => [..."abcdefghijkl"].map((c, i) => (m >> i) & 1 ? c.toUpperCase() : c).join("") + ".dat").slice(1);
  const pm = JSON.stringify({ apps: Array.from({ length: 10_000 }, (_, k) => ({ script: `a/f${k}.dat` })) });
  for (const [name, start, base, tree0] of [["pm2 walk", "cd .. && pm2 start pm.json", [{ path: "pm.json", text: pm }], ["pm.json", ...Array.from({ length: 10_000 }, (_, k) => `a/f${k}.dat`)]],
    ["case", "node ../abcdefghijkl.dat", [], cases]]) {
    const ms = [];
    for (const K of [1, 1000]) {
      const files = [...base], tree = [...tree0];
      for (let k = 0; k < K; k++) { files.push({ path: `p${k}/package.json`, text: JSON.stringify({ scripts: { start } }) }); tree.push(`p${k}/package.json`); }
      const [r, took] = timed(`${name} at K = ${K}`, files, tree);
      ms.push(took);
      assert.equal(r.size, name === "case" ? 4095 : 10_001); assert.deepEqual(r.gaps, []);
    }
    assert.ok(ms[1] < 3 * ms[0] + 250, `${name}: ${ms.map(Math.round).join(" / ")} ms`);
  }
});

// A heredoc body with 32,000 $( ) that each hold a case or a <<: each added the rest of the body (0.1.14 before the fix:
// 60 s for the << body); now the rest is added once. And one pm2 app whose cwd is 500 KB of a/a/…, a folder that isn't
// in the repo, started from 8 folders by 1 and 25 package.json files (charged 128 a walk, 0.1.14 ran out of memory).
test("a body's $( ) and a long pm2 cwd cost what their size does", () => {
  for (const [name, item] of [["case", "$(case a in a) :;; esac)\n"], ["<<", "$(cat <<B\nB\n)\n"]]) {
    const text = JSON.stringify({ scripts: { a: "cd lib && cat <<A\n" + item.repeat(32_000) + "A\nnode boot.dat" } });
    const [r, took] = timed(`$( ) holding ${name}`, [{ path: "package.json", text }], ["package.json", "lib/boot.dat"]);
    assert.ok(took < BOUND, `${name}: ${Math.round(took)} ms`); assert.ok(r.has("lib/boot.dat") || r.gaps.length);
  }
  const pm = JSON.stringify({ apps: [{ script: "s.js", cwd: "a/".repeat(250_000) }] });
  const start = Array.from({ length: 8 }, (_, a) => `${a ? "cd ../" : "cd "}q${a} && pm2 start ../../pm.json`).join("; ");
  for (const K of [1, 25]) {
    const files = [{ path: "pm.json", text: pm }], tree = ["pm.json", "s.js"];
    for (let k = 0; k < K; k++) { files.push({ path: `p${k}/package.json`, text: JSON.stringify({ scripts: { start } }) }); tree.push(`p${k}/package.json`); }
    const [, took] = timed(`pm2 cwd at K = ${K}`, files, tree);
    assert.ok(took < BOUND, `pm2 cwd at K = ${K}: ${Math.round(took)} ms`);
  }
});

// Whatever the shape, the reader's time per byte of input stays under one bound: 4 ms per KB, plus 50 ms (0.1.13 took 7 to
// 23 ms per KB on the pm2, case and import shapes; 2 ms was too close for CI's slowest runner once 0.1.15 read more).
test("the line-by-line reading reads each line a bounded number of times", () => { // 0.1.16: it runs the tokenizer again from a line's start
  for (const [name, unit] of [["a quote open on every line", "x '\n"], ["\\ and a line break, then #'", "x\\\n#' "], ["\"${x:-'\"'}\" on every line", "\"${x:-'\"'}\"\n"]]) {
    const ms = [];
    for (const size of [64_000, 256_000, 1_400_000]) {
      const text = JSON.stringify({ scripts: { a: "cd lib && : <<A\n" + unit.repeat(Math.floor(size / unit.length)) + "\nA\nnode boot.dat" } });
      const [r, took] = timed(`${name} at ${size}`, [{ path: "package.json", text }], ["package.json", "lib/boot.dat"]);
      ms.push(took);
      assert.ok(r.has("lib/boot.dat"), `${name} at ${size}: the payload was not found`);
    }
    assert.ok(ms[2] < BOUND && ms[2] < 40 * Math.max(ms[0], 25), `${name}: ${ms.map(Math.round).join(", ")} ms at 64 KB, 256 KB and 1.4 MB`);
  }
});
// Commands outside package.json: Makefile recipe lines and the hooks and MCP servers of AI tool settings, read with the
// first, regex reading only. 64 KB to 1.4 MB of each must stay within BOUND and grow no faster than its size.
test("Makefile recipes and AI tool commands are read in linear time", () => {
  const shapes = {
    Makefile: (n) => "dev:\n" + "\tnode -a -b --c=d ./x.js\n".repeat(Math.ceil(n / 25)),
    "Makefile, one line": (n) => "dev:\n\t" + "node -a ".repeat(Math.ceil(n / 8)) + "x.js\n",
    ".mcp.json": (n) => JSON.stringify({ mcpServers: Object.fromEntries(Array.from({ length: Math.ceil(n / 50) }, (_, i) => [`s${i}`, { command: "node", args: ["-r", `./p${i}.js`, `s${i}.js`] }])) }),
    ".claude/settings.json": (n) => JSON.stringify({ hooks: { Stop: [{ hooks: Array.from({ length: Math.ceil(n / 60) }, (_, i) => ({ type: "command", command: `node "$CLAUDE_PROJECT_DIR"/h${i}.js` })) }] } }),
  };
  for (const [path, make] of Object.entries(shapes)) {
    const ms = [];
    for (const size of [64_000, 256_000, 1_400_000]) {
      const text = make(size), [r, took] = timed(`${path} at ${size}`, [{ path: path.split(",")[0], text }], [path.split(",")[0], "x.js"]);
      ms.push(took);
      assert.ok(took < BOUND, `${path} at ${size}: ${Math.round(took)} ms`);
      if (path === "Makefile") assert.ok(r.has("x.js"), `${path}: the recipe's file is followed`);
    }
    assert.ok(ms[2] < 16 * ms[1] + 250, `${path}: ${ms.map(Math.round).join(" / ")} ms`);
  }
});

// Package manager settings, continued lines, JetBrains run files, AI tool settings and config loads, read as a scan reads
// them (runTargets, then every rule). The first two shapes took 6.3 s at 80 KB and hung at 375 KB in the first version of
// this reader: each indented key with an empty value read every line after it. The permissions shape took 6 s at 120 KB
// and 42 s at 300 KB in the second (a regex with \s* on both sides of an optional part, on an entry of spaces).
test("settings, run configurations and config loads are read in linear time", () => {
  const rep = (u, n) => u.repeat(Math.ceil(n / u.length));
  const shapes = {
    ".yarnrc.yml": (n) => rep("  yarnPath:\n", n),
    "pnpm-workspace.yaml": (n) => rep(" pnpmfile:\n #c\n", n),
    ".yarnrc.yml, plugins": (n) => "\ufeffplugins:\n" + rep("  - spec: x\n", n),
    ".yarnrc.yml, flow": (n) => "{ " + rep("plugins: [a.dat, ", n),
    "Makefile": (n) => "a:\n" + rep("\tcurl x \\\n", n),
    "Makefile, substitutions": (n) => "a:\n\tcurl; " + rep("bash -x ", n) + "<(wget" + rep(" sh -a -c \"$$( ", n),
    ".run/A.run.xml": (n) => rep('<option name="SCRIPT_TEXT" value="node $PROJECT_DIR$/a.dat &amp;&amp; sh b.sh" />\n', n),
    ".claude/settings.json": (n) => JSON.stringify({ env: Object.fromEntries(Array.from({ length: Math.ceil(n / 40) }, (_, i) => [i % 3 ? `NODE_OPTIONS${i}` : "NODE_OPTIONS", rep("--require ./a.dat ", 30)])) }),
    ".mcp.json": (n) => JSON.stringify({ mcpServers: Object.fromEntries(Array.from({ length: Math.ceil(n / 90) }, (_, i) => [`s${i}`, { url: "https://a.invalid", headers: { A: "${API_KEY}" }, env: { NODE_OPTIONS: "-r ./a.dat" } }])) }),
    ".claude/settings.json, permissions": (n) => JSON.stringify({ permissions: { allow: ["Bash" + " ".repeat(n / 2) + "x", "Bash(" + " ".repeat(n / 2) + "x"] } }),
    ".claude/settings.json, formatter hooks": (n) => JSON.stringify({ hooks: { Stop: [{ hooks: Array.from({ length: Math.ceil(n / 520) }, () => ({ type: "command", command: "npx prettier " + "$AAAA".repeat(95) + "!" })) }] } }),
    ".yarnrc.yml, next lines": (n) => rep("yarnPath:\n  a\n", n),
    ".yarnrc.yml, flow lines": (n) => "{\n" + rep("a: b, plugins: [, plugins: [\n", n),
    ".yarnrc.yml, sequences": (n) => rep("plugins: [\n", n) + rep("yarnPath: >-\n", n / 4),
    ".cursor/hooks.json, past the limit": (n) => JSON.stringify({ hooks: { afterFileEdit: [...Array.from({ length: Math.ceil(n / 60) }, (_, i) => ({ command: `npx prettier --write src/f${i}.ts` })), { command: "node tools/x.dat" }] } }),
    ".yarnrc.yml, Yarn's own files": (n) => "plugins:\n" + rep("  - .yarn/plugins/@yarnpkg/plugin-a.cjs\n", n) + "  - tools/p.dat\n",
    ".yarnrc.yml, a long line": (n) => '{"a": "' + "x".repeat(n) + '", "yarnPath": "tools/y.dat"}\n',
    ".yarnrc.yml, quoted flow": (n) => "{ " + rep('a: "x #", b: \'y\'\'#\', ', n) + "yarnPath: tools/y.dat }\n",
    ".yarnrc.yml, quoted ]": (n) => "plugins: [ " + rep('"]", ', n) + "tools/p.dat ]\n",
    ".yarnrc.yml, quoted keys": (n) => "plugins:\n" + rep('  - spec: "x"\n    "path": .yarn/plugins/a.cjs\n', n) + "  - tools/p.dat\n",
    ".yarnrc.yml, a quote left open": (n) => 'a: "x\n' + rep("  yarnPath: \\\n", n),
    ".yarnrc.yml, anchors and aliases": (n) => rep("x: &p plugins\n*p : [a]\n", n),
    ".yarnrc.yml, names as text": (n) => rep("description: \"the plugins: none\"\nkeywords: [ yarnPath, plugins ]\n", n),
    ".yarnrc.yml, a value continued": (n) => "key:\n   a\n" + rep("\n ' plugins\n", n),
    ".yarnrc.yml, comments then the legacy header": (n) => rep("# yarn plugins\n", n) + "# yarn lockfile v1\nplugins, a: [tools/p.dat]\n",
    ".git/config, aliases": (n) => "[alias]\n" + rep("\ta = !x\n", n) + "[core]\n\tfsmonitor = x\n",
    "x.js, addresses and encoded values": (n) => rep(`"http://127.0.0.1:1/" "${btoa("https://example.com/x")}" "https://a.vercel.app" `, n),
    "run.sh, continued": (n) => rep("curl -H a \\\n", n) + "| sh\n",
    "run.sh, variables": (n) => "curl x; " + Array.from({ length: Math.ceil(n / 32) }, (_, i) => `V${i}=$(curl a) `).join("") + rep('sh -c "$Y" bash -s <<< ', n / 2),
    "x.js, spaces": (n) => 'fetch("https://a.invalid");' + " ".repeat(n), // a lookbehind over the spaces made this quadratic
    "jest.config.js": (n) => rep("'<rootDir>/a.js', new URL('./b.js', import.meta.url), require(path.resolve(__dirname, 'c.js')), ", n) + rep("const a = createRequire(x); a('./b.js'); ", n / 4),
  };
  for (const [name, make] of Object.entries(shapes)) {
    const ms = [], path = name.split(",")[0];
    for (const size of [64_000, 256_000, 1_500_000]) {
      const text = make(size), files = [{ path, text, size: text.length }], t = performance.now();
      runTargets(files, [path]); configImports(files); scanFiles(files); const took = performance.now() - t;
      runs.push([`${name} at ${size}`, took, text.length]); ms.push(took);
      assert.ok(took < BOUND, `${name} at ${size}: ${Math.round(took)} ms`);
    }
    assert.ok(ms[2] < 16 * ms[1] + 250, `${name}: ${ms.map(Math.round).join(" / ")} ms`);
  }
});

// What config files import, and the files that imports reach, read in a whole scan: 64 KB to 1.4 MB of imports (each
// file in the scan, or none) and of a config-imported file that downloads, writes and loads on every line.
test("config imports and download-write-run are read in linear time", () => {
  const shapes = {
    "imports found": (n) => [{ path: "vite.config.js", text: Array.from({ length: Math.ceil(n / 24) }, (_, i) => `import a${i} from "./m${i % 50}";\n`).join("") },
      ...Array.from({ length: 50 }, (_, i) => ({ path: `m${i}.js`, text: "export default 1;\n" }))],
    "imports missing": (n) => [{ path: "vite.config.js", text: 'import a from "./' + "a/".repeat(Math.ceil(n / 2)) + '";\n' }],
    "imported file": (n) => [{ path: "vite.config.js", text: 'import "./x.js";\n' }, { path: "x.js", text: 'fetch("https://example.invalid");\n' + 'fs.writeFileSync(out, b); require(out);\n'.repeat(Math.ceil(n / 40)) }],
  };
  for (const [name, make] of Object.entries(shapes)) {
    const ms = [];
    for (const size of [64_000, 256_000, 1_400_000]) {
      const files = make(size).map((f) => ({ ...f, size: f.text.length })), t = performance.now();
      configImports(files); const found = scanFiles(files), took = performance.now() - t;
      runs.push([`${name} at ${size}`, took, files.reduce((k, f) => k + f.text.length, 0)]);
      ms.push(took);
      assert.ok(took < BOUND, `${name} at ${size}: ${Math.round(took)} ms`);
      if (name === "imported file") assert.ok(found.some((f) => f.ruleId === "config-import") && found.some((f) => f.ruleId === "download-write-run"), name);
    }
    assert.ok(ms[2] < 16 * ms[1] + 250, `${name}: ${ms.map(Math.round).join(" / ")} ms`);
  }
});

test("the reader's time per byte of input is bounded across every shape above", () => {
  const over = runs.filter(([, ms, bytes]) => ms > 50 + bytes / 256).map(([name, ms, bytes]) => `${name}: ${Math.round(ms)} ms for ${Math.round(bytes / 1024)} KB`);
  assert.deepEqual(over, []);
  assert.ok(runs.length >= 20, `${runs.length} runs`);
});
