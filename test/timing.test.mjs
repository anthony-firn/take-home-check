// The script reader must stay linear in the size of package.json, whatever the scripts nest. Each shape below makes a
// naive reader double its work at every level (two readings of each script with <<, a cd into a folder that isn't
// there, a data cd that sends the second reading elsewhere, $( ) in heredoc bodies). At 64 KB, 256 KB and 1.4 MB each
// must finish in under 3 s with the payload found or the scan Incomplete, and grow no faster than its size.
import assert from "node:assert/strict";
import test from "node:test";
import { performance } from "node:perf_hooks";
import { runTargets } from "../src/rules.mjs";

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
    const t = performance.now(), r = runTargets([{ path: "package.json", text }], tree), took = performance.now() - t;
    ms.push(took);
    assert.ok(took < 3000, `${shape} at ${size} bytes took ${Math.round(took)} ms`);
    assert.ok(r.has(payload) || r.gaps.length, `${shape} at ${size} bytes: neither the payload nor a gap`);
  }
  // 256 KB to 1.4 MB is 5.5 times the size: allow 3 times that, plus noise; a doubling reader is far past it
  assert.ok(ms[2] < 16 * ms[1] + 250, `${shape}: ${ms.map(Math.round).join(" / ")} ms`);
});
