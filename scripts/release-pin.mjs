// The README, the web page and the demo run the latest release by its full commit SHA, with the tag beside it for reading.
// Anyone who gets push access to the repository can move a tag to other code; a commit SHA always names the same code.
// A release commit can't hold its own SHA, so the pins are rewritten after the tag is pushed (CONTRIBUTING.md, Releasing):
//   node scripts/release-pin.mjs v1.2.3     point every pin at v1.2.3 and the commit it names
//   node scripts/release-pin.mjs --check    every pin names one tag and SHA, and the tag points at that SHA here and on
//                                           origin (--offline: here only)
// npm test checks that the pins agree with each other, and with the tag where the clone has it (CI fetches tags).
import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
export const PINNED = ["README.md", "web/index.html", "scripts/demo-svg.mjs", "docs/demo.svg"];
const TAG = /^v\d+\.\d+\.\d+$/;
const tagIn = (s) => (/\bv\d+\.\d+\.\d+(?!\d|\.\d)/.exec(s) || [""])[0];

// A pin is a 40-hex SHA on a line that names take-home-check; the release tag must be on the same line.
export function pinsIn(text) {
  const out = [];
  text.split("\n").forEach((line, i) => {
    if (!line.includes("take-home-check")) return;
    for (const m of line.matchAll(/(?<![0-9a-f])[0-9a-f]{40}(?![0-9a-f])/g)) out.push({ line: i + 1, sha: m[0], tag: tagIn(line) });
  });
  return out;
}

// The one tag and SHA every pinned file names. Throws on a pin without its tag, files that disagree, or a line that runs
// take-home-check by a tag alone.
export function currentPin(read = (f) => readFileSync(join(root, f), "utf8")) {
  const found = new Map(), errors = [];
  for (const f of PINNED) {
    const text = read(f);
    text.split("\n").forEach((line, i) => { if (/take-home-check[#@]v\d|--branch v\d/.test(line)) errors.push(`${f}:${i + 1}: runs take-home-check by a tag alone`); });
    for (const p of pinsIn(text)) {
      if (!p.tag) errors.push(`${f}:${p.line}: a pinned SHA without its release tag on the same line`);
      else found.set(`${p.tag} ${p.sha}`, [...(found.get(`${p.tag} ${p.sha}`) || []), `${f}:${p.line}`]);
    }
  }
  if (found.size > 1) errors.push(`the pins disagree: ${[...found].map(([k, at]) => `${k} (${at.join(", ")})`).join("; ")}`);
  if (!found.size) errors.push("no pinned SHA found");
  if (errors.length) throw new Error(errors.join("\n"));
  const [[key, at]] = found, [tag, sha] = key.split(" ");
  return { tag, sha, at };
}

// Rewrites the lines that hold the old SHA: the SHA and the tag on them. Nothing else changes.
export function repin(text, from, to) {
  const tag = new RegExp(`\\b${from.tag.replace(/\./g, "\\.")}(?!\\d|\\.\\d)`, "g");
  return text.split("\n").map((l) => (l.includes(from.sha) ? l.replaceAll(from.sha, to.sha).replace(tag, to.tag) : l)).join("\n");
}

const git = (...args) => execFileSync("git", ["-C", root, ...args], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();
const tagCommit = (tag) => { try { return git("rev-parse", "--verify", "--quiet", `refs/tags/${tag}^{commit}`); } catch { return ""; } };
const inHistory = (sha) => { try { git("merge-base", "--is-ancestor", sha, "HEAD"); return true; } catch { return false; } };
// The commit a tag names on a remote: the peeled ^{} entry of an annotated tag, else the tag's own.
function remoteCommit(remote, tag) {
  const refs = new Map(git("ls-remote", "--tags", remote).split("\n").map((l) => l.split("\t").reverse()));
  return refs.get(`refs/tags/${tag}^{}`) || refs.get(`refs/tags/${tag}`) || "";
}

function main(args) {
  const fail = (msg) => { console.error(msg); process.exitCode = 1; };
  if (args[0] === "--check") {
    const pin = currentPin(), problems = [];
    const here = tagCommit(pin.tag);
    if (here !== pin.sha) problems.push(here ? `${pin.tag} here points at ${here}, not ${pin.sha}` : `no tag ${pin.tag} in this clone (git fetch --tags)`);
    if (!inHistory(pin.sha)) problems.push(`${pin.sha} is not in the history of HEAD`);
    if (!args.includes("--offline")) {
      const there = remoteCommit("origin", pin.tag);
      if (there !== pin.sha) problems.push(there ? `${pin.tag} on origin points at ${there}, not ${pin.sha}: someone moved the tag, or the pins are wrong` : `no tag ${pin.tag} on origin`);
    }
    if (problems.length) return fail(problems.join("\n"));
    console.log(`ok: ${pin.tag} is ${pin.sha}${args.includes("--offline") ? " here" : " here and on origin"} (${pin.at.length} pins)`);
    return;
  }
  const tag = args[0];
  if (!tag || !TAG.test(tag)) return fail("usage: node scripts/release-pin.mjs vX.Y.Z | --check [--offline]");
  const sha = tagCommit(tag);
  if (!sha) return fail(`no tag ${tag} here: tag the release commit and push the tag first`);
  const version = JSON.parse(git("show", `${sha}:package.json`)).version;
  if (`v${version}` !== tag) return fail(`${tag} names a commit whose package.json says ${version}`);
  if (!inHistory(sha)) return fail(`${tag} (${sha}) is not in the history of HEAD`);
  const from = currentPin();
  if (from.sha === sha && from.tag === tag) return console.log(`already pinned to ${tag} (${sha})`);
  for (const f of PINNED) { const file = join(root, f), text = readFileSync(file, "utf8"), next = repin(text, from, { tag, sha }); if (next !== text) writeFileSync(file, next); }
  const now = currentPin();
  if (now.sha !== sha || now.tag !== tag) return fail("the rewrite did not take: check the pinned files by hand");
  console.log(`pinned ${now.at.length} places to ${tag} (${sha}), was ${from.tag} (${from.sha}). Run npm test, commit, then node scripts/release-pin.mjs --check.`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try { main(process.argv.slice(2)); } catch (e) { console.error(e.message); process.exitCode = 1; }
}
