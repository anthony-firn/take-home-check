// The README, the web page and the demo run the latest release by its full commit SHA. The README says which release that
// is in a sentence ("v1.2.3 is commit <sha>"); command lines carry no "# v1.2.3" comment, which zsh and cmd.exe would pass
// to the command as words. Anyone who gets push access to the repository can move a tag to other code; a commit SHA always
// names the same code. A release commit can't hold its own SHA, so the pins are rewritten after the tag is pushed
// (CONTRIBUTING.md, Releasing):
//   node scripts/release-pin.mjs v1.2.3     point every pin at v1.2.3 and the commit it names
//   node scripts/release-pin.mjs --check    every pin names one SHA and one tag, the tag points at that SHA here and on
//                                           origin (--offline: here only), and no newer release tag is merged
// npm test checks that the pins agree with each other, and with the tags where the clone has them (CI fetches tags).
import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
export const PINNED = ["README.md", "web/index.html", "scripts/demo-svg.mjs", "docs/demo.svg"];
const TAG = /^v\d+\.\d+\.\d+$/;
const tagIn = (s) => (/\bv\d+\.\d+\.\d+(?!\d|\.\d)/.exec(s) || [""])[0];
const SHA = /(?<![0-9a-f])[0-9a-f]{40}(?![0-9a-f])/g;
// The sentence that names the release: "v1.2.3 is commit <sha>" or "release v1.2.3, which is commit <sha>".
const STATEMENT = /\b(v\d+\.\d+\.\d+)(?:, which)? is commit `?([0-9a-f]{40})(?![0-9a-f])/g;
// A command that runs a pinned take-home-check: npx with #<sha>, or the checkout of the clone.
const RUNS = /take-home-check#[0-9a-f]{40}|git -C take-home-check checkout [0-9a-f]{40}/;

// A pin is a 40-hex SHA on a line that names take-home-check, or in the release sentence. tag: the release tag on the
// same line, if any (the sentence, the Action's "# v1.2.3" comment, the web page's prose); statement: the sentence's SHA.
export function pinsIn(text) {
  const out = [];
  text.split("\n").forEach((line, i) => {
    const said = new Set([...line.matchAll(STATEMENT)].map((m) => m[2]));
    if (!line.includes("take-home-check") && !said.size) return;
    for (const m of line.matchAll(SHA)) out.push({ line: i + 1, sha: m[0], tag: tagIn(line), statement: said.has(m[0]) });
  });
  return out;
}

// The one tag and SHA every pinned file names. Throws on files whose SHAs disagree, tags beside the pins that disagree,
// no release sentence, a command line with a # comment after it, or a line that runs take-home-check by a tag alone.
export function currentPin(read = (f) => readFileSync(join(root, f), "utf8")) {
  const shas = new Map(), tags = new Map(), errors = [];
  const add = (map, k, at) => map.set(k, [...(map.get(k) || []), at]);
  const list = (map) => [...map].map(([k, at]) => `${k} (${at.join(", ")})`).join("; ");
  let said = 0;
  for (const f of PINNED) {
    const text = read(f);
    text.split("\n").forEach((line, i) => {
      if (/take-home-check[#@]v\d|--branch v\d/.test(line)) errors.push(`${f}:${i + 1}: runs take-home-check by a tag alone`);
      const run = RUNS.exec(line);
      if (run && /\s#/.test(line.slice(run.index))) errors.push(`${f}:${i + 1}: a # comment on a command line (zsh and cmd.exe pass it to the command): name the release in a sentence instead`);
    });
    for (const p of pinsIn(text)) {
      add(shas, p.sha, `${f}:${p.line}`);
      if (p.tag) add(tags, p.tag, `${f}:${p.line}`);
      if (p.statement) said++;
    }
  }
  if (!shas.size) errors.push("no pinned SHA found");
  if (!said) errors.push('no sentence naming the release, such as "v1.2.3 is commit <full SHA>"');
  if (shas.size > 1) errors.push(`the pins disagree: ${list(shas)}`);
  if (tags.size > 1) errors.push(`the release tags beside the pins disagree: ${list(tags)}`);
  if (errors.length) throw new Error(errors.join("\n"));
  const [[sha, at]] = shas, [[tag]] = tags;
  return { tag, sha, at };
}

// Rewrites the lines that hold the old SHA: the SHA and the tag on them. Nothing else changes.
export function repin(text, from, to) {
  const tag = new RegExp(`\\b${from.tag.replace(/\./g, "\\.")}(?!\\d|\\.\\d)`, "g");
  return text.split("\n").map((l) => (l.includes(from.sha) ? l.replaceAll(from.sha, to.sha).replace(tag, to.tag) : l)).join("\n");
}

// A release tag newer than the pinned one among tags = [{ tag, sha }] (those merged into HEAD), unless HEAD is that
// release's own commit (the pins move in the commit after it): the pins were not moved after a release. "" when none.
const semver = (t) => t.slice(1).split(".").map(Number);
const newer = (a, b) => { const x = semver(a), y = semver(b); for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] > y[i]; return false; };
export function staleBy(pinTag, tags, head) {
  const latest = tags.filter((t) => TAG.test(t.tag)).reduce((a, t) => (!a || newer(t.tag, a.tag) ? t : a), null);
  return latest && newer(latest.tag, pinTag) && latest.sha !== head ? latest.tag : "";
}

const git = (...args) => execFileSync("git", ["-C", root, ...args], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();
const tagCommit = (tag) => { try { return git("rev-parse", "--verify", "--quiet", `refs/tags/${tag}^{commit}`); } catch { return ""; } };
const inHistory = (sha) => { try { git("merge-base", "--is-ancestor", sha, "HEAD"); return true; } catch { return false; } };
// The release tags merged into HEAD here, with the commit each names (an annotated tag's peeled commit), and HEAD.
export function mergedTags() {
  const tags = git("for-each-ref", "--merged", "HEAD", "--format=%(refname:short) %(objectname) %(*objectname)", "refs/tags/v*").split("\n").filter(Boolean)
    .map((l) => { const [tag, obj, peeled] = l.split(" "); return { tag, sha: peeled || obj }; });
  return { tags, head: git("rev-parse", "HEAD") };
}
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
    const { tags, head } = mergedTags(), stale = staleBy(pin.tag, tags, head);
    if (stale) problems.push(`${stale} is released but the pins still name ${pin.tag}: run node scripts/release-pin.mjs ${stale}`);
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
