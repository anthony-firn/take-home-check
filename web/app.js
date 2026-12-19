// take-home-check web page. Repo content is untrusted: it only ever reaches the page through textContent.
import { LIMITS, RULES, SOURCES, classify, clean, coverageOf, limitText, parseGithubUrl, pickFiles, report, resolveRef, runTargets, scanFiles, scriptTargets, unsampled, vendorCandidates, verdict, withRuleFailures } from "../src/rules.mjs";
import { collect } from "../src/collect.mjs";

const $ = (id) => document.getElementById(id);
const el = (tag, props = {}, ...kids) => {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) { if (k === "text") n.textContent = v; else if (k === "class") n.className = v; else n.setAttribute(k, v); }
  for (const kid of kids) n.append(kid);
  return n;
};
const say = (t) => { $("status").textContent = t; };
const safeUrl = (u) => (/^https:\/\//.test(u) ? u : "#");
const link = (d) => el("a", { href: safeUrl(d.url), rel: "noopener noreferrer", text: d.title });

class Stop extends Error {}

function show(findings, cov, note) {
  const v = verdict(findings, cov);
  $("results").hidden = false;
  const box = $("verdict"); box.replaceChildren(el("strong", { text: v.headline }), el("span", { text: v.body }));
  if (note) box.append(el("p", { class: "scanned", text: note }));
  if (v.incomplete) box.append(el("p", { class: "incomplete", text: v.incomplete }));
  box.dataset.level = v.level;
  const out = $("findings"); out.replaceChildren();
  for (const { rule, list, severity } of report(findings)) {
    const d = el("details", { class: "rule" }); if (severity === "high") d.open = true;
    d.append(el("summary", {}, el("span", { class: "sev " + severity, text: severity }), el("span", { text: `${rule.title} (${list.length})` })));
    d.append(el("p", { class: "why", text: rule.why }));
    const ul = el("ul", { class: "hits" });
    for (const f of list) {
      const li = el("li", {}, el("span", { class: "where", text: `${f.path}${f.line ? ":" + f.line : ""}` }));
      if (f.detail) li.append(el("span", { class: "detail", text: "  " + f.detail }));
      li.append(el("pre", { class: "snip", text: f.snippet }));
      ul.append(li);
    }
    d.append(ul);
    const docs = el("p", { class: "docs" }); for (const doc of rule.docs) docs.append(link(doc));
    d.append(docs); out.append(d);
  }
  const sk = $("skipped"); sk.replaceChildren();
  for (const [title, list] of [["Cut short (only the start was read)", cov.truncated], ["Not read", cov.skipped.filter((s) => !s.deliberate)], ["Skipped on purpose", cov.skipped.filter((s) => s.deliberate)]]) {
    if (!list.length) continue;
    sk.append(el("h3", { text: `${title} (${list.reduce((n, s) => n + (s.count ?? 1), 0)})` })); // an entry for a group counts its files
    const ul = el("ul"); for (const s of list.slice(0, 60)) ul.append(el("li", { text: `${clean(s.path)}: ${s.reason}` }));
    if (list.length > 60) ul.append(el("li", { text: `and ${list.length - 60} more` }));
    sk.append(ul);
  }
  $("results").scrollIntoView({ block: "start" });
}

// ---- GitHub path: the browser reads the file list and the setup, config and entry files through the GitHub API.
function limitMessage(res) {
  const reset = Number(res.headers.get("x-ratelimit-reset"));
  const when = reset ? ` It resets around ${new Date(reset * 1000).toLocaleTimeString()}.` : "";
  return `GitHub stopped the scan: the anonymous limit of 60 requests an hour for your network is used up.${when} Clone the repo and use the folder option instead, or the command line, which downloads one archive.`;
}
async function api(url, missing) {
  const res = await fetch(url, { headers: { Accept: "application/vnd.github+json" }, referrerPolicy: "no-referrer" });
  if (res.status === 403 || res.status === 429) throw new Stop(limitMessage(res));
  if (res.status === 404 || res.status === 422) throw new Stop(missing || "GitHub says that repository does not exist or is private. Only public repos can be read here; for a private one, clone it and use the folder option.");
  if (!res.ok) throw new Stop(`GitHub answered ${res.status}. Try again later or use the folder option.`);
  return { json: await res.json(), left: res.headers.get("x-ratelimit-remaining") };
}
const seg = (p) => p.split("/").map(encodeURIComponent).join("/");
const rawUrl = (o, r, sha, p) => `https://raw.githubusercontent.com/${o}/${r}/${sha}/${seg(p)}`;

async function scanGithub(input) {
  const gh = parseGithubUrl(input);
  if (gh.error) throw new Stop(gh.error);
  const { owner, repo } = gh;
  let ref = null, subpath = "", left = null;
  if (gh.rest.length > 1) {
    say("Working out which branch your link names…");
    const first = encodeURIComponent(gh.rest[0]);
    const [heads, tags] = await Promise.all(["heads", "tags"].map((k) => api(`https://api.github.com/repos/${owner}/${repo}/git/matching-refs/${k}/${first}`)));
    ({ ref, subpath } = resolveRef(gh.rest, [...heads.json, ...tags.json].map((r) => String(r.ref).replace(/^refs\/(heads|tags)\//, ""))));
  } else if (gh.rest.length === 1) ref = gh.rest[0];
  if (!ref) {
    say("Reading the repository details…");
    ref = (await api(`https://api.github.com/repos/${owner}/${repo}`)).json.default_branch;
  }
  say("Reading the commit…");
  const { json: commit } = await api(`https://api.github.com/repos/${owner}/${repo}/commits/${seg(ref)}`, `GitHub has no branch, tag or commit called ${clean(ref)} in that repository.`);
  const sha = String(commit.sha);
  if (!/^[0-9a-f]{40}$/.test(sha)) throw new Stop("GitHub returned an unexpected commit.");
  say("Reading the file list…");
  const { json: tree, left: l2 } = await api(`https://api.github.com/repos/${owner}/${repo}/git/trees/${sha}?recursive=1`);
  left = l2;
  const skipped = [], truncated = [];
  if (tree.truncated) skipped.push({ path: "(whole repository)", reason: "GitHub returned a partial file list because the repo is very large" });
  const entries = tree.tree.filter((t) => t.type === "blob").map((t) => ({ path: t.path, size: t.size || 0, type: "blob", mode: t.mode }));
  const sizes = new Map(entries.map((e) => [e.path, e.size]));
  const plan = pickFiles(entries);
  skipped.push(...plan.skipped);
  const texts = new Map(); let rawStopped = false; const failed = new Set();
  const fetchOne = async (path) => {
    if (rawStopped || texts.has(path)) return;
    const res = await fetch(rawUrl(owner, repo, sha, path), { referrerPolicy: "no-referrer" });
    if (res.status === 429) { rawStopped = true; return; }
    if (!res.ok) { failed.add(path); skipped.push({ path, reason: `could not be fetched (${res.status})` }); return; }
    const text = await res.text();
    if (text.length > LIMITS.maxTextBytes) truncated.push({ path, reason: `only the first ${Math.round(LIMITS.maxTextBytes / 1000)} KB of ${Math.round(text.length / 1000)} KB were read` });
    texts.set(path, text.slice(0, LIMITS.maxTextBytes));
  };
  const batch = async (paths) => {
    let done = 0;
    const queue = [...paths];
    await Promise.all(Array.from({ length: 6 }, async () => { for (let p; (p = queue.shift()); ) { await fetchOne(p); say(`Reading files… ${++done} of ${paths.length}`); } }));
  };
  const wanted = [...plan.fetch];
  await batch(plan.fetch);
  // Files that package.json scripts, main and bin point to (any name: node server, ./bin/www, "main": "lib/index", --require),
  // and files that require() loads under a name Node doesn't know (require("./fonts.dat")): Node runs those as JavaScript.
  // Then the files those name in turn (a pm2 file's apps, a file a target loads): up to LIMITS.maxTargetRounds rounds, in
  // one budget; a file still named after that is listed as not read.
  const tried = new Set(); let budget = LIMITS.githubTargetFiles; // fetched, or listed as skipped
  for (let round = 0; ; round++) {
    const extra = [], named = []; // named: only by a command that isn't node or a shell, fetched if the budget allows, never listed
    const add = (list, t) => { if (sizes.has(t) && !texts.has(t) && !tried.has(t) && !extra.includes(t) && !named.includes(t)) list.push(t); };
    if (!round) for (const [path, text] of texts) if (/(^|\/)package\.json$/.test(path)) for (const t of scriptTargets(text, path.includes("/") ? path.slice(0, path.lastIndexOf("/")) : "")) add(extra, t);
    for (const [t, why] of runTargets([...texts].map(([path, text]) => ({ path, text })), sizes.keys())) add(why === "package.json names" ? named : extra, t);
    if (round === LIMITS.maxTargetRounds) { for (const t of extra) skipped.push({ path: t, reason: `more than ${LIMITS.maxTargetRounds} steps from package.json, not read` }); break; }
    const targets = [];
    for (const t of named) if (extra.length + targets.length < budget && sizes.get(t) <= LIMITS.githubFileBytes) targets.push(t);
    for (const t of extra) {
      tried.add(t);
      if (sizes.get(t) > LIMITS.githubFileBytes) skipped.push({ path: t, reason: `too large to read (${Math.round(sizes.get(t) / 1000)} KB, limit ${Math.round(LIMITS.githubFileBytes / 1000)} KB)` });
      else if (targets.length >= budget) skipped.push({ path: t, reason: `file budget reached (${LIMITS.githubTargetFiles} script targets)` });
      else targets.push(t);
    }
    if (!targets.length) break;
    for (const t of targets) tried.add(t);
    budget -= targets.length; wanted.push(...targets); await batch(targets);
  }
  // Committed node_modules that the project loads, up to three levels.
  const allPaths = entries.map((e) => e.path); const vendorRead = new Set();
  let round = [...texts].map(([path, text]) => ({ path, text }));
  for (let depth = 0; round.length && vendorRead.size < LIMITS.githubVendorFiles; depth++) {
    if (depth === 3) { for (const p of vendorCandidates(round, allPaths, new Set([...texts.keys(), ...vendorRead]))) skipped.push({ path: p, reason: "committed node_modules code the project loads more than 3 levels deep, not read" }); break; }
    const cands = vendorCandidates(round, allPaths, new Set([...texts.keys(), ...vendorRead]), LIMITS.githubVendorFiles - vendorRead.size)
      .filter((p) => (sizes.get(p) || 0) <= LIMITS.githubFileBytes);
    if (!cands.length) break;
    cands.forEach((p) => vendorRead.add(p)); wanted.push(...cands);
    await batch(cands);
    round = cands.filter((p) => texts.has(p)).map((path) => ({ path, text: texts.get(path) }));
  }
  if (rawStopped) {
    for (const p of wanted) if (!texts.has(p) && !failed.has(p)) skipped.push({ path: p, reason: "raw.githubusercontent.com rate limit reached before this file was read" });
    skipped.push({ path: "(remaining files)", count: 0, reason: "raw.githubusercontent.com rate limit reached; scan is incomplete" }); // counted under "(the other files)"
  }
  const files = [...texts].map(([path, text]) => ({ path, text, size: text.length, ...(vendorRead.has(path) ? { vendor: true } : {}), ...(plan.gitmeta.has(path) ? { gitmeta: true } : {}) }));
  const runs = runTargets(files, sizes.keys()); // read as scripts, as the shared reader does
  for (const g of runs.gaps) skipped.push({ path: g.path, reason: `its scripts were not read in full: ${g.reason}` });
  for (const f of files) if (runs.has(f.path) && runs.get(f.path) !== "package.json names" && !["script", "config", "shell"].includes(classify(f.path))) f.runs = runs.get(f.path);
  for (const b of plan.binaries) if (!texts.has(b.path)) files.push({ path: b.path, size: b.size });
  for (const o of plan.oversized) files.push({ path: o.path, size: o.size, oversized: true });
  for (const p of plan.symlinks) { files.push({ path: p, symlink: "", ...(plan.gitmeta.has(p) ? { gitmeta: true } : {}) }); skipped.push({ path: p, reason: "symbolic link; its target was not followed" }); }
  for (const { dir, count } of plan.vendorDirs) {
    const n = [...texts.keys()].filter((p) => p.startsWith(dir + "/")).length;
    files.push({ path: dir, vendorDir: { count, read: n, committed: true } });
    if (count - n > 0) skipped.push({ path: dir, reason: `committed node_modules: ${count - n} of ${count} files not read (only code the project loads is read: up to ${LIMITS.githubVendorFiles} files, 6 a package, 3 levels deep)` });
  }
  // Every other file in the tree: the page reads a sample, so the scan is Incomplete and says how much was left.
  const rest = unsampled(entries.map((e) => e.path), texts, new Set([...skipped.map((s) => s.path), ...plan.symlinks]));
  if (rest) skipped.push(rest);
  const findings = scanFiles(files);
  const cov = withRuleFailures(coverageOf({ read: texts.size, total: plan.total, skipped, truncated, mode: "github" }), findings);
  const sub = subpath ? ` Your link points at the folder ${clean(subpath)}. Scanning one folder is not supported, so the whole repository was scanned.` : "";
  say(`Done. ${left !== null && left !== undefined ? left + " GitHub requests left this hour. " : ""}Nothing was uploaded; only the repository address went to GitHub.`);
  show(findings, cov, `Scanned ${clean(owner)}/${clean(repo)} at ${clean(ref)} (commit ${sha.slice(0, 7)}). Read ${cov.read} of ${cov.total} files (setup, config and entry files).${sub}`);
}

// ---- Local folder path: the same reader the command line uses, fed from the browser's file list.
async function scanFolder(list) {
  const all = Array.from(list);
  if (!all.length) return;
  let n = 0;
  const relOf = (f) => { const parts = (f.webkitRelativePath || f.name).split("/"); parts.shift(); return parts.join("/") || f.name; };
  const entries = all.map((f) => ({
    path: relOf(f), type: "file", size: f.size,
    head: async (k) => { say(`Reading files… ${++n} of ${all.length}`); return new Uint8Array(await f.slice(0, k).arrayBuffer()); },
    text: () => f.text(),
  }));
  const got = await collect(entries, { mode: "folder", committed: false });
  const findings = scanFiles(got.files);
  say("Done. Everything was read on this device. Nothing was uploaded.");
  show(findings, withRuleFailures(got.coverage, findings), `Read ${got.read} of ${got.total} files in the folder you chose${got.byHead ? ` (${got.byHead} only by their first bytes)` : ""}.`);
}

async function guarded(job, button) {
  if (button) button.disabled = true;
  // Never leave an earlier result (a clean one, say) on screen while a new scan runs or after it fails.
  $("results").hidden = true; $("verdict").replaceChildren(); $("findings").replaceChildren(); $("skipped").replaceChildren(); delete $("verdict").dataset.level;
  try { await job(); }
  catch (e) { say(e instanceof Stop ? e.message : "The scan failed: " + (e && e.message ? e.message : "unknown error") + ". If this was the GitHub path, check your connection or use the folder option."); }
  finally { if (button) button.disabled = false; }
}

$("gh-form").addEventListener("submit", (e) => { e.preventDefault(); guarded(() => scanGithub($("gh-url").value), $("gh-go")); });
$("folder").addEventListener("change", (e) => guarded(() => scanFolder(e.target.files)));

for (const n of document.querySelectorAll("[data-limit]")) if (n.dataset.limit in limitText) n.textContent = String(limitText[n.dataset.limit]);
const rules = $("rules");
for (const r of RULES) rules.append(el("li", {}, el("strong", { text: r.title + ". " }), el("span", { text: r.why })));
const src = $("source-list");
for (const s of SOURCES) src.append(el("li", {}, link(s)));
