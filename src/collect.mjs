// Shared reader: turns a list of entries (a folder walk, an archive, or the files a browser page was given) into the
// scanner's input, plus an honest account of what was and was not read. No I/O of its own; safe to load in a browser.
import { LIMITS, classify, coverageOf, disguisedAsset, gitFolders, inGitFolder, inGitFolderDir, isArchivePath, isGitControl, isGitDir, isSetupPath, isTextPath, isVendor, nodeModulesDirs, runTargets, scriptedVendorDirs, textHead, vendorCandidates } from "./rules.mjs";

const kb = (n) => Math.round(n / 1000);
const plural = (n, w) => `${n} ${w}${n === 1 ? "" : "s"}`;
const under = (p, prefix) => p === prefix || p.startsWith(prefix + "/");
// Why a file is read as a script: package.json runs it, a setting file runs it ("run <path>"), or require() loads it.
const whyText = (why) => why.startsWith("package.json") ? "package.json runs it" : why.startsWith("run ") ? `${why.slice(4)} runs it` : `${why.slice(8)} loads it with require()`;
const gitRoot = (p) => { const parts = p.split("/"); return parts.slice(0, parts.findIndex((x) => x.toLowerCase() === ".git") + 1).join("/"); };

/**
 * entries: iterable or async iterable of
 *   { path, type: "file", size, head(n) -> bytes, text() -> string }   a regular file (head and text may be async)
 *   { path, type: "symlink" | "hardlink", target }                       a link: reported, never followed
 *   { path, type: "unsafe", raw }                                        an archive entry whose name is unsafe
 *   { path, type: "unreadable", size?, reason }                          listed but cannot be read (encrypted, device, ...)
 * opts: { mode: "folder" | "archive", committed: true when node_modules came with the repo (archive), maxFiles, exclude: [prefix] }
 * Every entry is counted (up to LIMITS.maxListed), so the total is the real one; --exclude'd files are left out of it. Setup files (package.json, .vscode,
 * git config and hooks, ...) are read first and do not count against maxFiles. Inside a .git folder only config files and
 * hooks are read, and links are reported; the object store is listed as not read. A git folder committed under another name (gitFolders) has its
 * config and hooks read first as well.
 * Files that Node runs although their names do not say so (a #! node line, node <path> in a package.json script, main,
 * bin, or a require of a name Node does not know) are read as scripts. Every other file is checked by its first bytes only.
 * Returns { files, skipped, truncated, total, read, byHead, coverage } where files is what scanFiles() takes.
 */
export async function collect(entries, { mode = "folder", committed = mode !== "folder", maxFiles = LIMITS.maxFolderFiles, exclude = [] } = {}) {
  const files = [], skipped = [], truncated = [], vendor = new Map(), excluded = new Map(), gitData = new Map(), project = [];
  const prefixes = exclude.map((x) => String(x).replace(/^\.\//, "").replace(/\/+$/, "")).filter(Boolean);
  let total = 0, listed = 0, read = 0, vendorUnlisted = 0, listCut = false; // total: every file listed but the excluded
  // Pass 1: list every entry. Nothing is read yet.
  for await (const e of entries) {
    const p = e.path;
    if (isGitDir(p) && !isGitControl(p) && e.type !== "symlink" && e.type !== "hardlink") { const r = gitRoot(p); gitData.set(r, (gitData.get(r) || 0) + 1); continue; } // git's object store
    if (listed >= LIMITS.maxListed) { listCut = true; break; }
    listed++;
    const ex = prefixes.find((x) => under(p, x));
    if (ex !== undefined) { excluded.set(ex, (excluded.get(ex) || 0) + 1); continue; }
    total++;
    if (e.type === "file" && isVendor(p)) { // apart: node_modules never crowds out project files
      if (vendor.size < LIMITS.maxVendorListed) vendor.set(p, e); else vendorUnlisted++;
      continue;
    }
    project.push({ e, setup: isSetupPath(p) });
  }
  const gitDirs = gitFolders(project.map((x) => x.e.path));
  // A link in a git folder (.git or one stored under another name) is followed by git: list it first, as a setup file.
  const isLink = (e) => e.type === "symlink" || e.type === "hardlink";
  for (const x of project) if (inGitFolder(x.e.path, gitDirs) || (isLink(x.e) && (isGitDir(x.e.path) || inGitFolderDir(x.e.path, gitDirs)))) { x.setup = true; x.gitmeta = true; }
  // Pass 2: read setup files first, then the rest up to maxFiles and the total text budget.
  project.sort((a, b) => b.setup - a.setup); // stable: name order within each group
  let counted = 0, overCap = 0, overBudget = 0, textBytes = 0, byHead = 0;
  const headOnly = new Map(); // path -> { e, head, k }: files checked by their first bytes only, until something runs them
  for (const { e, setup, gitmeta } of project) {
    const p = e.path;
    if (!setup && counted >= maxFiles) { overCap++; continue; }
    counted++;
    if (e.type === "symlink" || e.type === "hardlink") {
      files.push({ path: p, symlink: e.target || "", ...(e.type === "hardlink" ? { hardlink: true } : {}), ...(gitmeta ? { gitmeta } : {}) });
      skipped.push({ path: p, reason: `${e.type === "hardlink" ? "hard" : "symbolic"} link, not followed`, deliberate: true, inTotal: true }); continue;
    }
    if (e.type === "unsafe") { files.push({ path: p, unsafe: e.raw }); skipped.push({ path: p, reason: "unsafe name in archive, not read", deliberate: true, inTotal: true }); continue; }
    if (e.type === "unreadable") { files.push({ path: p, size: e.size }); skipped.push({ path: p, reason: e.reason }); continue; }
    let head;
    try { head = Array.from(await e.head(LIMITS.headBytes)); } catch { skipped.push({ path: p, reason: "could not be read" }); continue; }
    const disguised = disguisedAsset(p, head);
    // A file without a code extension that starts with #!/usr/bin/env node (express-generator's bin/www) is a program.
    let line = head; // a #! line longer than the first bytes: read on to 256 bytes, as far as Linux reads it
    if (line[0] === 35 && line[1] === 33 && line.length >= LIMITS.headBytes && !line.includes(10)) try { line = Array.from(await e.head(256)); } catch {}
    const shebang = !isTextPath(p) && !disguised && /^#![^\n]*?\b(?:node|nodejs|bun|deno|tsx|ts-node)\b/.test(String.fromCharCode(...line));
    const mark = disguised ? { disguised } : gitmeta ? { gitmeta } : shebang ? { runs: "#!" } : {};
    if (isArchivePath(p) && !disguised) { files.push({ path: p, size: e.size, head }); skipped.push({ path: p, reason: "archive inside the repo, not opened" }); continue; }
    if (!isTextPath(p) && !disguised && !gitmeta && !shebang) { headOnly.set(p, { e, head, k: files.length }); files.push({ path: p, size: e.size, head }); read++; byHead++; continue; }
    const big = e.size > LIMITS.maxTextBytes;
    if (big && !setup) {
      skipped.push({ path: p, reason: `too large to read (${kb(e.size)} KB, limit ${kb(LIMITS.maxTextBytes)} KB)` });
      files.push({ path: p, size: e.size, head, ...mark }); continue;
    }
    if (textBytes + Math.min(e.size, LIMITS.maxTextBytes) > LIMITS.maxTotalTextBytes) { overBudget++; files.push({ path: p, size: e.size, head }); continue; }
    let text;
    // An oversized setup file is a finding by itself (npm and VS Code read all of it); its start is still checked.
    try { text = big ? new TextDecoder().decode(await e.head(LIMITS.maxTextBytes)) : await e.text(); }
    catch { skipped.push({ path: p, reason: "could not be read" }); files.push({ path: p, size: e.size, head }); continue; }
    textBytes += text.length;
    if (big) truncated.push({ path: p, reason: `too large to read in full (${kb(e.size)} KB, limit ${kb(LIMITS.maxTextBytes)} KB); only the start was checked` });
    files.push({ path: p, size: e.size, head, text, ...mark, ...(big ? { oversized: true } : {}) }); read++;
  }
  // Files Node runs or loads as code although their names do not say so: read them as scripts. Up to
  // LIMITS.maxTargetRounds rounds, as a file read this way can load another; one still to read after that is listed.
  const gaps = new Map(); // limits the script reader reached: listed as not read
  for (let round = 0; ; round++) {
    const at = new Map(files.map((f, k) => [f.path, k])); let added = 0; const runs = runTargets(files);
    for (const g of runs.gaps) gaps.set(g.path + "\0" + g.reason, g);
    for (const [p, why] of runs) {
      const k = at.get(p); if (k === undefined || isVendor(p)) continue;
      const f = files[k], h = headOnly.get(p);
      const names = why === "package.json names"; // only named by a command that isn't node or a shell: read it if it is text
      if (round === LIMITS.maxTargetRounds) { // past the last round: list each file still to read as a script, and stop
        if (!names && (h || (f.text !== undefined && !f.runs && !/^(?:script|config|shell)$/.test(classify(p))))) {
          skipped.push({ path: p, reason: `${whyText(why)}, but it is more than ${LIMITS.maxTargetRounds} steps from package.json, so it was not read as a script` });
          if (h) { headOnly.delete(p); read--; byHead--; }
        }
        continue;
      }
      if (h) {
        if (names && (h.e.size > LIMITS.maxTextBytes || textBytes + h.e.size > LIMITS.maxTotalTextBytes || !textHead(h.head))) continue;
        // Node runs it: never leave it unread without saying so. Not read means Incomplete (exit 3).
        headOnly.delete(p);
        const why2 = whyText(why);
        const skip = (reason) => { skipped.push({ path: p, reason: `${why2}, but ${reason}` }); read--; byHead--; };
        if (h.e.size > LIMITS.maxTextBytes) { skip(`it is too large to read (${kb(h.e.size)} KB, limit ${kb(LIMITS.maxTextBytes)} KB)`); continue; }
        if (textBytes + h.e.size > LIMITS.maxTotalTextBytes) { skip("the text budget was used up"); continue; }
        if (!textHead(h.head)) { skip("its first bytes are not text, so it was not read"); continue; }
        let text; try { text = await h.e.text(); } catch { skip("it could not be read"); continue; }
        textBytes += text.length; files[k] = { path: p, size: h.e.size, head: h.head, text, ...(names ? {} : { runs: why }) }; byHead--; added++;
      } else if (f.text !== undefined && !f.runs && !names && !["script", "config", "shell"].includes(classify(p))) { f.runs = why; added++; } // notes.txt, .github/x.js, .env.js
    }
    if (!added || round === LIMITS.maxTargetRounds) break;
  }
  for (const g of gaps.values()) skipped.push({ path: g.path, reason: `its scripts were not read in full: ${g.reason}` });
  // node_modules: read only what the project's own files load, up to three levels, and report each directory.
  const vendorPaths = [...vendor.keys()]; const have = new Set();
  let round = files.filter((f) => f.text !== undefined);
  for (let depth = 0; round.length; depth++) {
    if (depth === 3) { for (const p of vendorCandidates(round, vendorPaths, have)) skipped.push({ path: p, reason: "node_modules code the project loads more than 3 levels deep, not read" }); break; }
    const next = [];
    for (const p of vendorCandidates(round, vendorPaths, have)) {
      have.add(p); const e = vendor.get(p);
      if (e.size > LIMITS.maxTextBytes) { skipped.push({ path: p, reason: "too large to read" }); continue; }
      if (textBytes + e.size > LIMITS.maxTotalTextBytes) { overBudget++; continue; }
      try { const f = { path: p, vendor: true, size: e.size, text: await e.text() }; textBytes += f.text.length; files.push(f); next.push(f); read++; }
      catch { skipped.push({ path: p, reason: "could not be read" }); }
    }
    round = next;
  }
  const scripted = scriptedVendorDirs(files);
  for (const { dir, count } of nodeModulesDirs(vendorPaths)) {
    const n = [...have].filter((p) => p.startsWith(dir + "/")).length;
    files.push({ path: dir, vendorDir: { count, read: n, committed, scripted: scripted.has(dir) } });
    if (count - n > 0) skipped.push({ path: dir, count: count - n, reason: `node_modules: ${count - n} of ${count} files not read (only code the project loads is read: up to ${LIMITS.maxVendorFiles} files a level, 6 a package, 3 levels deep)` });
  }
  for (const [x, n] of excluded) skipped.push({ path: x, reason: `excluded (${plural(n, "file")})`, deliberate: true });
  for (const [r, n] of gitData) skipped.push({ path: r, reason: `git's own data (${plural(n, "file")}), not read; its config and hooks were read`, deliberate: true });
  if (vendorUnlisted) skipped.push({ path: "(node_modules)", count: vendorUnlisted, reason: `more than ${LIMITS.maxVendorListed} files; ${vendorUnlisted} more were counted but not listed or read` });
  if (overCap) skipped.push({ path: "(more files)", count: overCap, reason: `more than ${maxFiles} project files: ${plural(overCap, "file")} not read (setup files were read first)` });
  if (overBudget) skipped.push({ path: "(more files)", count: overBudget, reason: `${plural(overBudget, "file")} not read: the ${Math.round(LIMITS.maxTotalTextBytes / 1e6)} MB reading budget was used up` });
  if (listCut) skipped.push({ path: "(rest of the files)", reason: `more than ${LIMITS.maxListed} files; the rest were not counted or read` });
  return { files, skipped, truncated, total, read, byHead, coverage: coverageOf({ read, total, skipped, truncated, mode, byHead }) };
}
