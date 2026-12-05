// Shared reader: turns a list of entries (a folder walk, an archive, or the files a browser page was given) into the
// scanner's input, plus an honest account of what was and was not read. No I/O of its own; safe to load in a browser.
import { LIMITS, coverageOf, disguisedAsset, isGitDir, isTextPath, isVendor, nodeModulesDirs, scriptsPointInto, vendorCandidates } from "./rules.mjs";

const kb = (n) => Math.round(n / 1000);
const under = (p, prefix) => p === prefix || p.startsWith(prefix + "/");

/**
 * entries: iterable or async iterable of
 *   { path, type: "file", size, head(n) -> bytes, text() -> string }   a regular file (head and text may be async)
 *   { path, type: "symlink" | "hardlink", target }                       a link: reported, never followed
 *   { path, type: "unsafe", raw }                                        an archive entry whose name is absolute or climbs out
 *   { path, type: "unreadable", size?, reason }                          listed but cannot be read (encrypted, device, ...)
 * opts: { mode: "folder" | "archive", committed: true when node_modules came with the repo (archive), maxFiles, exclude: [prefix] }
 * Returns { files, skipped, truncated, total, read, coverage } where files is what scanFiles() takes.
 */
export async function collect(entries, { mode = "folder", committed = mode !== "folder", maxFiles = LIMITS.maxFolderFiles, exclude = [] } = {}) {
  const files = [], skipped = [], truncated = [], vendor = new Map(), excluded = new Map();
  const prefixes = exclude.map((x) => String(x).replace(/^\.\//, "").replace(/\/+$/, "")).filter(Boolean);
  let total = 0, read = 0, overflow = false, vendorCapped = false;
  for await (const e of entries) {
    const p = e.path;
    if (isGitDir(p)) continue; // git's own data: never read, not counted
    const ex = prefixes.find((x) => under(p, x));
    if (ex !== undefined) { excluded.set(ex, (excluded.get(ex) || 0) + 1); continue; }
    if (e.type === "file" && isVendor(p)) {  // counted apart: node_modules never crowds out project files
      if (vendor.size >= LIMITS.maxVendorListed) { vendorCapped = true; continue; }
      vendor.set(p, e); continue;
    }
    if (total >= maxFiles) { overflow = true; break; }
    total++;
    if (e.type === "symlink" || e.type === "hardlink") {
      files.push({ path: p, symlink: e.target || "" });
      skipped.push({ path: p, reason: e.type === "hardlink" ? "hard link, not followed" : "symbolic link, not followed" }); continue;
    }
    if (e.type === "unsafe") { files.push({ path: p, unsafe: e.raw }); skipped.push({ path: p, reason: "unsafe path in archive, not read" }); continue; }
    if (e.type === "unreadable") { files.push({ path: p, size: e.size }); skipped.push({ path: p, reason: e.reason }); continue; }
    let head;
    try { head = Array.from(await e.head(LIMITS.headBytes)); } catch { skipped.push({ path: p, reason: "could not be read" }); continue; }
    const disguised = disguisedAsset(p, head);
    if (!isTextPath(p) && !disguised) { files.push({ path: p, size: e.size, head }); read++; continue; }
    if (e.size > LIMITS.maxTextBytes) {
      skipped.push({ path: p, reason: `too large to read (${kb(e.size)} KB, limit ${kb(LIMITS.maxTextBytes)} KB)` });
      files.push({ path: p, size: e.size, head, ...(disguised ? { disguised } : {}) }); continue;
    }
    let text;
    try { text = await e.text(); } catch { skipped.push({ path: p, reason: "could not be read" }); files.push({ path: p, size: e.size, head }); continue; }
    files.push({ path: p, size: e.size, head, text, ...(disguised ? { disguised } : {}) }); read++;
  }
  for (const [x, n] of excluded) skipped.push({ path: x, reason: `excluded (${n} file${n === 1 ? "" : "s"})` });
  if (vendorCapped) skipped.push({ path: "(node_modules)", reason: `more than ${LIMITS.maxVendorListed} files listed; the rest were not counted` });
  if (overflow) skipped.push({ path: "(rest of the files)", reason: `more than ${maxFiles} files; the rest were not read` });
  // node_modules: read only what the project's own files load, up to three levels, and report each directory.
  const vendorPaths = [...vendor.keys()]; const have = new Set();
  let round = files.filter((f) => f.text !== undefined);
  for (let depth = 0; depth < 3 && round.length; depth++) {
    const next = [];
    for (const p of vendorCandidates(round, vendorPaths, have)) {
      have.add(p); const e = vendor.get(p);
      if (e.size > LIMITS.maxTextBytes) { skipped.push({ path: p, reason: "too large to read" }); continue; }
      try { const f = { path: p, vendor: true, size: e.size, text: await e.text() }; files.push(f); next.push(f); read++; }
      catch { skipped.push({ path: p, reason: "could not be read" }); }
    }
    round = next;
  }
  for (const { dir, count } of nodeModulesDirs(vendorPaths)) {
    const n = [...have].filter((p) => p.startsWith(dir + "/")).length;
    files.push({ path: dir, vendorDir: { count, read: n, committed, scripted: scriptsPointInto(files, dir) } });
    if (count - n > 0) skipped.push({ path: dir, reason: `node_modules: ${count - n} of ${count} files not read` });
  }
  total += vendor.size + [...excluded.values()].reduce((a, b) => a + b, 0);
  return { files, skipped, truncated, total, read, coverage: coverageOf({ read, total, skipped, truncated, mode }) };
}
