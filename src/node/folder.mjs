// Reads a folder on disk as data. Never follows links, never opens anything but regular files, never runs anything.
import { closeSync, constants, fstatSync, lstatSync, openSync, readSync, readdirSync, readlinkSync } from "node:fs";
import { join } from "node:path";
import { LIMITS } from "../rules.mjs";
import { collect } from "../collect.mjs";

// O_NOFOLLOW refuses a file swapped for a link after the directory was listed; O_NONBLOCK keeps a FIFO from hanging the scan.
const FLAGS = constants.O_RDONLY | (constants.O_NOFOLLOW || 0) | (constants.O_NONBLOCK || 0);
export function readCapped(full, max) {
  const fd = openSync(full, FLAGS);
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) throw new Error("not a regular file");
    const buf = Buffer.alloc(Math.min(max, st.size));
    let n = 0;
    while (n < buf.length) { const r = readSync(fd, buf, n, buf.length - n, n); if (!r) break; n += r; }
    return buf.subarray(0, n);
  } finally { closeSync(fd); }
}

// A file found by the walk. Methods on a class rather than closures per file: a large folder is listed before it is read.
class FileEntry {
  constructor(path, full, size) { this.path = path; this.full = full; this.size = size; }
  get type() { return "file"; }
  head(n) { return readCapped(this.full, n); }
  text() { return readCapped(this.full, LIMITS.maxTextBytes).toString("utf8"); }
}

// Depth-first walk with an explicit stack. Yields collect() entries, .git folders included (collect reads only their
// config and hooks).
export function* walkFolder(root) {
  const stack = [""];
  while (stack.length) {
    const rel = stack.pop();
    let list;
    try { list = readdirSync(rel ? join(root, ...rel.split("/")) : root, { withFileTypes: true }); }
    catch { yield { path: rel || ".", type: "unreadable", reason: "folder could not be listed" }; continue; }
    list.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0)); // stable output: files in name order
    const dirs = [];
    for (const d of list) {
      const path = rel ? `${rel}/${d.name}` : d.name; const full = join(root, ...path.split("/"));
      if (d.isDirectory()) { dirs.push(path); continue; }
      if (d.isSymbolicLink()) { let target = ""; try { target = readlinkSync(full); } catch { /* unreadable link */ } yield { path, type: "symlink", target }; continue; }
      if (!d.isFile()) { yield { path, type: "unreadable", reason: "not a regular file (device, pipe or socket), not read" }; continue; }
      let size = 0; try { size = lstatSync(full).size; } catch { /* reported when read */ }
      yield new FileEntry(path, full, size);
    }
    for (let i = dirs.length - 1; i >= 0; i--) stack.push(dirs[i]);
  }
}

// { files, skipped, truncated, total, read, coverage } for scanFiles() and verdict().
export function readFolder(root, { maxFiles = LIMITS.maxFolderFiles, exclude = [] } = {}) {
  return collect(walkFolder(root), { mode: "folder", committed: false, maxFiles, exclude });
}
