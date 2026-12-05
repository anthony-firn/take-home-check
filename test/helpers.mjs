// Test helpers: temporary folders, the CLI runner, and tiny tar and zip writers so archive fixtures stay readable JSON.
// Nothing here runs fixture content: fixtures are only ever read as data by the scanner.
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { deflateRawSync } from "node:zlib";
import { fileURLToPath } from "node:url";

export const ROOT = fileURLToPath(new URL("../", import.meta.url));
export const fx = (name) => join(ROOT, "test", "fixtures", name);
export const CLI = join(ROOT, "bin", "take-home-check.mjs");
export const run = (args, opts = {}) => spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8", env: { ...process.env, NO_COLOR: "", GITHUB_TOKEN: "", GH_TOKEN: "" }, ...opts });
export const tmp = () => mkdtempSync(join(tmpdir(), "thc-"));
export const put = (root, rel, data) => { const f = join(root, ...rel.split("/")); mkdirSync(join(f, ".."), { recursive: true }); writeFileSync(f, data); };
export async function withTmp(fn) { const d = tmp(); try { return await fn(d); } finally { rmSync(d, { recursive: true, force: true }); } }

// ustar writer. entry: { name, text?, data?, type = "0", linkname?, pax?: {key: value}, gnuLong?: true }
function header(name, size, type, linkname = "") {
  const h = Buffer.alloc(512);
  h.write(name, 0, Math.min(100, Buffer.byteLength(name)), "utf8");
  h.write("0000644\0", 100); h.write("0000000\0", 108); h.write("0000000\0", 116);
  h.write(size.toString(8).padStart(11, "0") + "\0", 124); h.write("00000000000\0", 136);
  h.write("        ", 148); h.write(type, 156); h.write(linkname, 157, Math.min(100, Buffer.byteLength(linkname)));
  h.write("ustar\0", 257); h.write("00", 263);
  let sum = 0; for (const b of h) sum += b;
  h.write(sum.toString(8).padStart(6, "0") + "\0 ", 148);
  return h;
}
const pad = (b) => Buffer.concat([b, Buffer.alloc((512 - (b.length % 512)) % 512)]);
const paxData = (kv) => Buffer.from(Object.entries(kv).map(([k, v]) => {
  const rec = ` ${k}=${v}\n`; let n = Buffer.byteLength(rec) + 1; while (String(n).length + Buffer.byteLength(rec) !== n) n++; return n + rec;
}).join(""));
export function tar(entries) {
  const parts = [];
  for (const e of entries) {
    const data = e.data ?? Buffer.from(e.text ?? "");
    if (e.pax) { const d = paxData(e.pax); parts.push(header("PaxHeader", d.length, e.global ? "g" : "x"), pad(d)); if (e.global) continue; }
    if (e.gnuLong) { const d = Buffer.from(e.name + "\0"); parts.push(header("././@LongLink", d.length, "L"), pad(d)); }
    parts.push(header(e.gnuLong ? "short" : e.name, e.type === "2" || e.type === "1" || e.type === "5" ? 0 : data.length, e.type ?? "0", e.linkname ?? ""));
    if (!(e.type === "2" || e.type === "1" || e.type === "5")) parts.push(pad(data));
  }
  parts.push(Buffer.alloc(1024));
  return Buffer.concat(parts);
}

// zip writer. entry: { name, text?, method = 8, encrypted?, mode? (unix mode, e.g. 0o120777 for a link), declaredSize?,
//   nameBytes? (raw name bytes, written without the UTF-8 flag), unicodePath? (an Info-ZIP 0x7075 field in both headers) }
export function zip(entries) {
  const locals = [], centrals = []; let off = 0;
  for (const e of entries) {
    const name = e.nameBytes ?? Buffer.from(e.name), raw = Buffer.from(e.text ?? ""), method = e.method ?? 8;
    const data = method === 8 ? deflateRawSync(raw) : raw, flags = (e.encrypted ? 1 : 0) | (e.nameBytes ? 0 : 0x800), usize = e.declaredSize ?? raw.length;
    let extra = Buffer.alloc(0);
    if (e.unicodePath !== undefined) { const u = Buffer.from(e.unicodePath); extra = Buffer.alloc(9 + u.length); extra.writeUInt16LE(0x7075, 0); extra.writeUInt16LE(5 + u.length, 2); extra[4] = 1; u.copy(extra, 9); }
    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0); lh.writeUInt16LE(20, 4); lh.writeUInt16LE(flags, 6); lh.writeUInt16LE(method, 8);
    lh.writeUInt32LE(data.length, 18); lh.writeUInt32LE(usize, 22); lh.writeUInt16LE(name.length, 26); lh.writeUInt16LE(extra.length, 28);
    const ch = Buffer.alloc(46);
    ch.writeUInt32LE(0x02014b50, 0); ch.writeUInt16LE((3 << 8) | 20, 4); ch.writeUInt16LE(20, 6); ch.writeUInt16LE(flags, 8); ch.writeUInt16LE(method, 10);
    ch.writeUInt32LE(data.length, 20); ch.writeUInt32LE(usize, 24); ch.writeUInt16LE(name.length, 28); ch.writeUInt16LE(extra.length, 30);
    ch.writeUInt32LE(((e.mode ?? 0o100644) * 65536) >>> 0, 38); ch.writeUInt32LE(off, 42);
    locals.push(lh, name, extra, data); centrals.push(ch, name, extra); off += 30 + name.length + extra.length + data.length;
  }
  const cd = Buffer.concat(centrals), eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0); eocd.writeUInt16LE(entries.length, 8); eocd.writeUInt16LE(entries.length, 10); eocd.writeUInt32LE(cd.length, 12); eocd.writeUInt32LE(off, 16);
  return Buffer.concat([...locals, cd, eocd]);
}
