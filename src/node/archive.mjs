// Reads .tar, .tar.gz/.tgz and .zip archives in memory. Nothing is ever written to disk or run, so an entry named
// ../../.bashrc cannot land anywhere: it is reported (archive-path-escape) and not read. Sizes are capped before
// anything is decompressed, so a small archive cannot unpack into gigabytes (a "zip bomb").
import { constants as Z, gunzipSync, inflateRawSync } from "node:zlib";
import { LIMITS, clean } from "../rules.mjs";

export class ArchiveError extends Error {}
const utf8 = (b) => Buffer.from(b).toString("utf8");
// Zip names without the UTF-8 flag are in the DOS code page 437, as the zip format specifies (é is byte 0x82).
const CP437 = "ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜ¢£¥₧ƒáíóúñÑªº¿⌐¬½¼¡«»░▒▓│┤╡╢╖╕╣║╗╝╜╛┐└┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀αßΓπΣσµτΦΘΩδ∞φε∩≡±≥≤⌠⌡÷≈°∙·√ⁿ²■\u00a0";
const cp437 = (b) => { let s = ""; for (const c of b) s += c < 128 ? String.fromCharCode(c) : CP437[c - 128]; return s; };
const zipName = (bytes, flags) => (flags & 0x800 ? utf8(bytes) : cp437(bytes));
const nonAscii = (s) => /[^\x00-\x7f]/.test(s);
// The ASCII characters of a name. In a name not marked UTF-8, an ASCII character right after a non-ASCII byte is left out
// as well: in Shift-JIS, GBK or Big5 it is the second half of one character (表 is 0x95 0x5C).
const asciiOf = (s, legacy) => {
  let out = "";
  for (let i = 0; i < s.length; i++) { const c = s.charCodeAt(i); if (c < 128 && !(legacy && i && s.charCodeAt(i - 1) >= 128 && c >= 0x40 && c <= 0x7e)) out += s[i]; }
  return out;
};
const cstr = (b, at, len) => { const s = b.subarray(at, at + len); const z = s.indexOf(0); return utf8(z < 0 ? s : s.subarray(0, z)); };

// Archive member names are untrusted. Returns { path } for a safe relative path, { unsafe } for one that is absolute,
// climbs out with .. or is absurdly long, or { skip } for an empty name. Backslashes count as separators (Windows tools
// treat them so).
export function safeName(raw) {
  const s = String(raw).replace(/\\/g, "/");
  if (s.length > LIMITS.maxNameLength) return { unsafe: `${s.slice(0, 200)}… (a name of ${s.length} characters)` };
  if (s.includes("\0")) return { unsafe: s };
  if (s.startsWith("/") || /^[A-Za-z]:/.test(s)) return { unsafe: s };
  const parts = s.split("/").filter((p) => p !== "" && p !== ".");
  if (parts.includes("..")) return { unsafe: s };
  return parts.length ? { path: parts.join("/") } : { skip: true };
}

// Most archives put everything under one folder (repo-sha/ from GitHub, package/ from npm pack). Strip it.
function stripRoot(list) {
  const out = list.filter((e) => !e.dir), named = out.filter((e) => e.type !== "unsafe");
  if (!named.length || !named.every((e) => e.path.includes("/"))) return out;
  const root = named[0].path.split("/")[0];
  if (!named.every((e) => e.path.startsWith(root + "/"))) return out;
  for (const e of named) e.path = e.path.slice(root.length + 1);
  return out;
}

function unpackedTotal(limits) {
  let used = 0;
  return (n) => { used += n; if (used > limits.maxUnpackedBytes) throw new ArchiveError(`the archive unpacks to more than ${Math.round(limits.maxUnpackedBytes / 1e6)} MB; unpack it in a disposable VM and scan the folder instead`); };
}

// ---- tar (ustar, pax and GNU long names)
function tarSize(h) {
  if (h[124] & 0x80) { let n = 0; for (let i = 125; i < 136; i++) n = n * 256 + h[i]; return n; } // base-256
  const s = cstr(h, 124, 12).trim(); return s ? parseInt(s, 8) : 0;
}
function paxRecords(data) {
  const out = {}; let at = 0;
  while (at < data.length) {
    const sp = data.indexOf(0x20, at); if (sp < 0) break;
    const len = parseInt(utf8(data.subarray(at, sp)), 10);
    if (!(len > 0) || at + len > data.length) break;
    const rec = utf8(data.subarray(sp + 1, at + len - 1)); const eq = rec.indexOf("=");
    if (eq > 0) out[rec.slice(0, eq)] = rec.slice(eq + 1);
    at += len;
  }
  return out;
}
export function tarEntries(buf, limits = LIMITS) {
  const list = []; let at = 0, pax = {}, longName = null, longLink = null, commit = null;
  while (at + 512 <= buf.length) {
    const h = buf.subarray(at, at + 512);
    if (h.every((b) => b === 0)) break;
    let sum = 0; for (let i = 0; i < 512; i++) sum += i >= 148 && i < 156 ? 32 : h[i];
    if (sum !== parseInt(cstr(h, 148, 8).trim(), 8)) throw new ArchiveError("this is not a tar archive, or it is damaged (header checksum)");
    const type = String.fromCharCode(h[156] || 48);
    const size = pax.size !== undefined ? Number(pax.size) : tarSize(h);
    const start = at + 512, end = start + size;
    if (!Number.isSafeInteger(size) || size < 0 || end > buf.length) throw new ArchiveError("the tar archive is cut short or damaged");
    at = start + Math.ceil(size / 512) * 512;
    const data = buf.subarray(start, end);
    if (type === "x") { pax = paxRecords(data); continue; }
    if (type === "g") { const g = paxRecords(data); if (/^[0-9a-f]{40}$/.test(g.comment || "")) commit = g.comment; continue; }
    if (type === "L") { longName = cstr(data, 0, data.length); continue; }
    if (type === "K") { longLink = cstr(data, 0, data.length); continue; }
    const ustar = cstr(h, 257, 6) === "ustar";
    const prefix = ustar && h[263] === 0x30 ? cstr(h, 345, 155) : ""; // POSIX ustar only; GNU uses those bytes for times
    const raw = pax.path ?? longName ?? (prefix ? prefix + "/" : "") + cstr(h, 0, 100);
    const target = pax.linkpath ?? longLink ?? cstr(h, 157, 100);
    pax = {}; longName = null; longLink = null;
    if (list.length >= limits.maxArchiveEntries) throw new ArchiveError(`the archive has more than ${limits.maxArchiveEntries} entries`);
    if (type === "5") { list.push({ dir: true, ...safeName(raw), raw }); continue; }
    const name = safeName(raw);
    if (name.skip) continue;
    if (name.unsafe !== undefined) { list.push({ path: name.unsafe, type: "unsafe", raw: name.unsafe }); continue; }
    if (type === "2") list.push({ path: name.path, type: "symlink", target });
    else if (type === "1") list.push({ path: name.path, type: "hardlink", target });
    else if (type === "0" || type === "7" || type === "\0") list.push({ path: name.path, type: "file", size, head: (n) => data.subarray(0, n), text: () => utf8(data) });
    else list.push({ path: name.path, type: "unreadable", size, reason: "device, pipe or other special entry, not read" });
  }
  return { entries: stripRoot(list), commit };
}

// ---- zip (stored and deflate; zip64 sizes)
const u16 = (b, i) => b.readUInt16LE(i), u32 = (b, i) => b.readUInt32LE(i);
const u64 = (b, i) => Number(b.readBigUInt64LE(i));
export function zipEntries(buf, limits = LIMITS) {
  let eocd = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 65557); i--) if (u32(buf, i) === 0x06054b50) { eocd = i; break; }
  if (eocd < 0) throw new ArchiveError("this is not a zip archive, or it is damaged (no central directory)");
  let count = u16(buf, eocd + 10), cdAt = u32(buf, eocd + 16);
  if ((count === 0xffff || cdAt === 0xffffffff) && eocd >= 20 && u32(buf, eocd - 20) === 0x07064b50) {
    const z = u64(buf, eocd - 12);
    if (z + 56 > buf.length || u32(buf, z) !== 0x06064b50) throw new ArchiveError("damaged zip64 directory");
    count = u64(buf, z + 32); cdAt = u64(buf, z + 48);
  }
  if (count > limits.maxArchiveEntries) throw new ArchiveError(`the archive has more than ${limits.maxArchiveEntries} entries`);
  const charge = unpackedTotal(limits);
  const list = []; let at = cdAt;
  for (let n = 0; n < count; n++) {
    if (at + 46 > buf.length || u32(buf, at) !== 0x02014b50) throw new ArchiveError("the zip directory is damaged");
    const made = u16(buf, at + 4) >> 8, flags = u16(buf, at + 8), method = u16(buf, at + 10);
    let csize = u32(buf, at + 20), usize = u32(buf, at + 24), local = u32(buf, at + 42);
    const nlen = u16(buf, at + 28), xlen = u16(buf, at + 30), clen = u16(buf, at + 32), attr = u32(buf, at + 38);
    const nameBuf = buf.subarray(at + 46, at + 46 + nlen);
    const raw = zipName(nameBuf, flags);
    const unicodeNames = []; // Info-ZIP Unicode Path fields (0x7075): some unzippers use this name instead
    const extras = (from, to, central) => {
      for (let x = from; x + 4 <= to; ) {
        const id = u16(buf, x), len = u16(buf, x + 2); let p = x + 4;
        if (id === 1 && central) { if (usize === 0xffffffff) { usize = u64(buf, p); p += 8; } if (csize === 0xffffffff) { csize = u64(buf, p); p += 8; } if (local === 0xffffffff) local = u64(buf, p); } // zip64
        if (id === 0x7075 && len > 5 && x + 4 + len <= to) unicodeNames.push(utf8(buf.subarray(x + 9, x + 4 + len)));
        x += 4 + len;
      }
    };
    extras(at + 46 + nlen, Math.min(buf.length, at + 46 + nlen + xlen), true);
    const unicodeName = unicodeNames[0];
    at += 46 + nlen + xlen + clen;
    if (raw.endsWith("/")) continue;
    const name = safeName(raw);
    if (name.skip) continue;
    if (name.unsafe !== undefined) { list.push({ path: name.unsafe, type: "unsafe", raw: name.unsafe }); continue; }
    if (local + 30 > buf.length || u32(buf, local) !== 0x04034b50) { list.push({ path: name.path, type: "unreadable", size: usize, reason: "damaged entry, not read" }); continue; }
    // Streaming unzippers use the name in the entry's own (local) header, others the directory's, and Info-ZIP's unzip
    // the Unicode Path field when the directory's name is not marked UTF-8. The file is scanned under that last name.
    // Every name must agree with it, apart from how accented or CJK characters were encoded: their ASCII characters must
    // match, and a name that is all ASCII must match exactly.
    const lnlen = u16(buf, local + 26), lxlen = u16(buf, local + 28), lflags = u16(buf, local + 6);
    const localName = buf.subarray(local + 30, Math.min(buf.length, local + 30 + lnlen));
    extras(local + 30 + lnlen, Math.min(buf.length, local + 30 + lnlen + lxlen), false);
    const legacy = !(flags & 0x800), used = legacy && unicodeName !== undefined ? unicodeName : raw, pick = safeName(used);
    const key = asciiOf(used, used === raw && legacy);
    const names = [[raw, legacy], ...(localName.equals(nameBuf) ? [] : [[zipName(localName, lflags), !(lflags & 0x800)]]), ...unicodeNames.map((u) => [u, false])];
    // Both names are also compared without any ASCII character that follows a non-ASCII one, for code pages such as CP850
    // and Shift-JIS whose letters after an accented or CJK character are lost on one side only (Configuração, 説明書v2).
    const odd = names.find(([o, l]) => o !== used && (!nonAscii(o) || !nonAscii(used) || (asciiOf(o, l) !== key && asciiOf(o, true) !== asciiOf(used, true))));
    if (pick.path === undefined || odd) {
      const [a, b] = pick.path === undefined ? [raw, used] : [used, odd[0]];
      list.push({ path: name.path, type: "unsafe", raw: `${a.slice(0, 200)} (also named ${b.slice(0, 200)})` }); continue;
    }
    const path = pick.path;
    const dataAt = local + 30 + lnlen + lxlen;
    const data = buf.subarray(dataAt, Math.min(buf.length, dataAt + csize));
    if (flags & 1) { list.push({ path, type: "unreadable", size: usize, reason: "encrypted, not read" }); continue; }
    if (method !== 0 && method !== 8) { list.push({ path, type: "unreadable", size: usize, reason: `compression method ${method} is not supported, not read` }); continue; }
    const body = () => {
      if (usize > limits.maxTextBytes) throw new ArchiveError("too large");
      charge(usize);
      const out = method === 0 ? data : inflateRawSync(data, { maxOutputLength: Math.max(1, usize) });
      if (out.length !== usize) throw new ArchiveError("size does not match the directory");
      return out;
    };
    const isLink = made === 3 && ((attr >>> 16) & 0o170000) === 0o120000;
    if (isLink) { let target = ""; try { target = utf8(body()).slice(0, 1024); } catch { /* unreadable target */ } list.push({ path, type: "symlink", target }); continue; }
    list.push({
      path, type: "file", size: usize,
      // The first bytes only: inflate at most 1 KB of input, which cannot expand past ~1 MB.
      head: (n) => method === 0 ? data.subarray(0, n) : inflateRawSync(data.subarray(0, 1024), { finishFlush: Z.Z_SYNC_FLUSH, maxOutputLength: 2_000_000 }).subarray(0, n),
      text: () => utf8(body()),
    });
  }
  return { entries: stripRoot(list), commit: null };
}

// buffer: the archive bytes (.tar, .tar.gz or .zip, recognised by content). Returns { entries, commit, format }.
export function archiveEntries(buffer, limits = LIMITS) {
  let buf = Buffer.isBuffer(buffer) ? buffer : Buffer.from(buffer);
  if (buf[0] === 0x50 && buf[1] === 0x4b) return { ...zipEntries(buf, limits), format: "zip" };
  let format = "tar";
  if (buf[0] === 0x1f && buf[1] === 0x8b) {
    try { buf = gunzipSync(buf, { maxOutputLength: limits.maxUnpackedBytes }); }
    catch (e) { throw new ArchiveError(e && e.code === "ERR_BUFFER_TOO_LARGE" ? `the archive unpacks to more than ${Math.round(limits.maxUnpackedBytes / 1e6)} MB; unpack it in a disposable VM and scan the folder instead` : "the gzip data is damaged"); }
    format = "tar.gz";
  }
  if (buf.length < 512) throw new ArchiveError("not a .zip, .tar or .tar.gz archive");
  if (cstr(buf, 257, 5) !== "ustar") { // an old tar without the magic word: only the header checksum can tell
    try { return { ...tarEntries(buf, limits), format }; } catch { throw new ArchiveError("not a .zip, .tar or .tar.gz archive"); }
  }
  return { ...tarEntries(buf, limits), format };
}
export const describeArchiveError = (e) => clean(e instanceof ArchiveError ? e.message : `could not read the archive (${e && e.message ? e.message : e})`);
