// take-home-check rules: the scanner core shared by the command line, the GitHub Action and the web page.
// Pure functions, no I/O, no dependencies, safe to load in a browser. Repo content is untrusted text: it is only
// ever matched against patterns, never executed, and every finding carries plain-text, control-free snippets.

export const SOURCES = [
  { id: "ms", title: "Microsoft Defender Experts, Contagious Interview: malware delivered through fake developer job interviews (11 Mar 2026)", url: "https://www.microsoft.com/en-us/security/blog/2026/03/11/contagious-interview-malware-delivered-through-fake-developer-job-interviews/" },
  { id: "trend", title: "Trend Micro Research, Void Dokkaebi uses fake job interview lure to spread malware via code repositories (21 Apr 2026)", url: "https://www.trendmicro.com/en/research/26/d/void-dokkaebi-uses-fake-job-interview-lure-to-spread-malware-via-code-repositories.html" },
  { id: "elastic", title: "Elastic Security Labs, New North Korean campaign uses fake coding interviews to steal developer credentials (18 Jul 2026)", url: "https://www.elastic.co/security-labs/contagious-interview-malware-svg-steganography" },
  { id: "socket", title: "Socket, Inside the GitHub infrastructure powering North Korea's Contagious Interview npm attacks", url: "https://socket.dev/blog/north-korea-contagious-interview-npm-attacks" },
  { id: "ntt", title: "NTT Security Japan, StoatWaffle, malware used by WaterPlum (17 Mar 2026)", url: "https://jp.security.ntt/insights_resources/tech_blog/stoatwaffle_malware_en/" },
  { id: "seal", title: "Security Alliance (SEAL), VS Code tasks abuse by Contagious Interview (DPRK) (13 Jan 2026)", url: "https://radar.securityalliance.org/vs-code-tasks-abuse-by-contagious-interview-dprk/" },
  { id: "osm-font", title: "OpenSourceMalware, DPRK Contagious Interview \"Fake Font\" abuses VS Code tasks (28 Jan 2026)", url: "https://opensourcemalware.com/blog/dprk-contagious-interview-campaign-fake-font-uses-malicious-vs-code-fonts" },
  { id: "eset", title: "ESET Research, DeceptiveDevelopment targets freelance developers (20 Feb 2025)", url: "https://www.welivesecurity.com/en/eset-research/deceptivedevelopment-targets-freelance-developers/" },
  { id: "unit42-2023", title: "Palo Alto Networks Unit 42, Hacking employers and seeking employment: two job-related campaigns bear hallmarks of North Korean threat actors (21 Nov 2023)", url: "https://unit42.paloaltonetworks.com/two-campaigns-by-north-korea-bad-actors-target-job-hunters/" },
  { id: "unit42-2024", title: "Palo Alto Networks Unit 42, Contagious Interview: DPRK threat actors lure tech industry job seekers to install new variants of BeaverTail and InvisibleFerret (9 Oct 2024)", url: "https://unit42.paloaltonetworks.com/north-korean-threat-actors-lure-tech-job-seekers-as-fake-recruiters/" },
  { id: "socket-npm", title: "Socket, North Korean APT Lazarus targets developers with malicious npm package (29 Jan 2025)", url: "https://socket.dev/blog/north-korean-apt-lazarus-targets-developers-with-malicious-npm-package" },
  { id: "nviso", title: "NVISO Labs, Contagious Interview actors now utilize JSON storage services for malware delivery (13 Nov 2025)", url: "https://blog.nviso.eu/2025/11/13/contagious-interview-actors-now-utilize-json-storage-services-for-malware-delivery/" },
  { id: "gtig", title: "Google Threat Intelligence Group, DPRK adopts EtherHiding: nation-state malware hiding on blockchains (16 Oct 2025)", url: "https://cloud.google.com/blog/topics/threat-intelligence/dprk-adopts-etherhiding" },
  { id: "sekoia", title: "Sekoia TDR, From Contagious to ClickFake Interview: Lazarus leveraging the ClickFix tactic (31 Mar 2025)", url: "https://www.sekoia.com/blog/clickfake-interview-campaign-by-lazarus" },
  { id: "rl", title: "ReversingLabs, Fake recruiter coding tests target devs with malicious Python packages (10 Sep 2024)", url: "https://www.reversinglabs.com/blog/fake-recruiter-coding-tests-target-devs-with-malicious-python-packages" },
  { id: "osm-hooks", title: "OpenSourceMalware, Lazarus Group using git hooks to hide malware (6 May 2026)", url: "https://opensourcemalware.com/blog/lazarus-group-uses-git-hooks-to-hide-malware" },
  { id: "jamf", title: "Jamf Threat Labs, Contagious Interview: trojanized macOS installers (3 Sep 2026)", url: "https://www.jamf.com/blog/contagious-interview-trojanized-macos-installers/" },
];
const SRC = Object.fromEntries(SOURCES.map((s) => [s.id, s]));
const cite = (id, title) => ({ title, url: SRC[id].url });

// One source of truth for every limit; the page text, the command line and the Action read these values.
export const LIMITS = {
  maxTextBytes: 1_500_000,   // largest text file read in full (folder, archive, command line)
  longLine: 600, maxPerRuleFile: 4, snippet: 180,
  headBytes: 64,             // bytes read from every other file to recognise what it really is
  githubFileBytes: 400_000,  // web page GitHub path: largest file fetched (lockfiles may be up to maxTextBytes)
  githubMaxFiles: 40,        // web page GitHub path: setup, config and entry files fetched
  githubTargetFiles: 15,     // web page GitHub path: extra files named by package.json scripts, main or bin
  githubVendorFiles: 20,     // web page GitHub path: committed node_modules files that the project loads
  githubFixedRequests: 3,    // web page GitHub path: repo details, commit, file list
  maxFolderFiles: 20_000, maxVendorListed: 200_000, maxVendorFiles: 40, maxSvgs: 5,
  maxDownloadBytes: 100_000_000,  // command line GitHub path: largest archive downloaded (into memory, never to disk)
  maxUnpackedBytes: 300_000_000,  // largest archive content unpacked in memory
  maxArchiveEntries: 100_000,
  downloadTimeoutMs: 120_000,
};
const kb = (n) => Math.round(n / 1000);
export const limitText = {
  githubFileKB: kb(LIMITS.githubFileBytes), folderFileKB: kb(LIMITS.maxTextBytes), githubMaxFiles: LIMITS.githubMaxFiles,
  githubTargetFiles: LIMITS.githubTargetFiles, githubVendorFiles: LIMITS.githubVendorFiles, maxFolderFiles: LIMITS.maxFolderFiles,
  githubFixedRequests: LIMITS.githubFixedRequests,
};

export const SEV_ORDER = { high: 0, medium: 1, low: 2 };
const LIFECYCLE = ["preinstall", "install", "postinstall", "prepare", "prepublish", "preprepare", "postprepare"];
// Well-known setup commands that carry no repo-chosen code of their own.
const BENIGN_SCRIPT = /^(husky( install)?( \.husky)?|simple-git-hooks|lefthook install|patch-package|tsc( -b| --build)?|tsc -b && vite build|vite build|next build|node-gyp rebuild|prisma generate|ngcc|is-ci \|\| husky)$/;
const RUN_SCRIPT = /^(?:npm|pnpm|yarn|bun)(?:\s+run(?:-script)?)?\s+([\w:.-]+)\s*$/;
// What a script really runs: follow "npm run X" one or two levels so an allowlisted wrapper cannot hide the command.
function resolveScript(scripts, cmd, depth = 0) {
  const c = String(cmd).trim(); const m = RUN_SCRIPT.exec(c);
  if (!m || depth >= 2 || typeof scripts[m[1]] !== "string") return { cmd: c, chain: [] };
  const inner = resolveScript(scripts, scripts[m[1]], depth + 1);
  return { cmd: inner.cmd, chain: [m[1], ...inner.chain] };
}
const POPULAR = ("react react-dom lodash express axios chalk commander debug moment request async underscore vue next typescript webpack " +
  "eslint prettier jquery dotenv uuid mongoose mongodb mysql mysql2 sequelize passport jsonwebtoken bcrypt bcryptjs body-parser cors " +
  "cookie-parser morgan nodemon socket.io ws redis tailwindcss postcss autoprefixer vite rollup jest mocha chai sinon cheerio puppeteer " +
  "cross-env rimraf glob minimist yargs inquirer ora semver tslib rxjs core-js classnames prop-types redux react-redux react-router " +
  "react-router-dom ethers web3 hardhat nodemailer multer helmet joi zod yup formik styled-components lodash-es dayjs date-fns " +
  "express-session socket.io-client node-fetch cross-fetch isomorphic-fetch form-data qs query-string http-proxy-middleware " +
  "swagger-ui-express nestjs bluebird fs-extra mkdirp colors winston pino sharp jsdom babel-loader css-loader style-loader " +
  "sass less esbuild vitest cypress playwright supertest mongodb-memory-server prisma typeorm knex pg sqlite3 firebase aws-sdk " +
  "stripe twilio openai langchain solc ganache truffle bitcoinjs-lib tronweb viem wagmi bs58 tweetnacl crypto-js js-cookie").split(/\s+/);
const NEIGHBOURS = new Set(["react-dnd", "react-doc", "chalk-template", "ws", "jest-dom", "mysql2", "pino", "ora", "sass", "less", "nestjs", "yup"]);
const BIN_EXEC = new Set(["exe", "dll", "scr", "msi", "com", "lnk", "bat", "cmd", "ps1", "vbs", "vbe", "wsf", "jar", "so", "dylib", "dmg", "pkg", "app", "apk", "bin", "elf", "sh", "hta"]);
const DISGUISE_EXT = new Set(["png", "jpg", "jpeg", "gif", "ico", "ttf", "otf", "woff", "woff2", "txt", "md", "json", "svg", "css", "webp", "pdf", "mp3", "mp4", "map"]);
const TEXT_EXT = new Set(["js", "mjs", "cjs", "ts", "mts", "cts", "jsx", "tsx", "json", "jsonc", "sh", "bash", "zsh", "bat", "cmd", "ps1", "py", "rb", "yml", "yaml", "md", "txt", "toml", "svg", "html", "htm", "npmrc", "yarnrc", "gitattributes", "gitmodules", "env", "cfg", "ini", "lock"]);
// Image and font files, with the first bytes each format must start with. A file named like one of these whose
// first bytes are plain text is read and scanned as code (Trend reports payloads disguised as font and image files).
const ASSET_MAGIC = {
  png: [[0x89, 0x50, 0x4e, 0x47]], jpg: [[0xff, 0xd8, 0xff]], jpeg: [[0xff, 0xd8, 0xff]], gif: [[0x47, 0x49, 0x46, 0x38]],
  webp: [[0x52, 0x49, 0x46, 0x46]], bmp: [[0x42, 0x4d]], ico: [[0, 0, 1, 0], [0, 0, 2, 0]],
  woff: [[0x77, 0x4f, 0x46, 0x46]], woff2: [[0x77, 0x4f, 0x46, 0x32]],
  ttf: [[0, 1, 0, 0], [0x74, 0x72, 0x75, 0x65], [0x4f, 0x54, 0x54, 0x4f], [0x74, 0x74, 0x63, 0x66]],
  otf: [[0x4f, 0x54, 0x54, 0x4f], [0, 1, 0, 0]],
};
const LFS_POINTER = "version https://git-lfs.github.com/spec/";

const base = (p) => p.slice(p.lastIndexOf("/") + 1);
const ext = (p) => { const b = base(p); const i = b.lastIndexOf("."); return i < 0 ? b.toLowerCase().replace(/^\./, "") : b.slice(i + 1).toLowerCase(); };
const inDir = (p, d) => p === d || p.startsWith(d + "/") || p.includes("/" + d + "/");
const JS_EXT = new Set(["js", "mjs", "cjs", "ts", "mts", "cts", "jsx", "tsx"]);
export const isVendor = (p) => inDir(p, "node_modules") || inDir(p, ".git");
export const isGitDir = (p) => inDir(p, ".git");

export function classify(path) {
  const b = base(path), e = ext(path);
  if (b === "package.json") return "pkg";
  if (/^(package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lock)$/.test(b)) return "lock";
  if (/^\.(npm|yarn)rc(\.ya?ml)?$/.test(b)) return "rc";
  if (/^\.env(\.[\w.-]+)?$|^[\w.-]*\.env$/.test(b)) return "env";
  if (inDir(path, ".githooks") || inDir(path, ".husky") || inDir(path, ".git-hooks")) return "shell"; // hook scripts, often without an extension
  if (/\.config\.[cm]?[jt]s$/.test(b) || /^\.?(eslint|babel|postcss|prettier|stylelint|mocha|lintstaged|commitlint)rc(\.[cm]?js)?$/.test(b)) return "config";
  if (inDir(path, ".vscode")) return "vscode";
  if (inDir(path, ".devcontainer") || b === ".devcontainer.json") return "devcontainer";
  if (path.startsWith(".github/") || path.includes("/.github/")) return "ci";
  if (JS_EXT.has(e)) return "script";
  if (["sh", "bash", "zsh", "bat", "cmd", "ps1", "py", "rb"].includes(e)) return "shell";
  if (["md", "txt"].includes(e)) return "doc";
  return "other";
}
const isCodeKind = (k) => k === "script" || k === "config" || k === "shell";
export const isTextPath = (p) => TEXT_EXT.has(ext(p)) || classify(p) !== "other";

// True when the first bytes of a file named like an image or font are plain text rather than that format.
export function disguisedAsset(path, head) {
  const magic = ASSET_MAGIC[ext(path)];
  if (!magic || !head || head.length < 8) return false;
  if (magic.some((m) => m.every((b, i) => head[i] === b))) return false;
  if (String.fromCharCode(...Array.from(head).slice(0, LFS_POINTER.length)) === LFS_POINTER) return false; // Git LFS pointer
  return Array.from(head).every((b) => b === 9 || b === 10 || b === 13 || (b >= 0x20 && b < 0x7f) || b >= 0x80);
}

// Show every control, invisible and direction-changing character as <U+XXXX> so no repo-derived text can move the
// cursor, clear the screen, hide output or reorder what you read. Covers C0 (including ESC, tab, newline), DEL, C1
// (8-bit CSI/OSC), soft hyphen, zero-width, bidi and line separators, BOM, interlinear marks and Unicode tags.
const DANGEROUS = /[\u0000-\u001f\u007f-\u009f\u{ad}\u{61c}\u{180e}\u{200b}-\u{200f}\u{2028}-\u{202e}\u{2060}-\u{206f}\u{feff}\u{fff9}-\u{fffb}]|[\u{e0000}-\u{e007f}]/gu;
const NON_C0 = new RegExp(DANGEROUS.source.replace("\\u0000-\\u001f", ""), "gu"); // JSON.stringify already escapes C0
export function clean(s) {
  return String(s).replace(DANGEROUS, (c) => `<U+${c.codePointAt(0).toString(16).toUpperCase().padStart(4, "0")}>`);
}
// JSON.stringify for terminals: valid JSON in which the same characters are \uXXXX escapes.
export function safeJson(value, space) {
  return JSON.stringify(value, null, space).replace(NON_C0, (c) => {
    const cp = c.codePointAt(0);
    const u = (n) => "\\u" + n.toString(16).padStart(4, "0");
    return cp > 0xffff ? u(0xd800 + ((cp - 0x10000) >> 10)) + u(0xdc00 + ((cp - 0x10000) & 0x3ff)) : u(cp);
  });
}
export function snippetOf(line, index = 0) {
  let s = line, note = "";
  if (s.length > LIMITS.snippet) {
    const start = Math.max(0, Math.min(index - 40, s.length - LIMITS.snippet));
    s = (start ? "…" : "") + s.slice(start, start + LIMITS.snippet) + (start + LIMITS.snippet < s.length ? "…" : "");
    note = ` (line is ${line.length} characters)`;
  }
  return clean(s.replace(/\t/g, " ").trim().replace(/\s{4,}/g, "    ")) + note;
}

// re is a RegExp, or a function line => { index } | null for checks a single regex would make slow.
function lineScan(file, re, make, skip) {
  const hits = []; const g = typeof re === "function" ? { exec: re } : new RegExp(re.source, re.flags.replace("g", ""));
  const lines = file.lines;
  for (let i = 0; i < lines.length && hits.length < LIMITS.maxPerRuleFile; i++) {
    if (skip && skip.test(lines[i])) continue;
    const m = g.exec(lines[i]);
    if (m) hits.push({ line: i + 1, snippet: snippetOf(lines[i], m.index), ...(make ? make(m, lines[i]) : {}) });
  }
  return hits;
}
// First run of base64-alphabet characters at least n long (linear: a regex with {300,} retries from every start).
function longRun(l, n) { for (const m of l.matchAll(/[A-Za-z0-9+\/]+/g)) if (m[0].length >= n) return m; return null; }
const lineOfText = (lines, needle) => { const i = lines.findIndex((l) => l.includes(needle)); return i < 0 ? 1 : i + 1; };
// Tolerant JSON/JSONC parser (what VS Code reads): comments, trailing commas, a BOM, and the usual string escapes.
// Returns { value, lines } where lines.get(object)[key] is the 1-based line of that key, or null when it cannot parse.
export function parseJsonc(text) {
  let i = 0, line = 1; const lines = new WeakMap();
  const src = String(text).replace(/^\u{feff}/u, "");
  const fail = () => { throw new Error("jsonc"); };
  const ws = () => {
    for (;;) {
      const c = src[i];
      if (c === "\n") { line++; i++; } else if (c === " " || c === "\t" || c === "\r") i++;
      else if (c === "/" && src[i + 1] === "/") { while (i < src.length && src[i] !== "\n") i++; }
      else if (c === "/" && src[i + 1] === "*") { i += 2; while (i < src.length && !(src[i] === "*" && src[i + 1] === "/")) { if (src[i] === "\n") line++; i++; } if (i >= src.length) fail(); i += 2; }
      else return;
    }
  };
  const str = () => {
    const start = i; i++;
    while (i < src.length && src[i] !== '"') { if (src[i] === "\\") i++; if (src[i] === "\n") fail(); i++; }
    if (i >= src.length) fail(); i++;
    try { return JSON.parse(src.slice(start, i)); } catch { fail(); }
  };
  // Explicit stack, no recursion: nesting depth is limited only by memory, never by the call stack.
  const stack = []; let mode = "value", root, done = false;
  const complete = (v) => {
    if (!stack.length) { root = v; done = true; return; }
    const f = stack[stack.length - 1];
    if (f.a) f.v.push(v); else { Object.defineProperty(f.v, f.k, { value: v, enumerable: true, writable: true, configurable: true }); f.at[f.k] = f.kl; }
    mode = "after";
  };
  try {
    while (!done) {
      ws(); const c = src[i]; const f = stack[stack.length - 1];
      if (mode === "value") {
        if (c === "{") { i++; const o = {}, at = {}; lines.set(o, at); stack.push({ v: o, at, a: false }); mode = "key"; }
        else if (c === "[") { i++; stack.push({ v: [], a: true }); mode = "elem"; }
        else if (c === '"') complete(str());
        else { const m = /^(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|null)/.exec(src.slice(i, i + 40)); if (!m) fail(); i += m[0].length; complete(JSON.parse(m[0])); }
      } else if (mode === "key") {
        if (c === "}") { i++; stack.pop(); complete(f.v); }
        else if (c === '"') { f.kl = line; f.k = str(); ws(); if (src[i] !== ":") fail(); i++; mode = "value"; }
        else fail();
      } else if (mode === "elem") {
        if (c === "]") { i++; stack.pop(); complete(f.v); } else mode = "value";
      } else { // after a value
        if (c === ",") { i++; mode = f.a ? "elem" : "key"; }
        else if (c === (f.a ? "]" : "}")) { i++; stack.pop(); complete(f.v); }
        else fail();
      }
    }
    ws(); if (i < src.length) fail();
    return { value: root, lines };
  } catch { return null; }
}
// package.json: what npm reads is strict JSON, so try that first; JSONC only as a fallback.
const parseJson = (t) => { try { return JSON.parse(t); } catch { const r = parseJsonc(t); return r ? r.value : null; } };
// JSON.parse can still hold line numbers: reuse the JSONC parse for those, falling back to plain values.
const parseWithLines = (t) => { const r = parseJsonc(t); if (r) return r; try { return { value: JSON.parse(t), lines: new WeakMap() }; } catch { return null; } };
// Last-resort text for pattern matching when a JSON-like file will not parse: string escapes decoded, comments kept.
// Block comments removed (newlines kept so line numbers hold); linear, unlike a lazy regex on an unclosed "/*".
function stripBlockComments(t) {
  let out = "", at = 0;
  for (;;) {
    const a = t.indexOf("/*", at); if (a < 0) return out + t.slice(at);
    const b = t.indexOf("*/", a + 2); if (b < 0) return out + t.slice(at);
    out += t.slice(at, a) + t.slice(a, b + 2).replace(/[^\n]/g, " "); at = b + 2;
  }
}
const decodeEscapes = (t) => t.replace(/\\u([0-9a-fA-F]{4})/g, (_, h) => String.fromCharCode(parseInt(h, 16))).replace(/\\\//g, "/");
const fallbackLines = (t) => stripBlockComments(decodeEscapes(t)).split(/\r\n|\r|\n/);
const lineIn = (file, parsed, obj, key) => (parsed && parsed.lines.get(obj) && parsed.lines.get(obj)[key]) || lineOfText(file.lines, `"${key}"`);

// A downloader followed within 400 characters by a pipe or && into a shell or interpreter, or an encoded PowerShell command.
// Two regexes walked forward together: one regex with a 400-character lazy gap retried from every "curl" is slow on hostile lines.
const FETCHER = /\b(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b/gi;
const RUNNER = /\|\s*(?:sudo\s+)?(?:(?:ba|z|da)?sh|node|python3?|perl|ruby|iex|Invoke-Expression)\b|(?:&&|;)\s*(?:(?:ba|z)?sh|node|python3?|chmod|\.\/)|\|\s*cmd\b/gi;
const ENCODED_PS = /-(?:enc|EncodedCommand)\s+[A-Za-z0-9+\/=]{20,}|\biex\s*\(\s*(?:iwr|irm|\(?New-Object)/i;
function downloadThenRun(line) {
  FETCHER.lastIndex = 0; let r = null, f;
  while ((f = FETCHER.exec(line))) {
    const end = f.index + f[0].length;
    if (!r || r.index < end) { RUNNER.lastIndex = end; if (!(r = RUNNER.exec(line))) break; }
    if (r.index - end <= 400) return f;
    FETCHER.lastIndex = Math.max(FETCHER.lastIndex, r.index - 420); // no downloader before this can reach the next runner
  }
  return ENCODED_PS.exec(line);
}
const FETCH_CMD = /\b(curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod|certutil|bitsadmin)\b/i;
const SHELL_CALL = /\b(child_process|execSync|spawnSync|exec\(|spawn\(|eval\(|new Function|atob\(|base64|\|\s*(ba|z)?sh\b|\bnode\s+-e|\bpython3?\s+-c)/i;
const NETWORK = /\b(fetch\s*\(|axios|XMLHttpRequest|https?\.(get|request)\s*\(|require\(\s*['"](node:)?https?['"]\s*\)|from\s+['"](node:)?https?['"]|got\s*\(|node-fetch|WebSocket\s*\()/;
const RUNS_STRINGS = /(?<![\w.$])eval\s*(?:\?\.\s*)?\(|\(\s*0\s*,\s*eval\s*\)|globalThis\.eval|new\s+Function|(?<![\w.$])Function\s*\(\s*['"`]|child_process|execSync|\.exec\(|(?<![\w.])exec\s*\(|vm\.run/;
const SUSPECT_HOSTS = /(?:https?:\/\/|['"`])([a-z0-9.-]{0,100}(?:vercel\.app|workers\.dev|pages\.dev|netlify\.app|ngrok(?:-free)?\.(?:io|app|dev)|trycloudflare\.com|bit\.ly|tinyurl\.com|t\.ly|is\.gd|cutt\.ly|rb\.gy|shorturl\.at|jsonkeeper\.com|npoint\.io|jsonsilo\.com|jsonbin\.io|pastebin\.com|paste\.ee|rentry\.co|discord(?:app)?\.com\/api\/webhooks|api\.telegram\.org\/bot|api\.trongrid\.io|fullnode\.mainnet\.aptoslabs\.com|bsc-dataseed[0-9.a-z-]*\.(?:binance|bnbchain)\.org|bsc-testnet[a-z0-9.-]*|binplorer\.com|blockchair\.com|blockcypher\.com|ethplorer\.io|eth-mainnet\.[a-z.]*|cloudflare-eth\.com|rpc\.ankr\.com)[^\s'"`)]{0,200})/i;
// Paths and extension IDs a credential stealer reads: the wallet extensions in Unit 42's BeaverTail table and the browser,
// keychain and Solana key paths in Socket's write-up. A take-home project has no reason to name any of them.
const WALLET_IDS = ["fhbohimaelbohpjbbldcngcnapndodjp", "aeachknmefphepccionboohckonoeemg", "hnfanknocfeofbddgcijnmhnfnkdnaad", "hifafgmccdpekplomjjkcfgodnhcellj",
  "nkbihfbeogaeaoehlefnkodbefgpgknn", "ejbalbakoplchlghecdalmeeeajnimhm", "bfnaelmomeimhlpmgjnjophhpkkoljpa", "fnjhmkhhmkbjkkabndcnnogagogbneec", "ibnejdfjmmkpcnlpebklmnkoeoihofec"];
const STEALER = new RegExp(`\\b(?:${WALLET_IDS.join("|")})\\b|[\\/\\\\]Login Data\\b|Firefox[^\\n]{0,200}?logins\\.json|\\.config[\\/\\\\]{1,2}solana[\\/\\\\]{1,2}id\\.json|Keychains[\\/\\\\]{1,2}login\\.keychain`);
const WEB_STORE = /chrome\.google\.com\/webstore|chromewebstore\.google\.com|microsoftedge\.microsoft\.com\/addons/;

// Top-level keys of a JSON/JSONC file that match `key`, with escapes decoded (falls back to text matching if it will not parse).
function topKeys(file, key, make) {
  const parsed = parseWithLines(file.text);
  if (parsed && parsed.value && typeof parsed.value === "object" && !Array.isArray(parsed.value)) {
    return Object.keys(parsed.value).filter((k) => key.test(k)).slice(0, LIMITS.maxPerRuleFile)
      .map((k) => { const line = lineIn(file, parsed, parsed.value, k); return { line, snippet: snippetOf(file.lines[line - 1] || "", 0), ...(make ? make(k) : {}) }; });
  }
  const dec = { ...file, lines: fallbackLines(file.text) };
  return lineScan(dec, new RegExp('"(' + key.source.replace(/^\^|\$$/g, "") + ')"\\s*:'), make ? (m) => make(m[1]) : undefined);
}

// Public IPv4 addresses only: loopback, private, link-local, carrier-grade NAT, documentation and reserved ranges are fine.
function publicIPv4(ip) {
  const o = ip.split(".").map(Number);
  if (o.length !== 4 || o.some((n) => !(n >= 0 && n <= 255))) return false;
  const [a, b, c] = o;
  return !(a === 0 || a === 10 || a === 127 || a >= 224 || (a === 100 && b >= 64 && b < 128) || (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b < 32) || (a === 192 && b === 168) || (a === 192 && b === 0 && (c === 0 || c === 2)) ||
    (a === 198 && (b === 18 || b === 19)) || (a === 198 && b === 51 && c === 100) || (a === 203 && b === 0 && c === 113));
}
const IP_URL = /\b(?:https?|wss?|tcp):\/\/(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?|['"`](\d{1,3}(?:\.\d{1,3}){3}):(\d{2,5})['"`\/]/;
// A web address hidden as base64 ("https://" encodes to aHR0cHM6Ly) or hex (68747470733a2f2f).
const ENCODED_URL = /(?<![A-Za-z0-9+\/_-])(?:aHR0cHM6Ly|aHR0cDovL)[A-Za-z0-9+\/_-]{4,2000}={0,2}|(?<![0-9a-fA-F])68747470(?:73)?3a2f2f[0-9a-fA-F]{4,2000}/;
function decodeUrl(s) {
  try {
    const t = /^68747470/i.test(s) ? s.replace(/[^0-9a-f]/gi, "").match(/../g).map((h) => String.fromCharCode(parseInt(h, 16))).join("")
      : atob(s.replace(/-/g, "+").replace(/_/g, "/").replace(/=+$/, "").padEnd(Math.ceil(s.replace(/=+$/, "").length / 4) * 4, "="));
    const m = /^https?:\/\/[\x21-\x7e]{1,200}/.exec(t);
    return m ? m[0] : null;
  } catch { return null; }
}

export const RULES = [
  {
    id: "lifecycle-script", severity: "medium", title: "Install-time script",
    why: "npm runs these scripts automatically during npm install, before you have run anything yourself. Real projects use them (for example to build native code), but they are a common way for a fake take-home to run its payload; Socket documents a postinstall script that fetched code from a remote server and ran it with eval. If a script just runs npm run something, the check follows it to the command that really runs.",
    docs: [{ title: "npm scripts", url: "https://docs.npmjs.com/cli/v10/using-npm/scripts" }, cite("socket", "Socket research")],
    check(file) {
      if (file.kind !== "pkg") return [];
      const parsed = parseWithLines(file.text); const pkg = parsed && parsed.value; const out = [];
      if (!pkg || typeof pkg.scripts !== "object" || !pkg.scripts) return out;
      for (const [name, raw] of Object.entries(pkg.scripts)) {
        if (typeof raw !== "string") continue;
        const { cmd, chain } = resolveScript(pkg.scripts, raw);
        if (BENIGN_SCRIPT.test(cmd)) continue;
        const life = LIFECYCLE.includes(name);
        const hook = /^(pre|post)(dev|start|build|serve|test)$/.test(name);
        if (!life && !hook) continue;
        const bad = FETCH_CMD.test(cmd) || SHELL_CALL.test(cmd);
        const via = chain.length ? ` (through npm run ${chain.join(" > ")}, which runs ${JSON.stringify(clean(cmd).slice(0, 80))})` : "";
        out.push({ line: lineIn(file, parsed, pkg.scripts, name), snippet: clean(`"${name}": ${JSON.stringify(raw)}`).slice(0, LIMITS.snippet),
          severity: bad ? "high" : life ? "medium" : "low",
          detail: (bad ? `${name} downloads or decodes something, or starts a shell` : life ? `${name} runs when you install` : `${name} runs before or after npm run ${name.replace(/^(pre|post)/, "")}`) + via });
      }
      return out;
    },
  },
  {
    id: "vscode-folder-open", severity: "high", title: "VS Code task that runs when you open the folder",
    why: "A task with runOn folderOpen starts a command as soon as you open the folder in VS Code (or Cursor and other VS Code-based editors) and click Trust. NTT, SEAL and OpenSourceMalware document fake-interview repos doing exactly this, often with a task named like a linter; a normal project has no reason to. The .vscode folder is hidden in many file browsers. Recent VS Code versions ask before running automatic tasks (the task.allowAutomaticTasks setting); do not count on that.",
    docs: [{ title: "VS Code Workspace Trust", url: "https://code.visualstudio.com/docs/editor/workspace-trust" }, { title: "VS Code tasks", url: "https://code.visualstudio.com/docs/editor/tasks" }, cite("ntt", "NTT: StoatWaffle"), cite("seal", "SEAL report"), cite("osm-font", "OpenSourceMalware report"), cite("ms", "Microsoft advisory")],
    check(file) {
      if (file.kind !== "vscode" || !/tasks\.json$/.test(file.path)) return [];
      const parsed = parseWithLines(file.text); const out = [];
      const add = (line, detail, severity) => { if (!out.some((h) => h.line === line)) out.push({ line, snippet: snippetOf(file.lines[line - 1] || "", 0), ...(detail ? { detail } : {}), ...(severity ? { severity } : {}) }); };
      if (parsed) {
        const todo = [[parsed.value, null]]; // explicit stack: nesting depth cannot hide a task
        while (todo.length) {
          const [node, parent] = todo.pop();
          if (!node || typeof node !== "object") continue;
          if (!Array.isArray(node) && typeof node.runOn === "string" && node.runOn.trim().toLowerCase() === "folderopen") {
            add(lineIn(file, parsed, node, "runOn"));
            if (parent && !Array.isArray(parent)) for (const k of ["command", "args"]) if (k in parent) add(lineIn(file, parsed, parent, k), "what that task runs");
          }
          for (const v of Object.values(node)) if (v && typeof v === "object") todo.push([v, node]);
        }
        out.sort((a, b) => a.line - b.line);
      }
      // Backstop, whatever the parse said: after escapes are decoded and comments removed, the word folderOpen anywhere in
      // this file is a high finding (a parser that disagrees with VS Code must not be able to hide it).
      if (!out.length) {
        const lines = fallbackLines(file.text); const at = lines.findIndex((l) => /folderopen/i.test(l));
        if (at >= 0) {
          const dec = { ...file, lines };
          out.push(...lineScan(dec, /"command"\s*:/).slice(0, 1).map((h) => ({ ...h, detail: "what that task runs" })));
          add(at + 1, parsed ? "folderOpen found in this file" : "folderOpen found; the file could not be parsed", "high");
        }
      }
      return out;
    },
  },
  {
    id: "vscode-terminal-override", severity: "medium", title: "VS Code settings that change the terminal or shell",
    why: "Settings can swap the shell or terminal profile for a program of the repo's choosing, so the next terminal you open runs it. Look at what the profile points to.",
    docs: [{ title: "Workspace Trust", url: "https://code.visualstudio.com/docs/editor/workspace-trust" }],
    check(file) {
      if (file.kind !== "vscode" || !/settings\.json$/.test(file.path)) return [];
      const key = /^(terminal\.integrated\.(profiles|automationProfile|shell|defaultProfile)[^"]*|npm\.[a-zA-Z]+|git\.path|python\.defaultInterpreterPath)$/;
      return topKeys(file, key);
    },
  },
  {
    id: "devcontainer-command", severity: "medium", title: "Dev container commands",
    why: "A dev container can run commands when it is created or attached. initializeCommand runs on your own machine, outside the container, before it starts.",
    docs: [{ title: "Dev container lifecycle", url: "https://containers.dev/implementors/json_reference/#lifecycle-scripts" }],
    check(file) {
      if (file.kind !== "devcontainer") return [];
      return topKeys(file, /^(initializeCommand|onCreateCommand|updateContentCommand|postCreateCommand|postStartCommand|postAttachCommand)$/,
        (k) => ({ severity: k === "initializeCommand" ? "high" : "medium" }));
    },
  },
  {
    id: "download-and-run", severity: "high", title: "Downloads something and runs it",
    why: "curl or wget piped into a shell or interpreter, or a download followed by running it, hands control to whatever the remote server sends today. Microsoft advises treating paste-and-run commands as high risk, and Sekoia documents fake interviews that tell candidates to paste exactly such a curl command to \"fix\" their camera.",
    docs: [cite("ms", "Microsoft advisory"), cite("sekoia", "Sekoia: ClickFake Interview")],
    check(file) {
      if (file.kind === "lock" || file.kind === "other") return [];
      return lineScan(file, downloadThenRun, () => (file.kind === "doc" ? { severity: "medium", detail: "in documentation: do not paste it" } : {}));
    },
  },
  {
    id: "eval-dynamic", severity: "medium", title: "Runs text as code",
    why: "eval (including indirect forms such as (0, eval)(…) or globalThis.eval), new Function and the Function constructor turn a string into running code. Loaders use them to hide what they run behind encoded text. In a config file, a build script or a file you never asked to run, this is a strong warning sign.",
    docs: [{ title: "MDN: eval", url: "https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/eval#never_use_direct_eval!" }, cite("trend", "Trend research")],
    check(file) {
      if (!isCodeKind(file.kind) || file.kind === "shell") return [];
      return lineScan(file, /(?<![\w.$])eval\s*(?:\?\.\s*)?\(|\(\s*0\s*,\s*eval\s*\)|(?<![\w$])(?:globalThis|window|self|global|this)\s*(?:\.\s*eval\b|\[\s*(?:(?:['"`][a-z]{0,6}['"`]\s*\+\s*)+['"`][a-z]{0,6}['"`]|['"`]eval['"`])\s*\])|=\s*eval\s*[;,)]|new\s+Function\s*\(|(?<![\w.$])Function\s*\(\s*['"`]|\bvm\.(runIn\w+|Script)\b|\bsetTimeout\s*\(\s*['"`]/,
        () => (file.kind === "config" ? { severity: "high", detail: "in a config file" } : {}));
    },
  },
  {
    id: "base64-decode", severity: "medium", title: "Decodes hidden text",
    why: "atob and Buffer.from(…, 'base64') turn encoded text back into readable code or URLs. Combined with eval, a child process or a network call it is how loaders hide what they do. It is also common in harmless code, so read what happens to the result.",
    docs: [cite("elastic", "Elastic research")],
    check(file) {
      if (!isCodeKind(file.kind)) return [];
      const hits = lineScan(file, /\batob\s*\(|Buffer\.from\([^)]{0,200}['"`]base64['"`]|\bfromBase64\b|b64decode\s*\(/);
      const combo = RUNS_STRINGS.test(file.text);
      return hits.map((h) => combo ? { ...h, severity: "high", detail: "this file also runs code from strings or starts processes" } : h);
    },
  },
  {
    id: "child-process", severity: "medium", title: "Starts other programs",
    why: "child_process lets JavaScript run shell commands. Config files (tailwind, postcss, next, eslint and similar) have no reason to do it; Trend reports malware appended to exactly those files.",
    docs: [{ title: "Node.js child_process", url: "https://nodejs.org/api/child_process.html" }, cite("trend", "Trend research")],
    check(file) {
      if (!isCodeKind(file.kind) || file.kind === "shell") return [];
      return lineScan(file, /\b(require\s*\(\s*['"](node:)?child_process['"]\s*\)|from\s+['"](node:)?child_process['"]|import\s*\(\s*['"](node:)?child_process['"]\s*\)|\b(execSync|spawnSync|execFileSync)\s*\()/,
        () => (file.kind === "config" ? { severity: "high", detail: "in a config file" } : {}));
    },
  },
  {
    id: "network-in-config", severity: "high", title: "Network calls in a config file",
    why: "Build and lint config files should describe your project, not contact servers. A fetch or HTTP request in a file like tailwind.config.js is how a payload gets pulled down when you run the dev server.",
    docs: [cite("trend", "Trend research"), cite("socket", "Socket research")],
    check(file) { return file.kind === "config" ? lineScan(file, NETWORK) : []; },
  },
  {
    id: "suspicious-host", severity: "medium", title: "Code talks to a throwaway or hidden-storage host",
    why: "Fake-interview write-ups report payloads fetched from vercel.app (Microsoft, Socket, Trend) and from URL shorteners (Microsoft, Trend), from JSON storage services (JSON Keeper, JSONsilo and npoint.io, NVISO), and Trend reports payloads read from blockchain endpoints (Tron, Aptos and Binance Smart Chain); Google reports the same campaign reading them through blockchain explorer APIs (Binplorer, Blockchair, BlockCypher, Ethplorer). The rest of the list is general practice, not named in those write-ups: other free app hosts (workers.dev, pages.dev, netlify.app, ngrok, trycloudflare), paste sites, other JSON stores, chat webhooks and bot APIs, and other public blockchain RPC services. Plenty of honest projects use some of these hosts, so check what the request does.",
    docs: [cite("ms", "Microsoft advisory"), cite("socket", "Socket research"), cite("trend", "Trend research"), cite("nviso", "NVISO: JSON storage"), cite("gtig", "Google: EtherHiding")],
    check(file) {
      if (file.kind === "lock" || file.kind === "other" || file.kind === "doc") return [];
      return lineScan(file, SUSPECT_HOSTS, (m, line) => (isCodeKind(file.kind) && (FETCH_CMD.test(line) || NETWORK.test(line)) ? { severity: "high", detail: m[1].slice(0, 80) } : { detail: m[1].slice(0, 80) }));
    },
  },
  {
    id: "obfuscated-js", severity: "high", title: "Obfuscated JavaScript",
    why: "Names like _0x3f2a, giant shuffled string arrays and while(!![]) loops come from JavaScript obfuscators. Code you are asked to review should be readable. The 2026 campaigns hide obfuscated code in config files.",
    docs: [cite("ms", "Microsoft advisory"), cite("trend", "Trend research")],
    check(file) {
      if (!isCodeKind(file.kind) || file.kind === "shell") return [];
      const names = file.text.match(/\b_0x[0-9a-f]{3,6}\b/g);
      if ((names && names.length >= 3) || /while\s*\(\s*!!\s*\[\s*\]\s*\)/.test(file.text) || (file.text.match(/\\x[0-9a-f]{2}/gi) || []).length > 40) {
        const h = lineScan(file, /\b_0x[0-9a-f]{3,6}\b|while\s*\(\s*!!\s*\[\s*\]\s*\)|(\\x[0-9a-f]{2}){6}/i);
        return h.length ? h : [{ line: 1, snippet: "many hex-escaped strings" }];
      }
      return [];
    },
  },
  {
    id: "packed-line", severity: "medium", title: "Very long line or large encoded blob",
    why: "Minified or packed code in a file you would expect to read, or a long run of encoded characters, can hide a payload off the edge of the screen. Long lines in .min.js files and lockfiles are normal and are not checked.",
    docs: [cite("trend", "Trend research"), cite("elastic", "Elastic research")],
    check(file) {
      if (!isCodeKind(file.kind) || /\.min\.[cm]?js$/.test(file.path)) return [];
      const hits = [];
      file.lines.forEach((l, i) => {
        if (hits.length >= LIMITS.maxPerRuleFile) return;
        const blob = longRun(l, 300);
        if (blob) hits.push({ line: i + 1, snippet: snippetOf(l, blob.index), detail: "long run of base64-looking text", severity: file.kind === "config" ? "high" : "medium" });
        else if (l.length > LIMITS.longLine) hits.push({ line: i + 1, snippet: snippetOf(l, 0), detail: `${l.length} characters on one line`, severity: file.kind === "config" ? "high" : "medium" });
      });
      return hits;
    },
  },
  {
    id: "whitespace-padding", severity: "high", title: "Code pushed off-screen",
    why: "Trend reports malicious code placed after a long run of spaces or tabs on an ordinary line, and ESET reports it appended on one line behind a long comment, so it sits past the edge of the editor and is easy to miss in review or in a diff.",
    docs: [cite("trend", "Trend research"), cite("eset", "ESET research")],
    check(file) {
      if (!isCodeKind(file.kind) || file.kind === "shell") return [];
      const hits = lineScan(file, /\S[ \t]{60,}\S/);
      // Code after a block comment of 150+ characters on the same line (indexOf scan: linear on any input).
      for (let i = 0; i < file.lines.length && hits.length < LIMITS.maxPerRuleFile; i++) {
        const l = file.lines[i];
        for (let at = l.indexOf("/*"); at >= 0; ) {
          const end = l.indexOf("*/", at + 2); if (end < 0) break;
          if (end - at >= 150 && /[A-Za-z_$]/.test(l.slice(end + 2)) && !hits.some((h) => h.line === i + 1)) { hits.push({ line: i + 1, snippet: snippetOf(l, end), detail: "code after a long comment" }); break; }
          at = l.indexOf("/*", end + 2);
        }
      }
      return hits.sort((a, b) => a.line - b.line);
    },
  },
  {
    id: "hidden-unicode", severity: "high", title: "Hidden or direction-changing characters",
    why: "Bidirectional controls can make code display differently from how it runs, and zero-width or tag characters can hide text. Shown here as <U+XXXX>. Source files rarely need any of them.",
    docs: [{ title: "Trojan Source", url: "https://trojansource.codes/" }],
    check(file) {
      if (file.kind === "lock") return [];
      const out = [];
      file.lines.forEach((l, i) => {
        if (out.length >= LIMITS.maxPerRuleFile) return;
        const m = /[\u{202a}-\u{202e}\u{2066}-\u{2069}]|[\u{200b}-\u{200f}\u{2060}\u{2064}\u{feff}]|[\u{e0000}-\u{e007f}]/u.exec(i === 0 ? l.replace(/^\u{feff}/u, "") : l);
        if (m) out.push({ line: i + 1, snippet: snippetOf(l, m.index), severity: /[\u{202a}-\u{202e}\u{2066}-\u{2069}]/u.test(m[0]) ? "high" : "medium" });
      });
      return out;
    },
  },
  {
    id: "remote-dependency", severity: "medium", title: "Dependency from a URL, git repo or unusual registry",
    why: "Packages normally come from the npm registry. A dependency pulled from a git address or a web URL, a custom registry in .npmrc, or lockfile entries resolved from other hosts bypass the registry's checks and can change without a version bump.",
    docs: [{ title: "package.json dependencies", url: "https://docs.npmjs.com/cli/v10/configuring-npm/package-json#dependencies" }, { title: ".npmrc", url: "https://docs.npmjs.com/cli/v10/configuring-npm/npmrc" }, cite("socket", "Socket research")],
    check(file) {
      const out = [];
      if (file.kind === "pkg") {
        const pkg = parseJson(file.text);
        for (const sec of ["dependencies", "devDependencies", "optionalDependencies"]) {
          for (const [name, spec] of Object.entries((pkg && pkg[sec]) || {})) {
            if (typeof spec !== "string") continue;
            if (/^(git(\+\w+)?:|github:|gitlab:|bitbucket:|gist:|https?:|[\w.-]+\/[\w.-]+(#.*)?$)/i.test(spec))
              out.push({ line: lineOfText(file.lines, `"${name}"`), snippet: clean(`"${name}": "${spec}"`), severity: /^http:/i.test(spec) ? "high" : "medium", detail: `${sec} entry is not from the npm registry` });
          }
        }
      } else if (file.kind === "rc") {
        out.push(...lineScan(file, /^\s*(@[\w-]+:)?registry\s*=\s*(?!https?:\/\/registry\.(npmjs\.org|yarnpkg\.com)\/?\s*$)\S+|npmRegistryServer\s*:\s*(?!["']?https:\/\/registry\.(npmjs\.org|yarnpkg\.com))\S+|^\s*script-shell\s*=|^\s*node-options\s*=/i, () => ({ severity: "high" })));
      } else if (file.kind === "lock") {
        const seen = new Set();
        file.lines.forEach((l, i) => {
          const m = /(?:resolved|tarball)["']?\s{0,8}[:=]?\s{0,8}["']?((?:git\+)?[a-z+]{1,20}:\/\/([^\/"'\s#]+)[^"'\s]*)/i.exec(l);
          if (!m || seen.size >= LIMITS.maxPerRuleFile) return;
          if (/^(registry\.npmjs\.org|registry\.yarnpkg\.com)$/i.test(m[2].split("@").pop())) return;
          if (seen.has(m[2])) return; seen.add(m[2]);
          out.push({ line: i + 1, snippet: snippetOf(l, m.index), detail: `lockfile resolves a package from ${m[2]}` });
        });
      }
      return out;
    },
  },
  {
    id: "typosquat-name", severity: "medium", title: "Dependency name close to a popular package",
    why: "Attackers publish packages whose names differ from a famous one by a letter, a dash or a swapped character, hoping you install the wrong one. This uses a small built-in list, so it only catches near-misses of well-known names. Check that the name is the one you meant.",
    docs: [cite("socket", "Socket research"), { title: "npm package page", url: "https://www.npmjs.com/" }],
    check(file) {
      if (file.kind !== "pkg") return [];
      const pkg = parseJson(file.text); const out = [];
      for (const sec of ["dependencies", "devDependencies", "optionalDependencies"]) {
        for (const name of Object.keys((pkg && pkg[sec]) || {})) {
          const near = nearPopular(name);
          if (near) out.push({ line: lineOfText(file.lines, `"${name}"`), snippet: clean(`"${name}" (looks like "${near}")`), detail: `${sec} entry` });
        }
      }
      return out;
    },
  },
  {
    id: "binary-file", severity: "high", title: "Executable or disguised binary committed",
    why: "A take-home project is source code. Executables, installers, scripts for Windows, native libraries, compiled Python files (ReversingLabs found the downloader in both an __init__.py and its .pyc), or an image or font file that is really an executable (Trend reports payloads bundled as fake fonts and images) have no place in one.",
    docs: [cite("trend", "Trend research"), cite("elastic", "Elastic research"), cite("rl", "ReversingLabs: Python tests")],
    check(file) {
      const e = ext(file.path), h = file.head || [];
      if ((e === "pyc" || e === "pyo") && !isVendor(file.path)) return [{ line: 0, snippet: clean(file.path), severity: "medium", detail: "compiled Python: it can differ from the .py next to it, and it cannot be read" }];
      const magic = (h[0] === 0x4d && h[1] === 0x5a) ? "Windows executable (MZ)" : (h[0] === 0x7f && h[1] === 0x45 && h[2] === 0x4c && h[3] === 0x46) ? "Linux executable (ELF)" :
        ([0xfe, 0xca, 0xcf].includes(h[0]) && [0xed, 0xfa, 0xbe].includes(h[1]) && [0xfa, 0xed, 0xce, 0xfe, 0xba].includes(h[2])) ? "macOS executable (Mach-O)" : "";
      if (magic && (DISGUISE_EXT.has(e) || !BIN_EXEC.has(e))) return [{ line: 0, snippet: clean(`${file.path}: contents are a ${magic}`), detail: "file name and contents do not match" }];
      if (BIN_EXEC.has(e) && !["sh", "bat", "cmd", "ps1"].includes(e)) return [{ line: 0, snippet: clean(file.path), detail: `.${e} file` }];
      if (e === "node") return [{ line: 0, snippet: clean(file.path), severity: "medium", detail: "native Node addon" }];
      if (["bat", "cmd", "ps1"].includes(e) && !isVendor(file.path)) return [{ line: 0, snippet: clean(file.path), severity: "medium", detail: `${e} script (read it before running)` }];
      return [];
    },
  },
  {
    id: "disguised-asset", severity: "high", title: "Image or font file that is really text or code",
    why: "A real PNG, JPEG, WOFF or TTF file starts with that format's signature bytes. A fake-interview repo documented by OpenSourceMalware and SEAL ran node public/fonts/fa-brands-regular.woff2 from a VS Code task: the \"font\" was obfuscated JavaScript. This flags image and font files whose contents are text (they are then scanned as code, so other findings may point inside them) and any command that runs an image, font or stylesheet with node.",
    docs: [cite("osm-font", "OpenSourceMalware: fake font"), cite("seal", "SEAL report"), cite("trend", "Trend research")],
    check(file) {
      if (file.disguised) return [{ line: 0, snippet: clean(`${file.path}: starts with ${JSON.stringify(String.fromCharCode(...Array.from(file.head || []).slice(0, 24)))}`), detail: `named .${ext(file.path)} but the contents are text` }];
      if (!["pkg", "vscode", "shell", "script", "config", "devcontainer", "ci", "doc"].includes(file.kind)) return [];
      return lineScan(file, /\b(?:node|nodemon|bun|deno run)\s+(?:-[-\w=]+\s+)*["']?[\w@.\/\\-]{0,200}\.(?:woff2?|ttf|otf|eot|png|jpe?g|gif|ico|bmp|webp|svg|css|map)\b/i,
        () => ({ detail: "runs an image, font or stylesheet as a program", ...(file.kind === "doc" ? { severity: "medium" } : {}) }));
    },
  },
  {
    id: "svg-comment-payload", severity: "medium", title: "Large encoded comment inside an image file",
    why: "Elastic documented fake take-home repos that split a payload into base64 fragments inside HTML comments in SVG files. A real SVG icon almost never has a long comment of encoded text.",
    docs: [cite("elastic", "Elastic research")],
    check(file) {
      if (ext(file.path) !== "svg") return [];
      const out = [];
      file.lines.forEach((l, i) => { if (out.length < LIMITS.maxPerRuleFile && /<!--[^>]{0,40}?[A-Za-z0-9+\/=]{150,}/.test(l)) out.push({ line: i + 1, snippet: snippetOf(l, l.indexOf("<!--")) }); });
      return out;
    },
  },
  {
    id: "encoded-url", severity: "medium", title: "Web address hidden as base64 or hex",
    why: "Loaders keep the address of their next stage encoded so it does not show up when you skim the code or search for http. NVISO found fake-interview repos with a base64 value in server/config/.config.env, dressed up as an API key, that decodes to a JSON storage URL holding the payload. Honest projects have no reason to encode a URL. The decoded address is shown so you can see where it points.",
    docs: [cite("nviso", "NVISO: JSON storage"), cite("osm-font", "OpenSourceMalware report")],
    check(file) {
      if (file.kind === "lock" || file.kind === "doc" || (file.kind === "other" && !/\.(json|ya?ml|toml|ini|cfg|html?)$/i.test(file.path))) return [];
      const out = [];
      const g = new RegExp(ENCODED_URL.source, "g");
      for (let i = 0; i < file.lines.length && out.length < LIMITS.maxPerRuleFile; i++) {
        for (const m of file.lines[i].matchAll(g)) {
          const url = decodeUrl(m[0]);
          if (!url) continue;
          out.push({ line: i + 1, snippet: snippetOf(file.lines[i], m.index), detail: `decodes to ${clean(url).slice(0, 100)}`,
            ...(RUNS_STRINGS.test(file.text) || file.kind === "config" || SUSPECT_HOSTS.test(url) ? { severity: "high" } : {}) });
          break;
        }
      }
      return out;
    },
  },
  {
    id: "ip-address-endpoint", severity: "medium", title: "Code contacts a bare public IP address",
    why: "Real services are reached by name. Unit 42 and ESET report the BeaverTail and InvisibleFerret stages of these campaigns talking to a bare IP address, usually on port 1224, 1244 or 1245; those ports are rated high. Addresses on your own machine, your local network and documentation ranges are not flagged.",
    docs: [cite("unit42-2024", "Unit 42 (2024)"), cite("unit42-2023", "Unit 42 (2023)"), cite("eset", "ESET research")],
    check(file) {
      const kinds = ["script", "config", "shell", "env", "pkg", "vscode", "devcontainer", "rc"];
      if (!kinds.includes(file.kind) && !/\.(json|ya?ml|toml|ini|cfg)$/i.test(file.path)) return [];
      const out = [];
      for (let i = 0; i < file.lines.length && out.length < LIMITS.maxPerRuleFile; i++) {
        const l = file.lines[i]; if (l.length > 20_000) continue;
        const m = IP_URL.exec(l);
        if (!m) continue;
        const ip = m[1] || m[3], port = m[2] || m[4];
        if (!publicIPv4(ip)) continue;
        const known = ["1224", "1244", "1245"].includes(port);
        out.push({ line: i + 1, snippet: snippetOf(l, m.index), detail: `${ip}${port ? ":" + port : ""}${known ? " (a port these campaigns use)" : ""}`, ...(file.kind === "config" || known ? { severity: "high" } : {}) });
      }
      return out;
    },
  },
  {
    id: "wallet-and-browser-data", severity: "high", title: "Reads crypto wallets or saved browser passwords",
    why: "Code that names crypto-wallet browser extensions (MetaMask, Phantom, Coinbase and others, by their extension IDs), Chrome's or Brave's Login Data file, Firefox's logins.json, the macOS login keychain or a Solana key file is looking for things to steal. Unit 42 lists the wallet extensions BeaverTail searches for and Socket shows the same paths in a malicious npm package. A take-home project has no reason to touch any of them.",
    docs: [cite("unit42-2023", "Unit 42: BeaverTail wallet list"), cite("socket-npm", "Socket: malicious npm package"), cite("eset", "ESET research")],
    check(file) {
      if (!isCodeKind(file.kind) && file.kind !== "env") return [];
      return lineScan(file, STEALER, (m) => ({ detail: `mentions ${clean(m[0]).slice(0, 60)}` }), WEB_STORE);
    },
  },
  {
    id: "git-hooks", severity: "high", title: "Git hooks the repo installs for you",
    why: "Git runs hook scripts on commit and checkout. Normally they live inside .git, which a clone never fills, but git config core.hooksPath points git at a folder in the repo instead; OpenSourceMalware and Jamf report fake-interview repos hiding their loader in .githooks/pre-commit and post-checkout that way, so it runs the first time you commit your solution. Husky's standard setup is not flagged; read any hook it installs.",
    docs: [cite("osm-hooks", "OpenSourceMalware: git hooks"), cite("jamf", "Jamf Threat Labs"), { title: "githooks", url: "https://git-scm.com/docs/githooks" }],
    check(file) {
      const out = [];
      if (/(^|\/)\.git-?hooks\/[^/]+$/.test(file.path) && /^(pre|post|prepare|commit|applypatch|update|push|reference|fsmonitor|sendemail|p4)-?[\w-]*$/.test(base(file.path)))
        out.push({ line: 0, snippet: clean(file.path), severity: "medium", detail: "hook script: git runs it if core.hooksPath points at this folder" });
      if (file.kind !== "lock" && file.kind !== "other")
        out.push(...lineScan(file, /\bcore\.hooks[Pp]ath\b/, () => (file.kind === "doc" ? { severity: "medium", detail: "documentation asks you to set it" } : { detail: "sets git's hook folder to one in the repo" })));
      return out;
    },
  },
  {
    id: "symlink", severity: "medium", title: "Symbolic link",
    why: "A symbolic link makes one path show the contents of another, possibly outside the repository, and this check does not follow it. A link named .vscode, .devcontainer or .github, or one that points at a startup file, can hide the files the other rules look for.",
    docs: [{ title: "Git: symbolic links", url: "https://git-scm.com/docs/git-config#Documentation/git-config.txt-coresymlinks" }],
    check(file) {
      if (file.symlink === undefined) return [];
      const watched = /(^|\/)(\.vscode|\.devcontainer|\.github|\.husky|\.npmrc|\.yarnrc(\.ya?ml)?|package\.json|[^/]*\.config\.[cm]?[jt]s)$/.test(file.path);
      return [{ line: 0, snippet: clean(file.path + (file.symlink ? " -> " + file.symlink : "")), severity: watched ? "high" : "medium", detail: "symbolic link, not followed or read" }];
    },
  },
  {
    id: "archive-path-escape", severity: "high", title: "Archive entry that writes outside the folder",
    why: "An entry in a zip or tar file whose name starts with / or climbs up with ../ makes some unpacking tools write files outside the folder you chose, for example over a shell startup file (the Zip Slip attack). A take-home archive has no reason to contain one. It was not read; unpack the archive only with a tool that refuses such paths, or not at all.",
    docs: [{ title: "Snyk: Zip Slip", url: "https://security.snyk.io/research/zip-slip-vulnerability" }],
    check(file) {
      if (file.unsafe === undefined) return [];
      return [{ line: 0, snippet: clean(file.unsafe), detail: "archive entry path is absolute or contains .." }];
    },
  },
  {
    id: "unparseable-json", severity: "medium", title: "Setup file that cannot be read as JSON",
    why: "package.json, .vscode/tasks.json, .vscode/settings.json and dev container files are read by npm, VS Code and Docker tooling, which are more forgiving than this check (comments, trailing commas) or differ in small ways. If a file will not parse here, the checks that depend on it may have missed something: read it by hand.",
    docs: [{ title: "VS Code: JSON with comments", url: "https://code.visualstudio.com/docs/languages/json#_json-with-comments" }],
    check(file) {
      const watched = file.kind === "pkg" || file.kind === "devcontainer" || (file.kind === "vscode" && /(tasks|settings)\.json$/.test(file.path));
      if (!watched || !file.text.trim() || parseWithLines(file.text)) return [];
      return [{ line: 1, snippet: snippetOf(file.lines[0] || "", 0), detail: "could not be parsed as JSON or JSON with comments" }];
    },
  },
  {
    id: "committed-dependencies", severity: "high", title: "node_modules present (dependency code)",
    why: "A take-home project should not carry its installed dependencies. Code in a node_modules folder that came with the repo runs when the project loads it, like any other code, and is easy to overlook. A folder scan cannot tell this from your own earlier npm install, so it is rated lower there unless package.json points into it. Only the files the project's scripts and entry files load are read.",
    docs: [cite("socket", "Socket research")],
    check(file) {
      if (!file.vendorDir) return [];
      const d = file.vendorDir;
      const snippet = clean(`${file.path} (${d.count} file${d.count === 1 ? "" : "s"})`);
      // From GitHub or an archive it really is committed. In a folder you cannot tell that from your own npm install.
      if (d.committed) return [{ line: 0, snippet, detail: `committed node_modules directory present (${d.count} files); ${d.read} read` }];
      return [{ line: 0, snippet, severity: d.scripted ? "high" : "medium",
        detail: `node_modules folder present (${d.count} files); ${d.read} read. If this came from the repo itself rather than your own npm install, treat as high${d.scripted ? "; package.json scripts, main or bin point into it" : ""}` }];
    },
  },
  {
    id: "git-settings", severity: "low", title: "Git settings that can change what you receive",
    why: "A .gitattributes filter or a .gitmodules submodule pulls code from elsewhere or runs a command when files are checked out. Plain git clone does not run repo code, but a later submodule update or checkout can fetch from the listed URL. Git LFS filters are common and not flagged.",
    docs: [{ title: "gitattributes", url: "https://git-scm.com/docs/gitattributes" }, { title: "gitmodules", url: "https://git-scm.com/docs/gitmodules" }],
    check(file) {
      const b = base(file.path);
      if (b === ".gitattributes") return lineScan(file, /\b(filter|diff|merge)=(?!lfs\b)\S+/);
      if (b === ".gitmodules") return lineScan(file, /^\s*url\s*=/);
      return [];
    },
  },
];

export const RULE_BY_ID = Object.fromEntries(RULES.map((r) => [r.id, r]));

function lev(a, b) {
  const d = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)]);
  for (let j = 1; j <= b.length; j++) d[0][j] = j;
  for (let i = 1; i <= a.length; i++) for (let j = 1; j <= b.length; j++)
    d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
  return d[a.length][b.length];
}
export function nearPopular(name) {
  const n = name.toLowerCase();
  if (POPULAR.includes(n) || NEIGHBOURS.has(n) || n.startsWith("@") || n.length > 60) return null;
  const flat = n.replace(/[-_.]/g, "");
  for (const p of POPULAR) {
    if (p.length < 5) continue;
    if (flat === p.replace(/[-_.]/g, "")) return p;
    const lim = p.length >= 9 ? 2 : 1;
    if (Math.abs(p.length - n.length) <= lim && lev(n, p) <= lim && n[0] === p[0]) return p;
  }
  return null;
}

export function makeFile(path, text, size, head, extra = {}) {
  let kind = classify(path);
  if (extra.vendor) kind = JS_EXT.has(ext(path)) ? "script" : "other";
  if (extra.disguised) kind = "script";
  return { path, kind, size: size ?? (text ? text.length : 0), head, text: text ?? "", lines: text == null ? [] : text.split(/\r\n|\r|\n/), ...extra };
}

// files: [{path, text?, size?, head?: number[]}]. text omitted for files that were not read.
// Special entries: {path, vendor: true, text} is a node_modules file the project loads (scanned as code);
// {path, vendorDir: {count, read, committed, scripted}} reports a node_modules directory; {path, symlink: target} reports a
// link; {path, unsafe: rawName} is an archive entry with an unsafe path; {path, disguised: true, text} is an image or
// font file whose contents are text (scanned as code).
export function scanFiles(files, rules = RULES) {
  const findings = [];
  for (const f of files) {
    if (isVendor(f.path) && !f.vendor && !f.vendorDir && f.unsafe === undefined) continue;
    const extra = {};
    for (const k of ["vendor", "vendorDir", "disguised"]) if (f[k]) extra[k] = f[k];
    for (const k of ["symlink", "unsafe"]) if (f[k] !== undefined) extra[k] = f[k];
    const file = makeFile(f.path, f.text, f.size, f.head, extra);
    for (const rule of rules) {
      let hits = [];
      try { hits = rule.check(file) || []; } catch { hits = []; }
      for (const h of hits) findings.push({ ruleId: rule.id, severity: h.severity || rule.severity, path: clean(file.path), line: h.line ?? 0, snippet: clean(h.snippet ?? ""),
        detail: clean((h.detail || "") + (file.vendor && !h.detail ? "committed dependency code" : "")) });
    }
  }
  findings.sort((a, b) => SEV_ORDER[a.severity] - SEV_ORDER[b.severity] || a.path.localeCompare(b.path) || a.line - b.line);
  return findings;
}

// coverage: { read, total, skipped: [{path, reason}], truncated: [{path, reason}], mode?: "folder" | "archive" | "github" }.
// "github" is the web page's partial read through the GitHub API; "archive" is a whole archive (including a GitHub
// tarball fetched by the command line). "skipped" and "truncated" are files that were not read in full; any of them
// makes the result incomplete.
export function coverageOf({ read = 0, total = 0, skipped = [], truncated = [], mode = "folder" } = {}) {
  const notRead = Math.max(0, total - read);
  return { read, total, notRead, skipped, truncated, mode, incomplete: skipped.length > 0 || truncated.length > 0 || read === 0 };
}
export function verdict(findings, cov) {
  const n = findings.length;
  const high = findings.filter((f) => f.severity === "high").length;
  const c = cov && "incomplete" in cov ? cov : cov ? coverageOf(cov) : null;
  const part = c ? [c.skipped.length && `${c.skipped.length} file${c.skipped.length === 1 ? " was" : "s were"} skipped`, c.truncated.length && `${c.truncated.length} ${c.truncated.length === 1 ? "was" : "were"} cut short`].filter(Boolean).join(" and ") : "";
  const scope = c ? ` in the ${c.read} file${c.read === 1 ? "" : "s"} read${c.notRead ? `; ${c.notRead} file${c.notRead === 1 ? " was" : "s were"} not read` : ""}` : "";
  const how = c && c.mode === "github" ? " From GitHub only setup, config and entry files are read; clone the repo and use the folder option to check every file." : "";
  const caveat = c && c.incomplete ? ` Some files the checks care about were not read in full${part ? " (" + part + ")" : ""}; they are listed below, so this covers less than the whole repo.` : "";
  if (!n) {
    const head = !c ? "Nothing from this list found. That is not a guarantee."
      : c.incomplete ? `Incomplete: nothing found${scope}${c.read === 0 ? " (no text files could be read)" : ""}. That is not a guarantee.`
      : `Nothing from this list found${scope}. That is not a guarantee.`;
    return { level: c && c.incomplete ? "partial" : "none", headline: head, body: "The rules look for known tricks, not every possible one. Run unknown code only in a disposable VM or container with no credentials." + caveat + how };
  }
  return { level: high ? "high" : "medium", headline: `Found ${n} thing${n === 1 ? "" : "s"} to look at${high ? `, ${high} of them high priority` : ""}.${c && c.incomplete ? ` Incomplete: ${c.read} file${c.read === 1 ? "" : "s"} read, ${c.notRead} not read.` : ""}`,
    body: "A finding is a reason to read that code, not proof of malware. Do not run npm install, npm run or open the folder in an editor until you have read the listed files." + caveat + how };
}

// ---- node_modules that is committed to the repo
const NODE_ROOT = /^(?:.*?\/)?node_modules(?=\/|$)/;
// Outermost node_modules directories among `paths`: [{ dir, count }].
export function nodeModulesDirs(paths) {
  const by = new Map();
  for (const p of paths) { const m = NODE_ROOT.exec(p); if (m) by.set(m[0], (by.get(m[0]) || 0) + 1); }
  return [...by].map(([dir, count]) => ({ dir, count }));
}
const BARE = /(?:\brequire\s*\(\s*|\bimport\s*\(\s*|\bfrom\s+|\bimport\s+)['"]([^'"\n]{1,200})['"]/g;
const BUILTIN = new Set("assert buffer child_process cluster console crypto dns events fs http http2 https module net os path perf_hooks process querystring readline stream string_decoder timers tls tty url util v8 vm worker_threads zlib".split(" "));
// Package roots in node_modules, built once per path list: Map("a/node_modules/name" -> [JS paths]). A file belongs to the
// innermost package it sits in, so a package never lists the code of its own nested dependencies.
const vendorIndexes = new WeakMap();
function vendorIndex(allPaths) {
  let idx = vendorIndexes.get(allPaths);
  if (idx) return idx;
  idx = new Map();
  for (const p of allPaths) {
    if (!JS_EXT.has(ext(p))) continue;
    const k = p.lastIndexOf("node_modules/"); if (k < 0 || (k > 0 && p[k - 1] !== "/")) continue;
    const parts = p.slice(k + 13).split("/"); const n = parts[0].startsWith("@") ? 2 : 1;
    if (parts.length <= n) continue;
    const root = p.slice(0, k + 13) + parts.slice(0, n).join("/") + "/";
    (idx.get(root) || idx.set(root, []).get(root)).push(p);
  }
  vendorIndexes.set(allPaths, idx);
  return idx;
}
// node_modules files that the given files load (one level; call again with the files you read to go deeper).
// files: [{path, text}], allPaths: every path in the repo (the same array each call), have: Set of paths already read.
export function vendorCandidates(files, allPaths, have = new Set(), cap = LIMITS.maxVendorFiles) {
  const chosen = []; const seen = new Set(have); const idx = vendorIndex(allPaths); const memo = new Map();
  for (const f of files) {
    if (!f.text || !JS_EXT.has(ext(f.path))) continue;
    const dir = f.path.includes("/") ? f.path.slice(0, f.path.lastIndexOf("/")) : "";
    for (const m of f.text.matchAll(BARE)) {
      if (chosen.length >= cap) return chosen;
      const spec = m[1];
      if (/^[./]/.test(spec) || spec.startsWith("node:") || BUILTIN.has(spec.split("/")[0])) continue;
      const key = dir + "\0" + spec;
      if (memo.has(key)) continue; memo.set(key, 1);
      const parts = spec.split("/"); const nameParts = spec.startsWith("@") ? 2 : 1;
      const name = parts.slice(0, nameParts).join("/"); const sub = parts.slice(nameParts).join("/").replace(/\.[cm]?[jt]s$/, "");
      for (let d = dir; ; d = d.slice(0, Math.max(0, d.lastIndexOf("/")))) {
        const root = (d ? d + "/" : "") + "node_modules/" + name + "/";
        const inPkg = idx.get(root);
        if (inPkg) {
          const rel = (p) => p.slice(root.length);
          const want = sub ? inPkg.filter((p) => rel(p).replace(/\.[cm]?[jt]s$/, "").replace(/\/index$/, "") === sub)
            : inPkg.filter((p) => !rel(p).includes("/") || /^(lib|dist|src)\/index\.[cm]?js$/.test(rel(p)))
              .sort((a, b) => (/^index\./.test(rel(b)) ? 1 : 0) - (/^index\./.test(rel(a)) ? 1 : 0) || a.localeCompare(b));
          for (const p of want.slice(0, 6)) if (!seen.has(p) && chosen.length < cap) { seen.add(p); chosen.push(p); }
          break;
        }
        if (!d) break;
      }
    }
  }
  return chosen;
}
// True when a package.json script, main or bin names a file inside this node_modules directory.
export function scriptsPointInto(files, dir) {
  return files.some((f) => f.text && /(^|\/)package\.json$/.test(f.path) && scriptTargets(f.text, f.path.includes("/") ? f.path.slice(0, f.path.lastIndexOf("/")) : "").some((t) => t.startsWith(dir + "/")));
}

// Which repo paths are worth reading through the GitHub API (web page). tree: [{path, size, type, mode?}].
// Returns {fetch, binaries, symlinks, skipped, vendorDirs, total}.
export function pickFiles(tree, { maxFiles = LIMITS.githubMaxFiles, maxBytes = LIMITS.githubFileBytes } = {}) {
  const all = tree.filter((t) => t.type === "blob");
  const symlinks = all.filter((t) => t.mode === "120000").map((t) => t.path);
  const links = new Set(symlinks);
  const blobs = all.filter((t) => !isVendor(t.path) && !links.has(t.path));
  const vendorDirs = nodeModulesDirs(all.map((t) => t.path).filter((p) => !inDir(p, ".git") || inDir(p, "node_modules")));
  const prio = (p) => {
    const k = classify(p), depth = p.split("/").length, b = base(p);
    if (k === "vscode" || k === "devcontainer") return 0;
    if (k === "pkg") return depth === 1 ? 1 : 3;
    if (k === "rc" || k === "env" || b === ".gitattributes" || b === ".gitmodules") return 2;
    if (k === "config") return 4;
    if (k === "ci" && /\.ya?ml$/.test(p)) return 5;
    if (k === "script" && depth === 1) return 6;
    if (k === "shell" && depth === 1) return 6;
    if (k === "lock" && depth === 1) return 7;
    if (b.toLowerCase() === "readme.md" && depth === 1) return 8;
    if (ext(p) === "svg") return 9;
    return -1;
  };
  const cand = blobs.map((t) => ({ ...t, p: prio(t.path) })).filter((t) => t.p >= 0).sort((a, b) => a.p - b.p || a.path.localeCompare(b.path));
  const svgs = []; const fetch = []; const skipped = [];
  for (const t of cand) {
    const cap = t.p === 7 ? LIMITS.maxTextBytes : maxBytes;
    if (t.size > cap) { skipped.push({ path: t.path, reason: `too large to read (${Math.round(t.size / 1000)} KB, limit ${Math.round(cap / 1000)} KB)` }); continue; }
    if (t.p === 9) { if (svgs.length >= LIMITS.maxSvgs) { skipped.push({ path: t.path, reason: `more than ${LIMITS.maxSvgs} SVG files; the rest were not read` }); continue; } svgs.push(t.path); }
    if (fetch.length >= maxFiles) { skipped.push({ path: t.path, reason: `file budget reached (${maxFiles} files)` }); continue; }
    fetch.push(t.path);
  }
  const binaries = blobs.filter((t) => { const e = ext(t.path); return BIN_EXEC.has(e) || e === "node"; });
  return { fetch, binaries, symlinks, skipped, vendorDirs, total: all.length };
}

// Script files named in package.json: scripts (node server/index.js, nodemon app.js ...), main and bin.
export function scriptTargets(pkgText, dir = "") {
  const pkg = parseJson(pkgText); const out = new Set();
  const join = (p) => { p = String(p).replace(/^\.\//, ""); if (!p.includes("..") && !p.startsWith("/") && /\.(?:[cm]?js|ts|py|sh)$/.test(p)) out.add((dir ? dir + "/" : "") + p); };
  for (const cmd of Object.values((pkg && pkg.scripts) || {})) {
    if (typeof cmd !== "string") continue;
    for (const m of cmd.matchAll(/(?:^|[\s&;|])(?:node|nodemon|ts-node|tsx|bun|deno run|python3?|sh|bash)\s+(?:-[-\w=]+\s+)*([\w@./-]+\.(?:[cm]?js|ts|py|sh))/g)) join(m[1]);
  }
  if (pkg && typeof pkg.main === "string") join(pkg.main);
  if (pkg && pkg.bin) for (const b of typeof pkg.bin === "string" ? [pkg.bin] : Object.values(pkg.bin)) if (typeof b === "string") join(b);
  return [...out];
}

// Accepts github.com/owner/repo, with an optional .git, trailing slash, ?query, #fragment, and /tree/<ref>[/<subpath>].
// Returns { owner, repo, rest } where rest is the path after /tree/ as segments (empty when the link names no ref),
// or { error } with a reason. Only github.com and www.github.com are accepted.
export function parseGithubUrl(input) {
  const raw = String(input || "").trim();
  if (!raw || /[\u0000-\u001f\u007f\\]/.test(raw)) return { error: "That does not look like a github.com/owner/repo address." };
  const m = /^(?:(https?):\/\/)?([^\/?#]+)(\/[^?#]*)?(?:\?[^#]*)?(?:#.*)?$/i.exec(raw);
  if (!m || !/^(?:www\.)?github\.com$/i.test(m[2])) return { error: "That does not look like a github.com/owner/repo address. Only github.com links can be read here." };
  const segs = (m[3] || "").split("/").filter((x) => x !== "");
  const dec = [];
  for (const sg of segs) { let d; try { d = decodeURIComponent(sg); } catch { return { error: "That address has an invalid escape sequence." }; } if (d === "." || d === ".." || /[\u0000-\u001f\u007f\\]/.test(d) || d.includes("..")) return { error: "That address contains a path that is not allowed." }; dec.push(d); }
  if (dec.length < 2) return { error: "That does not look like a github.com/owner/repo address." };
  const owner = dec[0]; const repo = dec[1].replace(/\.git$/i, "");
  if (!/^[A-Za-z0-9_.-]+$/.test(owner) || !/^[A-Za-z0-9_.-]+$/.test(repo) || !repo) return { error: "That does not look like a github.com/owner/repo address." };
  if (dec.length === 2) return { owner, repo, rest: [] };
  if (dec[2] === "tree" && dec.length >= 4) return { owner, repo, rest: dec.slice(3) };
  if (dec[2] === "tree") return { owner, repo, rest: [] };
  return { error: `That link points to ${clean("/" + dec.slice(2).join("/"))} inside the repository. Paste the repository address, or a /tree/<branch> link.` };
}

// A /tree/ link carries ref and subpath in one string. `known` is the list of branch and tag names that start with the first
// segment (from GitHub); the longest one that prefixes the path is the ref and the remainder is the subpath.
export function resolveRef(rest, known = []) {
  if (!rest.length) return { ref: null, subpath: "" };
  let n = 1;
  for (const k of known) { const parts = k.split("/"); if (parts.length > n && parts.length <= rest.length && parts.every((p, i) => p === rest[i])) n = parts.length; }
  return { ref: rest.slice(0, n).join("/"), subpath: rest.slice(n).join("/") };
}

// Findings grouped by rule, most severe group first: [{ rule, list, severity }].
export function report(findings) {
  const by = {}; for (const f of findings) (by[f.ruleId] ||= []).push(f);
  return Object.entries(by).map(([id, list]) => ({ rule: RULE_BY_ID[id], list, severity: list.reduce((m, f) => (SEV_ORDER[f.severity] < SEV_ORDER[m] ? f.severity : m), "low") }))
    .sort((a, b) => SEV_ORDER[a.severity] - SEV_ORDER[b.severity]);
}
