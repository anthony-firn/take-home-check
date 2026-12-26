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
  { id: "checkpoint", title: "Check Point Research, Caught in the Hook: RCE and API token exfiltration through Claude Code project files, CVE-2025-59536 and CVE-2026-21852 (25 Feb 2026)", url: "https://research.checkpoint.com/2026/rce-and-api-token-exfiltration-through-claude-code-project-files-cve-2025-59536/" },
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
  maxTotalTextBytes: 200_000_000, // all text read in one scan (keeps memory bounded on a folder of large files)
  maxListed: 500_000,             // entries counted in one scan; past this the scan stops and says so
  maxNameLength: 4096,            // longer archive entry names are treated as unsafe
  maxArchiveEntries: 100_000,
  downloadTimeoutMs: 120_000,
  maxScriptNesting: 16,           // a script word read as a script in turn (sh -c "…" inside sh -c "…"); deeper: Incomplete
  maxPm2Folders: 8,               // folders one pm2 JSON file's apps are followed from; more: Incomplete
  maxTargetRounds: 3,             // rounds of files named by files read as scripts (a pm2 file's apps, a require chain); more: Incomplete
  scriptWork: 8, scriptWorkBase: 65_536, // characters the script reader may read, in all its readings, per package.json:
                                  // 8 times the length of its scripts, plus 64 KB; past that: Incomplete
  pm2AppWork: 128,                // what following one pm2 app from one folder costs, out of 8 times the length of all the
                                  // package.json and pm2 files of a scan plus 64 KB; past that: Incomplete
  maxCandidateFolders: 64,        // folders a package.json's scripts name or reach, where the second reading looks words up
  maxLineMarks: 9,                // quotes or ` … ` the line-by-line reading takes as plain on one line; more: no such reading, Incomplete
};
const kb = (n) => Math.round(n / 1000);
export const limitText = {
  githubFileKB: kb(LIMITS.githubFileBytes), folderFileKB: kb(LIMITS.maxTextBytes), githubMaxFiles: LIMITS.githubMaxFiles,
  githubTargetFiles: LIMITS.githubTargetFiles, githubVendorFiles: LIMITS.githubVendorFiles, maxFolderFiles: LIMITS.maxFolderFiles,
  githubFixedRequests: LIMITS.githubFixedRequests, maxSvgs: LIMITS.maxSvgs, maxTotalTextMB: Math.round(LIMITS.maxTotalTextBytes / 1e6),
};

export const SEV_ORDER = { high: 0, medium: 1, low: 2 };
const LIFECYCLE = ["preinstall", "install", "postinstall", "prepare", "prepublish", "preprepare", "postprepare"];
// Build commands whose only repo code is the project's config files, which are scanned anyway.
const BENIGN_SCRIPT = /^(tsc( -b| --build)?|tsc -b && vite build|vite build|next build|ngcc)$/;
// Well-known setup commands that run code the repo supplies elsewhere: reported low, with where to look.
const INDIRECT_SCRIPT = [
  [/^(husky( install)?( \.husky)?|is-ci \|\| husky|simple-git-hooks|lefthook install)$/, "installs git hooks from the repo, which run when you commit; read them first"],
  [/^prisma generate$/, "runs the generator commands named in schema.prisma"],
  [/^patch-package$/, "applies the repo's patches to installed packages"],
  [/^node-gyp rebuild$/, "compiles binding.gyp, which can run shell commands"],
];
const RUN_SCRIPT = /^(?:npm|pnpm|yarn|bun)(?:\s+run(?:-script)?)?\s+([\w:.-]+)\s*$/;
// What a script really runs: follow "npm run X" to the end of the chain, so a wrapper cannot hide the command (no cap: a
// script already on the chain ends it, so a loop stops).
function resolveScript(scripts, cmd) {
  const chain = []; let c = String(cmd).trim();
  for (let m; (m = RUN_SCRIPT.exec(c)) && typeof scripts[m[1]] === "string" && !chain.includes(m[1]);) { chain.push(m[1]); c = scripts[m[1]].trim(); }
  return { cmd: c, chain };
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
// Path tests ignore case: macOS and Windows open .VSCode/Tasks.json and Package.json as .vscode/tasks.json and package.json.
const inDir = (p, d) => { p = p.toLowerCase(); return p === d || p.startsWith(d + "/") || p.includes("/" + d + "/"); };
const JS_EXT = new Set(["js", "mjs", "cjs", "ts", "mts", "cts", "jsx", "tsx"]);
export const isVendor = (p) => inDir(p, "node_modules");
export const isGitDir = (p) => inDir(p, ".git");
// Files inside a .git folder that make git run commands: config files and hooks (and a .git file or a commondir file
// that points elsewhere).
const GIT_POINTERS = new Set(["config", "config.worktree", "commondir"]);
export function isGitControl(p) {
  const parts = p.toLowerCase().split("/"), at = parts.indexOf(".git"), n = parts.length;
  if (at < 0) return false;
  return at === n - 1 || GIT_POINTERS.has(parts[n - 1]) || (parts[n - 2] === "hooks" && at < n - 2);
}
// The hook names git runs (githooks(5)). Outside a .git folder only these count, so a hooks/ folder of React hooks doesn't.
const GIT_HOOKS = new Set(("applypatch-msg pre-applypatch post-applypatch pre-commit pre-merge-commit prepare-commit-msg commit-msg post-commit " +
  "pre-rebase post-checkout post-merge pre-push pre-receive update proc-receive post-receive post-update reference-transaction " +
  "push-to-checkout pre-auto-gc post-rewrite sendemail-validate fsmonitor-watchman p4-changelist p4-prepare-changelist " +
  "p4-post-changelist p4-pre-submit post-index-change").split(" "));
// Folders outside .git that git would take as a git folder: a bare repository committed as ordinary files, or the target
// of a .git file. Git needs HEAD plus objects/ and refs/ (or a commondir file) there, and reads config and hooks/ from it.
// Two of these marks make a folder count ("" is the top folder). paths: every listed path, in any case.
export function gitFolders(paths) {
  const marks = new Map();
  const mark = (parts, end, bit) => { const d = parts.slice(0, end).join("/"); marks.set(d, (marks.get(d) || 0) | bit); };
  for (const path of paths) {
    const parts = path.toLowerCase().split("/"), n = parts.length, b = parts[n - 1];
    if (parts.includes(".git")) continue; // a real .git folder: isGitControl reads it
    if (b === "head") mark(parts, n - 1, 1); else if (b === "config") mark(parts, n - 1, 2); else if (b === "commondir") mark(parts, n - 1, 4);
    if (n >= 2 && parts[n - 2] === "hooks" && GIT_HOOKS.has(b)) mark(parts, n - 2, 8);
    for (let i = Math.max(0, n - 5); i < n - 1; i++) { // objects/ab/cdef, objects/pack/x, refs/heads/main, refs/remotes/o/main
      if (parts[i] === "objects") mark(parts, i, 16); else if (parts[i] === "refs") mark(parts, i, 32);
    }
  }
  const out = new Set();
  for (const [d, m] of marks) { let c = 0; for (let v = m; v; v &= v - 1) c++; if (c >= 2) out.add(d); }
  return out;
}
// The config, commondir and hook files (by git's hook names) of one of those folders.
export function inGitFolder(p, folders) {
  if (!folders.size) return false;
  const parts = p.toLowerCase().split("/"), n = parts.length;
  if (GIT_POINTERS.has(parts[n - 1]) && folders.has(parts.slice(0, n - 1).join("/"))) return true;
  return n >= 2 && parts[n - 2] === "hooks" && GIT_HOOKS.has(parts[n - 1]) && folders.has(parts.slice(0, n - 2).join("/"));
}
// Anything directly inside one of those folders (a link there is followed by git).
export const inGitFolderDir = (p, folders) => { const l = p.toLowerCase(), at = l.lastIndexOf("/"); return folders.has(at < 0 ? "" : l.slice(0, at)); };
// Where a gitdir: or commondir value points, resolved by name only (nothing on disk is consulted). Relative values count
// from the folder of the file that holds them, as git does.
function resolvePointer(fromDir, value) {
  const v = value.replace(/\\/g, "/"), root = /^([A-Za-z]:)?\//.exec(v);
  const out = [];
  for (const s of (root ? v.slice(root[0].length) : (fromDir ? fromDir + "/" : "") + v).split("/")) {
    if (s === "" || s === ".") continue;
    if (s !== "..") out.push(s); else if (out.length && out[out.length - 1] !== "..") out.pop(); else if (!root) out.push("..");
  }
  return (root ? root[0] : "") + out.join("/");
}
// git's own layouts: a .git folder, or a submodule's or worktree's folder inside one.
function intoGitFolder(resolved) {
  const parts = resolved.toLowerCase().split("/"), at = parts.lastIndexOf(".git");
  return at >= 0 && (at === parts.length - 1 || (["modules", "worktrees"].includes(parts[at + 1]) && parts.length > at + 2));
}
const ARCHIVE_EXT = new Set(["zip", "tar", "tgz", "gz", "7z", "rar", "xz", "bz2", "tbz2", "txz", "zst"]);
export const isArchivePath = (p) => ARCHIVE_EXT.has(ext(p));

// Settings files whose commands an AI coding tool runs (hooks, a status line, MCP servers): Claude Code, Cursor and Gemini
// CLI. VS Code's .vscode/mcp.json is read with the rest of .vscode.
const JETBRAINS_RUN = /(?:^|\/)\.run\/[^/]+\.run\.xml$/; // run configurations shared outside .idea
const AGENT_FILES = /(?:^|\/)(?:\.mcp\.json|\.claude\/settings(?:\.local)?\.json|\.cursor\/(?:mcp|hooks)\.json|\.gemini\/settings\.json)$/;
export function classify(path) {
  const p = path.toLowerCase(), b = base(p), e = ext(p);
  if (isGitControl(p)) return "gitmeta";
  if (b === "package.json") return "pkg";
  if (/^(package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lock)$/.test(b)) return "lock";
  if (/^\.(npm|yarn)rc(\.ya?ml)?$/.test(b)) return "rc";
  if (/^\.env(\.[\w.-]+)?$|^[\w.-]*\.env$/.test(b)) return "env";
  if (inDir(p, ".githooks") || inDir(p, ".husky") || inDir(p, ".git-hooks")) return "shell"; // hook scripts, often without an extension
  if (e === "gyp" || e === "gypi") return "gyp"; // node-gyp build files: npm builds a root binding.gyp on install
  // Files a tool runs commands from: AI coding tool settings, and JetBrains IDE run configurations (.idea/*.xml).
  if (AGENT_FILES.test(p) || (inDir(p, ".idea") && e === "xml") || JETBRAINS_RUN.test(p)) return "tool";
  if (b === "makefile" || b === "gnumakefile" || e === "mk") return "shell"; // make runs each recipe line with sh
  if (/\.config\.[cm]?[jt]s$/.test(b) || /^\.?(eslint|babel|postcss|prettier|stylelint|mocha|lintstaged|commitlint)rc(\.[cm]?js)?$/.test(b)) return "config";
  if (inDir(p, ".vscode") || e === "code-workspace") return "vscode";
  if (inDir(p, ".devcontainer") || b === ".devcontainer.json") return "devcontainer";
  if (p.startsWith(".github/") || p.includes("/.github/")) return "ci";
  if (JS_EXT.has(e)) return "script";
  if (["sh", "bash", "zsh", "bat", "cmd", "ps1", "py", "rb"].includes(e)) return "shell";
  if (["md", "txt"].includes(e)) return "doc";
  return "other";
}
const isCodeKind = (k) => k === "script" || k === "config" || k === "shell";
// Dockerfiles are read as text too (Dockerfile, Dockerfile.dev, app.dockerfile, Containerfile): no rule reads them for
// commands, but one that copies an example .env file names it (quietFiles).
const DOCKERFILE = /^(?:docker|container)file(?:\.[\w.-]+)?$|\.(?:docker|container)file$/i;
export const isTextPath = (p) => TEXT_EXT.has(ext(p)) || DOCKERFILE.test(base(p)) || classify(p) !== "other";
// Files that npm, VS Code, git or a dev container act on by themselves. They are read first and regardless of the file cap.
const SETUP_KINDS = new Set(["pkg", "vscode", "devcontainer", "rc", "config", "gyp", "gitmeta", "tool"]);
export const isSetupPath = (p) => SETUP_KINDS.has(classify(p)) || /(^|\/)\.(githooks|husky|git-hooks)\/|(^|\/)\.git(attributes|modules)$|(^|\/)(\.pnpmfile\.[cm]js|pnpm-workspace\.ya?ml|makefile|gnumakefile|[^/]*\.mk)$/.test(p.toLowerCase());

// True when the first bytes of a file named like an image or font are plain text rather than that format.
export function disguisedAsset(path, head) {
  const magic = ASSET_MAGIC[ext(path)];
  if (!magic || !head || head.length < 8) return false;
  if (magic.some((m) => m.every((b, i) => head[i] === b))) return false;
  if (String.fromCharCode(...Array.from(head).slice(0, LFS_POINTER.length)) === LFS_POINTER) return false; // Git LFS pointer
  return textHead(head);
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

// re is a RegExp, or a function (line, index) => { index } | null for checks a single regex would make slow. Keeps up to
// LIMITS.maxPerRuleFile hits of each severity make gives (none: the rule's own), so lower ones never use up the limit
// before a more severe one; it reads on to the end unless that many are high, or there is no make to rate them.
const PER_RULE = () => new Map(); // severity -> hits kept
const keepHit = (per, sev) => { const n = per.get(sev) || 0; if (n >= LIMITS.maxPerRuleFile) return false; per.set(sev, n + 1); return true; };
function lineScan(file, re, make, skip) {
  const hits = [], per = PER_RULE(); const g = typeof re === "function" ? { exec: re } : new RegExp(re.source, re.flags.replace("g", ""));
  const lines = file.lines;
  for (let i = 0; i < lines.length; i++) {
    if (skip && skip.test(lines[i])) continue;
    const m = g.exec(lines[i], i);
    if (!m) continue;
    const x = make ? make(m, lines[i], i) : {};
    if (!keepHit(per, x.severity)) { if (!make || x.severity === "high") break; continue; }
    hits.push({ line: i + 1, snippet: snippetOf(lines[i], m.index), ...x });
  }
  return hits;
}
// First run of base64-alphabet characters at least n long (linear: a regex with {300,} retries from every start).
function longRun(l, n) { for (const m of l.matchAll(/[A-Za-z0-9+\/]+/g)) if (m[0].length >= n) return m; return null; }
// Reads JavaScript-like text left to right, from where the last call stopped (w.i, in state w.s), up to index `to`, and
// returns the state there: "" in code, a quote character inside that string or template, "*" inside a block comment,
// "/" in a // comment, "r" or "[" in a regex literal. A backslash skips the next character, except in comments. A / starts
// a regex only after ( , = : [ ! & | ? { or ;, where JavaScript allows nothing else; elsewhere (after ), an identifier, a
// line start) it is taken as division, so a quote in such a regex can still mislead it, unless w.rx is set: then every
// such / starts a regex (the other way to read it). Callers only use it to rate a line lower when it agrees. Past 32
// nested ${ } it returns "?" from there on, which no caller takes for a comment, a string or a template: nothing is
// rated lower. Forward-only: linear on any input.
function lexTo(l, w, to) {
  let { i, s, p = "", rx = false } = w; // p: the last character of code before i, outside comments
  const t = (w.t ||= []); // brace depth inside each open ${ } of a template, innermost last: code there, template after
  for (; i < to && s !== "/" && s !== "?"; i++) {
    const ch = l[i];
    if (s === "*") { if (ch === "*" && l[i + 1] === "/") { s = ""; i++; } }
    else if (s === "`" && ch === "$" && l[i + 1] === "{") { if (t.length >= 32) { s = "?"; break; } t.push(0); s = ""; p = "{"; i++; } // capped: state is copied per line
    else if (!s && t.length && (ch === "{" || ch === "}")) { if (ch === "{") { t[t.length - 1]++; p = "{"; } else if (t[t.length - 1]-- === 0) { t.pop(); s = "`"; } else p = "}"; }
    else if (ch === "\\") { i++; if (!s) p = "x"; }
    else if (s === "r" || s === "[") { if (ch === "[" || ch === "]") s = ch === "[" ? "[" : "r"; else if (s === "r" && ch === "/") { s = ""; p = "x"; } }
    else if (s) { if (ch === s) { s = ""; p = "x"; } }
    else if (ch === "'" || ch === '"' || ch === "`") s = ch;
    else if (ch === "/" && (l[i + 1] === "*" || l[i + 1] === "/")) s = l[++i];
    else if (ch === "/" && (rx || (p && "(,=:[!&|?{;".includes(p)))) s = "r";
    else if (ch !== " " && ch !== "\t") p = ch;
  }
  w.i = i; w.s = s; w.p = p; return s;
}
// JSX in a .js file (Next.js and Create React App put it there): an element that opens where an expression starts (after
// = ( , : ? & | ! { } [ ; ) / + - * % ~ ^ => ..., a keyword such as return or default, or at the start of a line) and is closed somewhere in the file
// (</h1>, </>) or closes itself (<Card />). A fragment (<>) counts when an element, { or a word follows it. A tag inside a string ("<tag>...</tag>" in a parser, "<b/> <i>" in HTML) opens
// after a quote or another tag, so it doesn't count. Two linear passes; each [^<>]* run stops at the next < or >.
const JSX_OPEN = /(?:^|[=(,:?&|!{}\[;)\/+*%~^-]|=>|\.\.\.|\b(?:return|yield|await|void|typeof|delete|in|of|case|throw|else|do|default))[ \t]*<\s*(?:([A-Za-z][\w.:-]*)(?=[\s>\/])|>(?=\s*(?:[<{\w]|$)))/gm;
const JSX_SELF = /<\s*[A-Za-z][\w.:-]*(?:\s[^<>]*)?\/>/y;
function hasJsx(text) {
  const closed = new Set(); for (const m of text.matchAll(/<\/\s*([A-Za-z][\w.:-]*)?\s*>/g)) closed.add(m[1] || "");
  for (const m of text.matchAll(JSX_OPEN)) { JSX_SELF.lastIndex = m.index + m[0].indexOf("<"); if (closed.has(m[1] || "") || JSX_SELF.test(text)) return true; }
  return false;
}
// First padding gap on a line: 60+ columns of whitespace between two visible characters, or 150+ columns before the
// first one (a line that looks empty). A tab counts as 4 columns, as editors show it. Linear: one pass over the runs.
function gapOf(l) {
  for (const m of l.matchAll(/\s{15,}/g)) {
    const e = m.index + m[0].length; if (e >= l.length) break;
    let tabs = 0; for (let j = m.index; j < e; j++) if (l[j] === "\t") tabs++;
    if (m[0].length + 3 * tabs >= (m.index === 0 ? 150 : 60)) return { index: m.index, end: e };
  }
  return null;
}
// True when what follows a padding gap (at index k) can only be comment text: the line is a // comment line, or a line
// starting with * inside a JSDoc-style block comment (inBlock), or the gap ends in a // that every reading of the line
// (realComment) has start a comment (after a regex such as /x<gap>// it is code: the regex ends at the first /); and the rest has
// nothing that could close a string, template, regex or block comment, or run anything (no quotes, slashes, brackets,
// $, ; or new/await/import...). When nothing before the gap is a /, \ or backtick (so no regex, escape or template can
// mislead the reader) and every reading of the line (realComment) has the // start a comment in code, only what could
// leave a string, template, regex or comment is checked: brackets and words in "// (see below)" or "// require a URI"
// can't run there. U+2028 and U+2029 end a // comment for JavaScript, so a line with one never qualifies.
function commentAfterGap(l, k, inBlock, realComment = () => false) {
  let rest = l.slice(k);
  if (/[\u2028\u2029]/.test(l)) return false;
  if (rest.startsWith("//")) { rest = rest.slice(2); if (!realComment(k)) return false; if (!/[\/\\`]/.test(l.slice(0, k))) return /^[^'"`\/\\${}]*$/.test(rest); }
  else if (!/^\s*\/\//.test(l) && !(/^\s*\*/.test(l) && inBlock(k))) return false;
  return plainAfterGap(rest);
}
export const TEMPLATE_HINT = "inside a template string: if this is aligned text such as SQL, check whether the string is ever executed (Function, eval, vm, exec) before trusting it";
// Text that can't close a string, template, regex or comment, or run anything: no quotes, slashes, brackets, $ or ;, and
// none of new, await, yield, import, require, eval or delete.
const plainAfterGap = (rest) => /^[^'"`\/\\$(){}\[\];\u2028\u2029]*$/.test(rest) && !/\b(?:new|await|yield|import|require|eval|delete)\b/.test(rest);
const lineOfText = (lines, needle) => { const i = lines.findIndex((l) => l.includes(needle)); return i < 0 ? 1 : i + 1; };
// A number (of any length, as JSON.parse takes it), true, false or null, at lastIndex.
const JSON_WORD = /-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|null/y;
// Tolerant JSON/JSONC parser (what VS Code reads): comments, trailing commas, a BOM, and the usual string escapes.
// Returns { value, lines } where lines.get(object)[key] is the 1-based line of that key, or null when it cannot parse.
// It reads everything JSON.parse does, so a file it can't read is not tried again with JSON.parse (which on 1.5 MB of
// "[" takes about 9 times as long as on 375 KB).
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
  // Explicit stack, no recursion: nesting depth is limited only by memory, never by the call stack. The values read so
  // far sit in one flat list (vals; in an object, a key, its line and its value), and an array or object is made when
  // it closes, from its part of that list; for each open level, kinds (1 for an object, 0 for an array) and starts (where
  // its part of vals starts) are typed arrays, which the garbage collector doesn't read. So nesting left open ("[[[" or
  // "[1,[1,") makes no object a level: two objects a level made 1.5 MB of "[" take 0.3 s, 5 to 10 times as long as 375 KB,
  // as the garbage collector's work on millions of live objects grows faster than the input.
  let kinds = new Uint8Array(64), starts = new Uint32Array(64), depth = 0, mode = "value", root, done = false; const vals = [];
  const open = (obj) => {
    if (depth === kinds.length) { const k = new Uint8Array(2 * depth), s = new Uint32Array(2 * depth); k.set(kinds); s.set(starts); kinds = k; starts = s; }
    kinds[depth] = obj; starts[depth++] = vals.length; mode = obj ? "key" : "elem";
  };
  const complete = (v) => { if (!depth) { root = v; done = true; } else { vals.push(v); mode = "after"; } };
  const close = () => {
    const obj = kinds[--depth], s = starts[depth]; let c;
    if (!obj) c = vals.slice(s);
    else {
      c = {}; const at = {}; lines.set(c, at);
      for (let k = s; k < vals.length; k += 3) { Object.defineProperty(c, vals[k], { value: vals[k + 2], enumerable: true, writable: true, configurable: true }); at[vals[k]] = vals[k + 1]; }
    }
    vals.length = s; complete(c);
  };
  try {
    while (!done) {
      ws(); const c = src[i], obj = depth > 0 && kinds[depth - 1] === 1;
      if (mode === "value") {
        if (c === "{") { i++; open(1); }
        else if (c === "[") { i++; open(0); }
        else if (c === '"') complete(str());
        else { JSON_WORD.lastIndex = i; const m = JSON_WORD.exec(src); if (!m) fail(); i = JSON_WORD.lastIndex; complete(JSON.parse(m[0])); }
      } else if (mode === "key") {
        if (c === "}") { i++; close(); }
        else if (c === '"') { const at = line; vals.push(str(), at); ws(); if (src[i] !== ":") fail(); i++; mode = "value"; }
        else fail();
      } else if (mode === "elem") {
        if (c === "]") { i++; close(); } else mode = "value";
      } else { // after a value
        if (c === ",") { i++; mode = obj ? "key" : "elem"; }
        else if (c === (obj ? "}" : "]")) { i++; close(); }
        else fail();
      }
    }
    ws(); if (i < src.length) fail();
    return { value: root, lines };
  } catch { return null; }
}
// package.json: what npm reads is strict JSON, so try that first; JSONC only as a fallback.
const parseJson = (t) => { try { return JSON.parse(t); } catch { const r = parseJsonc(t); return r ? r.value : null; } };
// Last-resort text for pattern matching when a JSON-like file will not parse: string escapes decoded, comments kept.
// Block comments removed (their newlines kept so line numbers hold); linear, unlike a lazy regex on an unclosed "/*".
function stripBlockComments(t) {
  let out = "", at = 0, nl = -2; // nl: the next newline at or after the current comment (found once, reused)
  for (;;) {
    const a = t.indexOf("/*", at); if (a < 0) return out + t.slice(at);
    const b = t.indexOf("*/", a + 2); if (b < 0) return out + t.slice(at);
    if (nl !== -1 && nl < a) nl = t.indexOf("\n", a);
    let lines = 0; while (nl !== -1 && nl < b) { lines++; nl = t.indexOf("\n", nl + 1); }
    out += t.slice(at, a) + " " + "\n".repeat(lines); at = b + 2;
  }
}
// \uXXXX and \/ decoded (a decoded line break splits the line). Written into one buffer, as decodeLine says why.
const decodeEscapes = (t) => decodeLine(t, "text");
// A file with nothing to decode or strip keeps its own lines: splitting it again would make a string for every line.
const fallbackLines = (file) => { const t = stripBlockComments(decodeEscapes(file.text)); return t === file.text ? file.lines : t.split(/\r\n|\r|\n/); };
const lineIn = (file, parsed, obj, key) => (parsed && parsed.lines.get(obj) && parsed.lines.get(obj)[key]) || lineOfText(file.lines, `"${key}"`);

// Commands stored as escaped strings in JSON (package.json, .vscode, dev container and AI tool settings) or XML (JetBrains
// run configurations): \u007c is |, &amp;&amp; is &&, and a line break (\n, &#10;) ends a command as ; does. Each line is
// decoded on its own, so line numbers hold; null when the file holds no such escape. The decoded text is never longer
// than the line, and is written into one buffer: building it from many small strings slows down faster than its input.
const UTF16 = new TextDecoder("utf-16le");
const isHex = (c) => (c >= 48 && c <= 57) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102);
const XML_NAMED = [["&amp;", 38], ["&lt;", 60], ["&gt;", 62], ["&quot;", 34], ["&apos;", 39]];
let decodeBuf = new Uint16Array(4096);
const MAY_ESCAPE = { json: /\\[\\nr\/uxU]/, xml: /&(?:amp|lt|gt|quot|apos|#)/, text: /\\[u\/]/ };
// mode "json" (also YAML's \xHH and \UXXXXXXXX) and "xml": commands, with a line break written as "; ". mode "text": only \uXXXX and \/,
// a decoded line break kept (decodeEscapes).
function decodeLine(l, mode) {
  if (!MAY_ESCAPE[mode].test(l)) return l; // nothing to decode: no buffer
  if (decodeBuf.length < l.length) decodeBuf = new Uint16Array(Math.max(l.length, 2 * decodeBuf.length));
  const out = decodeBuf, xml = mode === "xml", text = mode === "text"; let o = 0, changed = false; // one buffer for every line: the string is copied out of it below
  const put = (v) => { changed = true; if (!text && (v === 10 || v === 13)) { out[o++] = 59; out[o++] = 32; } else if (v > 0xffff) { v -= 0x10000; out[o++] = 0xd800 + (v >> 10); out[o++] = 0xdc00 + (v & 0x3ff); } else out[o++] = v; };
  for (let i = 0; i < l.length; i++) {
    const c = l.charCodeAt(i);
    if (!xml && c === 92) { // \n \r \/ \uXXXX \xHH, and \\ (a backslash, so the next character is not an escape)
      const d = l.charCodeAt(i + 1);
      if (d === 117 && isHex(l.charCodeAt(i + 2)) && isHex(l.charCodeAt(i + 3)) && isHex(l.charCodeAt(i + 4)) && isHex(l.charCodeAt(i + 5))) { put(parseInt(l.slice(i + 2, i + 6), 16)); i += 5; continue; }
      if (d === 85 && !text && /^[0-9a-fA-F]{8}$/.test(l.slice(i + 2, i + 10))) { const v = parseInt(l.slice(i + 2, i + 10), 16); if (v <= 0x10ffff) { put(v); i += 9; continue; } } // YAML's \UXXXXXXXX
      if (d === 47) { put(47); i++; continue; }
      if (!text) {
        if (d === 92) { out[o++] = 92; i++; continue; }
        if (d === 110 || d === 114) { put(10); i++; continue; }
        if (d === 120 && isHex(l.charCodeAt(i + 2)) && isHex(l.charCodeAt(i + 3))) { put(parseInt(l.slice(i + 2, i + 4), 16)); i += 3; continue; } // YAML's \xHH
      }
    } else if (xml && c === 38) { // &amp; &lt; &gt; &quot; &apos; &#NNN; &#xHHH;
      const named = XML_NAMED.find(([e]) => l.startsWith(e, i));
      if (named) { put(named[1]); i += named[0].length - 1; continue; }
      if (l.charCodeAt(i + 1) === 35) {
        const x = l.charCodeAt(i + 2) === 120 || l.charCodeAt(i + 2) === 88, from = i + (x ? 3 : 2);
        let j = from; while (j < from + (x ? 6 : 7) && (x ? isHex(l.charCodeAt(j)) : l.charCodeAt(j) >= 48 && l.charCodeAt(j) <= 57)) j++;
        const v = j > from && l.charCodeAt(j) === 59 ? parseInt(l.slice(from, j), x ? 16 : 10) : -1;
        if (v >= 0 && v <= 0x10ffff) { put(v); i = j; continue; }
      }
    }
    out[o++] = c;
  }
  return changed ? UTF16.decode(out.subarray(0, o)) : l;
}
function decodedCommands(file) {
  const xml = /\.(?:xml|iml)$/.test(file.lpath);
  if (!xml && !["pkg", "vscode", "devcontainer", "tool"].includes(file.kind)) return null;
  let changed = false;
  const lines = file.lines.map((l) => { const d = decodeLine(l, xml ? "xml" : "json"); if (d !== l) changed = true; return d; });
  return changed ? lines : null;
}
// A downloader followed within 400 characters by a pipe or && into a shell or interpreter, or an encoded PowerShell command.
// Two regexes walked forward together: one regex with a 400-character lazy gap retried from every "curl" is slow on hostile lines.
const FETCHER = /\b(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b/gi;
const RUNNER = /\|\s*(?:sudo\s+)?(?:(?:ba|z|da)?sh|node|python3?|perl|ruby|iex|Invoke-Expression)\b|(?:&&|;)\s*(?:(?:(?:ba|z)?sh|node|python3?|chmod|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|msiexec|start|nohup)\b|\.\/)|\|\s*cmd\b/gi;
const ENCODED_PS = /-(?:enc|EncodedCommand)\s+[A-Za-z0-9+\/=]{20,}|\biex\s*\(\s*(?:iwr|irm|\(?New-Object)/i;
// A download whose output is the program: sh -c, eval, node -e, python -c and the like on "$(curl ...)", $$(curl ...) in
// a Makefile or `curl ...`, a shell or interpreter reading <(curl ...) or <(wget ...), and one reading a herestring of a
// download (source /dev/stdin <<< "$(curl ...)", bash <<< "$(curl ...)"). Every part is bounded.
const RUN_TEXT = String.raw`\b(?:ba|z|da|k)?sh\s+(?:-[a-zA-Z]{1,10}\s+){0,6}-[a-zA-Z]{0,10}c\s*|\beval\s+|\b(?:node|deno|bun)\s+(?:-e|--eval|-p|--print)\s*|\bpython[\d.]{0,4}\s+-c\s*|\b(?:perl|ruby)\s+-e\s*`;
const READS_STDIN = String.raw`(?:\b(?:(?:ba|z|da|k)?sh|source|node|python[\d.]{0,4}|perl|ruby)|(?:^\s*|[;&|(]\s*)\.)\s+(?:(?:-[^\s<]{1,20}|\/dev\/stdin)\s+){0,6}`;
const SUBST = String.raw`\\?["']?(?:\$\$?\(|` + "`" + String.raw`)\s*(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b`;
const SUBST_RUN = new RegExp(String.raw`(?:${RUN_TEXT}|${READS_STDIN}<<<\s*)${SUBST}|${READS_STDIN}<\(\s*(?:curl|wget)\b`, "i");
// A download kept in a shell variable and run as code later on the same line: X=$(curl ...); sh -c "$X", also with eval,
// a herestring or echo "$X" | sh. The assignments are collected in one pass, and the commands that run a variable are
// matched against them in a second.
const SUBST_ASSIGN = new RegExp(String.raw`\b([A-Za-z_]\w{0,40})=${SUBST}`, "gi");
const RUNS_VAR = new RegExp(String.raw`(?:${RUN_TEXT}|${READS_STDIN}<<<\s*)\\?["']?\$\$?\{?([A-Za-z_]\w{0,40})|\b(?:echo|printf)\s+(?:-\w{1,3}\s+)?\\?["']?\$\$?\{?([A-Za-z_]\w{0,40})\}?\\?["']?\s*\|\s*(?:sudo\s+)?(?:(?:ba|z|da|k)?sh|node|python[\d.]{0,4}|perl|ruby)\b`, "gi");
function substVar(line) {
  SUBST_ASSIGN.lastIndex = 0; let names = null, first = null, m;
  while ((m = SUBST_ASSIGN.exec(line))) { names ??= new Map(); first ??= m; if (!names.has(m[1])) names.set(m[1], m); } // no cap: a cap would let one name hide behind others
  if (!names) return null;
  RUNS_VAR.lastIndex = first.index;
  while ((m = RUNS_VAR.exec(line))) { const a = names.get(m[1] ?? m[2]); if (a && a.index < m.index) return a; }
  return null;
}
function downloadThenRun(line) {
  FETCHER.lastIndex = 0; let r = null, f, saw = false;
  while ((f = FETCHER.exec(line))) {
    saw = true;
    const end = f.index + f[0].length;
    if (!r || r.index < end) { RUNNER.lastIndex = end; if (!(r = RUNNER.exec(line))) break; }
    if (r.index - end <= 400) return f;
    FETCHER.lastIndex = Math.max(FETCHER.lastIndex, r.index - 420); // no downloader before this can reach the next runner
  }
  return (saw && (SUBST_RUN.exec(line) || substVar(line))) || ENCODED_PS.exec(line);
}
// Lines continued with a backslash (as sh and make read them) joined onto the first one, which carries the finding; the
// lines joined in are left empty so line numbers stay. At most 50 lines or 8,000 characters in one join. null: none.
const CONTINUED = /\\[ \t]*$/;
function joinContinued(lines) {
  let out = null;
  for (let i = 0; i < lines.length; i++) {
    if (!CONTINUED.test(lines[i]) || i + 1 >= lines.length) continue;
    out ??= lines.slice();
    let joined = lines[i].replace(CONTINUED, ""), j = i;
    while (CONTINUED.test(lines[j]) && j + 1 < lines.length) { j++; joined += " " + lines[j].trimStart().replace(CONTINUED, ""); out[j] = ""; }
    out[i] = joined; i = j;
  }
  return out;
}
const FETCH_CMD = /\b(curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod|certutil|bitsadmin)\b/i;
const SHELL_CALL = /\b(child_process|execSync|spawnSync|exec\(|spawn\(|eval\(|new Function|atob\(|base64|\|\s*(ba|z)?sh\b|\bnode\s+-e|\bpython3?\s+-c)/i;
const CONFIG_IMPORT_RUNS_SRC = String.raw`\b(?:require\s*\(\s*['"](?:node:)?child_process['"]\s*\)|from\s+['"](?:node:)?child_process['"]|import\s*\(\s*['"](?:node:)?child_process['"]\s*\)|(?:execSync|spawnSync|execFileSync)\s*\()|(?<![\w.$])eval\s*\(|new\s+Function\b`;
const NETWORK = /\b(fetch\s*\(|axios|XMLHttpRequest|https?\.(get|request)\s*\(|require\(\s*['"](node:)?https?['"]\s*\)|from\s+['"](node:)?https?['"]|import\s*\(\s*['"](node:)?https?['"]\s*\)|got\s*\(|node-fetch|WebSocket\s*\()/;
// .exec( counts unless its receiver is plainly a regular expression (/x/g.exec, re.exec, urlRegex.exec, NAME_RE.exec):
// RegExp's exec runs nothing, and child_process's exec needs child_process named somewhere, which counts by itself.
const RUNS_STRINGS = /(?<![\w.$])eval\s*(?:\?\.\s*)?\(|\(\s*0\s*,\s*eval\s*\)|globalThis\.eval|new\s+Function|(?<![\w.$])Function\s*\(\s*['"`]|child_process|execSync|(?<!\/[dgimsuvy]{0,8}|(?<![\w$])(?:re|rx|regex|regexp|pattern)|[a-z\d_$](?:Re|RE|Rx|Regex|RegExp|Regexp|REGEX|Pattern|PATTERN))\.exec\(|(?<![\w.])exec\s*\(|vm\.run/;
// A regex-looking name that the file sets to something other than a regex (re = require(…), urlPattern = { exec: eval })
// makes .exec( count again. The lookahead takes the spaces itself, so it cannot backtrack into "re = /x/" and match.
const EXEC_ALIAS = /(?<![\w$.])(?:re|rx|regex|regexp|pattern|[\w$]*[a-z\d_$](?:Re|RE|Rx|Regex|RegExp|Regexp|REGEX|Pattern|PATTERN))\s*=(?![=>])(?!\s*(?:\/|(?:new\s+)?RegExp\b))/;
// See base64-decode: eight or more numbers in one fromCharCode/fromCodePoint call. Linear: every part is bounded.
const CHAR_CODES = /\bfromC(?:harCode|odePoint)\s*(?:['"`]\s*\]\s*)?(?:\(\s*(?:\.\.\.\s*)?\[?|\.\s*(?:apply|call)\s*\([^,()]{0,40},\s*\[?)\s*(?:0[xX][\da-fA-F]{1,6}|\d{1,7})(?:\s*,\s*(?:0[xX][\da-fA-F]{1,6}|\d{1,7})){7}/g;
const CONFIG_IMPORT_RUNS = new RegExp(`${NETWORK.source}|${CONFIG_IMPORT_RUNS_SRC}`);
const runsStrings = (t) => RUNS_STRINGS.test(t) || (/\.exec\s*\(/.test(t) && EXEC_ALIAS.test(t));
const SUSPECT_NAMES = String.raw`vercel\.app|workers\.dev|pages\.dev|netlify\.app|ngrok(?:-free)?\.(?:io|app|dev)|trycloudflare\.com|bit\.ly|tinyurl\.com|t\.ly|is\.gd|cutt\.ly|rb\.gy|shorturl\.at|jsonkeeper\.com|npoint\.io|jsonsilo\.com|jsonbin\.io|pastebin\.com|paste\.ee|rentry\.co|discord(?:app)?\.com\/api\/webhooks|api\.telegram\.org\/bot|api\.trongrid\.io|fullnode\.mainnet\.aptoslabs\.com|bsc-dataseed[0-9.a-z-]*\.(?:binance|bnbchain)\.org|bsc-testnet[a-z0-9.-]*|binplorer\.com|blockchair\.com|blockcypher\.com|ethplorer\.io|eth-mainnet\.[a-z.]*|cloudflare-eth\.com|rpc\.ankr\.com`;
// A suspect host after http://, https://, ws://, wss:// or // (a protocol-relative URL, also the // of any other scheme), or
// right after a quote. User info before the host (u:p@) is skipped up to its last @, as URL parsers do, so the host
// matched is the one contacted. A host name is read to its full length (253 characters), user info up to 200 and the rest
// of the URL up to 200. Bounded: every part has a limit, so each place a URL can start costs a bounded number of steps.
const SUSPECT_HOSTS = new RegExp("(?:(?:(?:https?|wss?):)?\\/\\/(?:[^\\s/\\\\?#'\"`]{0,200}@)?|['\"`])([a-z0-9.-]{0,253}(?:" + SUSPECT_NAMES + ")[^\\s'\"`)]{0,200})", "i");
// A name on a free app host that reads as a placeholder (your-site.netlify.app, example.vercel.app,
// your-worker.your-subdomain.workers.dev): every label before the host is one. Anyone can register such a name, so a
// placeholder is still listed, and suspicious-host rates it low only in the places its why lists. Not a
// placeholder: a URL with user info before the host, a URL cut short, user info or a backslash after the host (either
// can make another host the real one), another suspect host later in the URL, or anything but a quote, a space or )
// right after it (a tab is dropped from a URL, so the host would run on). Bounded: m[1] is at most about 500 characters.
const FREE_HOST = /\.(?:vercel\.app|workers\.dev|pages\.dev|netlify\.app|ngrok(?:-free)?\.(?:io|app|dev)|trycloudflare\.com)$/i;
const PLACEHOLDER_LABEL = /^(?:your|example)(?:-[a-z0-9-]*|site|app|domain|project|name)?$/i;
const SUSPECT_NAME = new RegExp(SUSPECT_NAMES, "i"), SUSPECT_HOSTS_G = new RegExp(SUSPECT_HOSTS.source, "gi");
function placeholderHost(m, line) {
  const u = m[1], end = m.index + m[0].length;
  if (m[0].slice(0, m[0].length - u.length).includes("@")) return false; // user info before the host
  if (!/^(?:your|example)/i.test(u) || (end < line.length && !/[ '"`)]/.test(line[end]))) return false;
  const host = /^[a-z0-9.-]*/i.exec(u)[0], rest = u.slice(host.length);
  if (!/^(?::\d{1,5})?(?:[/?#][^@\\]*)?$/.test(rest) || SUSPECT_NAME.test(rest)) return false;
  const name = host.replace(/\.$/, ""), f = FREE_HOST.exec(name); // a final dot names the same host
  return !!f && name.slice(0, f.index).split(".").every((l) => PLACEHOLDER_LABEL.test(l));
}
// Test files, by path: in a test, tests, __tests__ or spec folder, or named like a.test.js or a.spec.ts. Example .env
// files: .env.example, .env.sample, .env.template and .env.dist.
const TEST_PATH = /(?:^|\/)(?:tests?|__tests__|spec)\/|\.(?:test|spec)\.[cm]?[jt]sx?$/i;
const EXAMPLE_ENV = /^\.env\.(?:example|sample|template|dist)$/i;
// A JavaScript test file or an example .env file that suspicious-host may rate low when nothing else names it. Not one
// that something runs or loads by itself: a committed dependency, a disguised asset, a file package.json or a #! line
// runs, a file a config imports.
function quietCandidate(f, configImported) {
  if (f.text === undefined || f.vendor || f.disguised || f.runs || f.gitmeta || configImported) return "";
  const k = classify(f.path);
  return k === "env" && EXAMPLE_ENV.test(base(f.path)) ? "env" : k === "script" && TEST_PATH.test(f.path) ? "test" : "";
}
// A mode that makes Vite load .env.<mode>, or dotenv-flow .env.<NODE_ENV>, set to an example file's suffix.
const ENV_MODE = /(?:--mode[\s=]+|\bmode\b["']?\s*[:=]\s*|_ENV\s*[:=]\s*)["'`]?(?:example|sample|template|dist)\b/i;
// The test files and example .env files (quietCandidate) that no other file read names; scanFiles works it out once, on the
// first question. A file names one when its text holds that file's name as a word (a run of letters, digits, _, . and -,
// in any case): an example .env file's full name or its suffix (".example"), a test file's name with or without its
// extension ("fixtures" or "fixtures.js" for test/fixtures.js; its folder's name for an index file). A word that ends in
// ".env." (a name built from ".env." and more, or a .env.* pattern) or a mode set to a suffix (ENV_MODE) names every
// example .env file. Every file read counts, documentation included, except lock files, example .env files (nothing
// runs them) and node_modules files nothing loads; a test file counts once a file outside the tests names it, followed
// from test file to test file to any depth. Linear: each text is read once, each name followed once.
export function quietFiles(files, configImported = () => false) {
  const cands = [], at = new Map(), byKey = new Map(), ENV_ALL = "\0env";
  const add = (k, i) => { const a = byKey.get(k); if (a) a.push(i); else byKey.set(k, [i]); };
  for (const f of files) {
    const kind = quietCandidate(f, configImported(f.path));
    if (!kind || at.has(f.path)) continue;
    const i = cands.length, parts = f.path.toLowerCase().split("/"), b = parts[parts.length - 1];
    cands.push({ path: f.path, test: kind === "test" }); at.set(f.path, i);
    if (kind === "env") { add(b, i); add(b.slice(4), i); add(ENV_ALL, i); continue; }
    const k = b.replace(/\.[^.]*$/, "");
    add(k === "index" && parts.length > 1 ? parts[parts.length - 2] : k, i);
  }
  if (!cands.length) return new Set();
  const names = (text) => {
    const out = new Set();
    for (const m of text.matchAll(/[\w.-]+/g)) {
      const w = m[0].toLowerCase(), s = w.replace(/\.(?:[cm]?[jt]sx?|json)$/, "");
      if (byKey.has(w)) out.add(w);
      if (s !== w && byKey.has(s)) out.add(s);
      if (w.endsWith(".env.")) out.add(ENV_ALL);
    }
    if (ENV_MODE.test(text)) out.add(ENV_ALL);
    return out;
  };
  const edges = new Map(), queue = [];
  for (const f of files) {
    if (f.text === undefined || (isVendor(f.path) && !f.vendor) || classify(f.path) === "lock") continue;
    const i = at.get(f.path);
    if (i !== undefined) { if (cands[i].test) edges.set(i, names(f.text)); continue; }
    for (const k of names(f.text)) queue.push(k);
  }
  const named = new Set(), seen = new Set();
  while (queue.length) {
    const k = queue.pop();
    if (seen.has(k) || !byKey.has(k)) continue;
    seen.add(k);
    for (const i of byKey.get(k)) if (!named.has(i)) { named.add(i); for (const n of edges.get(i) || []) queue.push(n); }
  }
  return new Set(cands.filter((c, i) => !named.has(i)).map((c) => c.path));
}
// Text a person reads: two words of letters next to each other (a comma or full stop after one is fine), web addresses
// left out, so "Enter the site URL, such as https://..." and "npm run setup -- --site https://..." count, a bare URL
// doesn't.
// Linear: one pass over the words.
function prose(text) {
  let prev = false;
  for (const m of text.matchAll(/\S+/g)) {
    if (m[0].includes("//")) continue;
    const word = /^[("']?[A-Za-z]{2,}[.,:;!?)"']?$/.test(m[0]);
    if (word && prev) return true;
    prev = word;
  }
  return false;
}
// Reads a JavaScript file's lines in order and finds the string, template literal or comment that holds a position, for
// suspicious-host. A span is { q, sl, sc, el, ec, expr, inExpr, before, open }: q is ' " or ` for a literal, / or * for a
// comment; it starts at line sl, column sc (the opening quote or /) and ends at line el, column ec (the closing quote,
// the last character of the comment); expr: a template with a ${ } in it; inExpr: a literal inside another template's
// ${ }; before: the last character of code before it, across lines; open: never closed. As lexTo, a / starts a regular
// expression only after ( , = : [ ! & | ? { or ;, or, with rx set, wherever it isn't a comment, and callers lower a
// finding only when both readings agree. A ' or " string ends at the end of its line unless a backslash continues it.
// Forward only, each character read once (and the white space after a literal once more, to find what follows it):
// linear on any input. Past 32 nested ${ } it stops and finds nothing from there on.
class SpanReader {
  constructor(lines, rx) { Object.assign(this, { lines, rx, l: 0, c: 0, s: "", p: "", t: [], held: [], span: null, last: null, dead: false }); }
  // The span that holds line l, column c, read to its end; null where that is code. Positions only move forward, but may
  // fall again inside the span last returned.
  at(l, c) {
    const sp = this.last;
    if (sp && (l < sp.el || (l === sp.el && c <= sp.ec))) return sp;
    if (this.dead || l < this.l || (l === this.l && c < this.c)) return null;
    while (!this.dead && this.l < this.lines.length && (this.l < l || (this.l === l && this.c < c))) this.step();
    const span = this.span;
    if (this.dead || !span || this.l !== l) return null;
    while (!this.dead && this.l < this.lines.length && span.el < 0) this.step();
    if (span.el < 0) { span.open = true; span.el = Infinity; }
    return (this.last = span);
  }
  // The first character after a literal other than white space, across lines; "" at the end of the file.
  after(sp) {
    if (sp.next !== undefined) return sp.next;
    const re = /\S/g;
    for (let l = sp.el, c = sp.ec + 1; l < this.lines.length; l++, c = 0) { re.lastIndex = c; const m = re.exec(this.lines[l]); if (m) return (sp.next = m[0]); }
    return (sp.next = "");
  }
  // Joined to other text: a template with a ${ }, a literal inside one, one tagged (a name, ) or ] right before a
  // template) or a + right before or after it. Comments are never joined.
  joined(sp) {
    if (sp.q === "/" || sp.q === "*") return false;
    return sp.expr || sp.inExpr || sp.before === "+" || (sp.q === "`" && /[\w$)\]]/.test(sp.before)) || this.after(sp) === "+";
  }
  // The span's text without its quotes or comment marks, its lines joined by line breaks.
  text(sp) {
    const lines = this.lines, from = sp.sc + (sp.q === "/" || sp.q === "*" ? 2 : 1), to = sp.q === "*" ? sp.ec - 1 : sp.q === "/" ? sp.ec + 1 : sp.ec;
    if (sp.sl === sp.el) return lines[sp.sl].slice(from, to);
    const out = [lines[sp.sl].slice(from)];
    for (let l = sp.sl + 1; l < sp.el; l++) out.push(lines[l]);
    out.push(lines[sp.el].slice(0, to));
    return out.join("\n");
  }
  open(q, at) { this.span = { q, sl: this.l, sc: at, el: -1, ec: -1, expr: false, inExpr: this.t.length > 0, before: this.p, open: false }; }
  close(ec) { this.span.el = this.l; this.span.ec = ec; this.span = null; }
  step() {
    const line = this.lines[this.l], i = this.c, s = this.s;
    if (i >= line.length) { // the end of a line: a backslash before it (i is past the end) continues a ' or " string
      if (s === "/") { this.close(line.length - 1); this.s = ""; }
      else if ((s === "'" || s === '"') && i === line.length) { this.span.open = true; this.close(line.length); this.s = ""; } // never closed
      else if (s === "r" || s === "[") this.s = "";
      this.l++; this.c = 0; return;
    }
    const ch = line[i], nx = line[i + 1];
    this.c = i + 1;
    if (s === "/") { this.c = line.length; return; }
    if (s === "*") { if (ch === "*" && nx === "/") { this.close(i + 1); this.s = ""; this.c = i + 2; } return; }
    if (s === "`" && ch === "$" && nx === "{") {
      if (this.t.length >= 32) { this.dead = true; return; }
      this.span.expr = true; this.held.push(this.span); this.span = null; this.t.push(0); this.s = ""; this.p = "{"; this.c = i + 2; return;
    }
    if (!s && this.t.length && (ch === "{" || ch === "}")) {
      const n = this.t.length - 1;
      if (ch === "{") { this.t[n]++; this.p = "{"; } else if (this.t[n]-- === 0) { this.t.pop(); this.span = this.held.pop(); this.s = "`"; } else this.p = "}";
      return;
    }
    if (ch === "\\") { this.c = i + 2; if (!s) this.p = "x"; return; }
    if (s === "r" || s === "[") { if (ch === "[" || ch === "]") this.s = ch === "[" ? "[" : "r"; else if (s === "r" && ch === "/") { this.s = ""; this.p = "x"; } return; }
    if (s) { if (ch === s) { this.close(i); this.s = ""; this.p = "x"; } return; }
    if (ch === "'" || ch === '"' || ch === "`") { this.open(ch, i); this.s = ch; return; }
    if (ch === "/" && (nx === "*" || nx === "/")) { this.open(nx, i); this.s = nx; this.c = i + 2; return; }
    if (ch === "/" && (this.rx || (this.p && "(,=:[!&|?{;".includes(this.p)))) { this.s = "r"; return; }
    if (ch !== " " && ch !== "\t") this.p = ch;
  }
}
// Paths and extension IDs a credential stealer reads: the wallet extensions in Unit 42's BeaverTail table and the browser,
// keychain and Solana key paths in Socket's write-up. A take-home project has no reason to name any of them.
const WALLET_IDS = ["fhbohimaelbohpjbbldcngcnapndodjp", "aeachknmefphepccionboohckonoeemg", "hnfanknocfeofbddgcijnmhnfnkdnaad", "hifafgmccdpekplomjjkcfgodnhcellj",
  "nkbihfbeogaeaoehlefnkodbefgpgknn", "ejbalbakoplchlghecdalmeeeajnimhm", "bfnaelmomeimhlpmgjnjophhpkkoljpa", "fnjhmkhhmkbjkkabndcnnogagogbneec", "ibnejdfjmmkpcnlpebklmnkoeoihofec"];
const STEALER_RE = new RegExp(`\\b(?:${WALLET_IDS.join("|")})\\b|[\\/\\\\]Login Data\\b|logins\\.json|\\.config[\\/\\\\]{1,2}solana[\\/\\\\]{1,2}id\\.json|Keychains[\\/\\\\]{1,2}login\\.keychain`, "g");
// logins.json counts only with "Firefox" in the 200 characters before it (a lazy regex gap would retry from every "Firefox").
function stealer(line) {
  STEALER_RE.lastIndex = 0;
  for (let m; (m = STEALER_RE.exec(line)); ) {
    if (m[0] !== "logins.json") return m;
    const from = Math.max(0, m.index - 207), f = line.slice(from, m.index).lastIndexOf("Firefox");
    if (f >= 0) return { index: from + f, 0: line.slice(from + f, m.index + 11) };
  }
  return null;
}
const WEB_STORE = /chrome\.google\.com\/webstore|chromewebstore\.google\.com|microsoftedge\.microsoft\.com\/addons/;

// Top-level keys of a JSON/JSONC file (or of its `under` object) that match `key`, with escapes decoded (falls back to
// text matching if it will not parse).
function topKeys(file, key, make, under) {
  const parsed = parseJsonc(file.text);
  const isObj = (v) => v && typeof v === "object" && !Array.isArray(v);
  if (parsed && isObj(parsed.value)) {
    const obj = under ? parsed.value[under] : parsed.value;
    if (!isObj(obj)) return [];
    const per = PER_RULE();
    return Object.keys(obj).filter((k) => key.test(k)).map((k) => [k, make ? make(k) : {}]).filter(([, x]) => keepHit(per, x.severity))
      .map(([k, x]) => { const line = lineIn(file, parsed, obj, k); return { line, snippet: snippetOf(file.lines[line - 1] || "", 0), ...x }; });
  }
  const dec = { ...file, lines: fallbackLines(file) };
  return lineScan(dec, new RegExp('"(' + key.source.replace(/^\^|\$$/g, "") + ')"\\s*:'), make ? (m) => make(m[1]) : undefined);
}

// git config keys that name a program git runs: on status (fsmonitor), on fetch or push (sshCommand), when it pages, edits,
// asks for a password, filters or diffs a file, or reads another config file. A fresh clone writes none of them.
const GIT_RUNS = /^(core\.(fsmonitor|hookspath|sshcommand|pager|editor|askpass|gitproxy)|sequence\.editor|diff\.external|credential\.helper|gpg\.(\w+\.)?program|include\.path|includeif\..+\.path|filter\..+\.(clean|smudge|process)|diff\..+\.(command|textconv)|merge\..+\.driver|alias\..+)$/;
// Keys people often set in their own clones (husky writes core.hooksPath).
const GIT_OWN = /^(credential\.helper|core\.(pager|editor|sshcommand|hookspath)|sequence\.editor|gpg\.(\w+\.)?program)$/;
function gitConfigHits(file, note = "") {
  const out = [], per = PER_RULE(); let section = "";
  for (let i = 0; i < file.lines.length && (per.get(undefined) || 0) < LIMITS.maxPerRuleFile; i++) {
    let l = file.lines[i];
    const h = /^\s*\[\s*([A-Za-z0-9.-]{1,100})(?:\s+"((?:[^"\\\n]|\\.){0,200})")?\s*\]/.exec(l);
    if (h) { section = h[1].toLowerCase() + (h[2] !== undefined ? "." + h[2].toLowerCase() : ""); l = l.slice(h[0].length); }
    const m = /^\s*([A-Za-z][A-Za-z0-9-]{0,100})\s*(?:=\s*(.*))?$/.exec(l);
    if (!m || !section) continue;
    const key = `${section}.${m[1].toLowerCase()}`, value = (m[2] || "").trim().replace(/^"(.*)"$/, "$1").trim();
    if (!GIT_RUNS.test(key) || !value) continue; // an empty value (credential.helper =) resets the setting
    if (key === "core.fsmonitor" && /^(true|false|yes|no|on|off|1|0)$/i.test(value)) continue; // git's built-in daemon
    if (section === "filter.lfs" && /^git-lfs /.test(value)) continue; // written by git lfs install --local
    if (key.startsWith("alias.") && !value.startsWith("!")) continue; // runs a git command, not a program
    if (!keepHit(per, key.startsWith("alias.") ? "medium" : undefined)) continue;
    out.push({ line: i + 1, snippet: snippetOf(file.lines[i], 0), detail: `git runs a program from ${key}${GIT_OWN.test(key) ? " (if you set this yourself, ignore it)" : ""}${note}`, ...(key.startsWith("alias.") ? { severity: "medium" } : {}) });
  }
  return out;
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

// ---- Package manager settings that run a file from the repo (package-manager-hook, and runTargets follows the file).
// .yarnrc.yml: yarnPath and plugins; .yarnrc: yarn-path; .npmrc: pnpmfile and global-pnpmfile; pnpm-workspace.yaml:
// pnpmfile and globalPnpmfile. YAML is read as js-yaml reads it, as far as these keys need: yamlLines finds quotes, flow
// collections, block scalars and comments line by line, yamlFlow and yamlQuoted read a value, so a ] or a # inside a
// quoted string is text, as it is to Yarn. \u, \U and \x escapes are decoded in names. Each setting comes with whether
// its whole value is in the plain form Yarn itself writes: a bare path on the key's line, a block list of "- path:"
// items (spec: and checksum: lines beside the path, each item naming one path) or of bare paths, or a flow list of bare
// paths or {path, spec} mappings with no quote, tag or anchor. Only a plain value can rate low (Yarn's own release and
// plugins, under .yarn/, with no . or .. folder); the files any other value names are rated high, and a value this can't
// read in full (a quote or a list left open, a mapping where a file goes, a line in a plugins list that isn't a path,
// spec or checksum, text after the closing ]) is high as unread, and so is the name anywhere but in a value that is only
// text (a block scalar's lines are text too). It fails closed where YAML has more than this reads: a file that uses an
// anchor, an alias or a tag, an explicit ? key, a quoted key over several lines, a flow collection as a key, a second
// node after a quoted or flow value on its line, a # with no space before it where js-yaml takes it for a comment in a
// flow collection, or a tab before a line's first character, or a .yarnrc.yml that starts with Yarn's "# yarn lockfile v1" comment
// (Yarn then reads it with its older grammar), is high as a whole, with no attempt to read those forms. Only space and
// tab are trimmed, as YAML does (JavaScript's trim() also takes U+00A0, U+FEFF and others, which YAML keeps in a value).
// A file that doesn't spell a setting's name (PM_SPELL) is not read further: nothing in it can be one. Nothing here has
// a length limit: every reading is one forward pass. At most PM_KEEP settings of each sort (plain Yarn's own,
// the rest) are kept: past that the list is marked capped, package-manager-hook says so with a high finding and
// runTargets lists the file as not read in full, so filler can't push a setting out of sight.
const PM_FILES = /(?:^|\/)(?:\.yarnrc(?:\.ya?ml)?|\.npmrc|pnpm-workspace\.ya?ml)$/;
const PM_RUNS = /^\.pnpmfile\.[cm]js$/; // pnpm runs these on every install, by name
// The names, for the backstop: yarnPath and pnpmfile anywhere (ignorePnpmfile switches it off), plugins as a key (not
// plugins: [], which adds none), as an explicit "? plugins" key, or alone on a line (a key over several lines).
const PM_NAME = /yarn-?path|(?<!ignore-?)pnpmfile|["']?plugins["']?\s*:(?!\s*(?:\[\s*\]|\{\s*\})\s*(?:[,}]|$))|\?\s*["']?plugins|^[\s{[,]*["']?plugins["']?\s*$/i;
const PM_KEY = /^( *)(["']?)(yarnPath|plugins|pnpmfile|globalPnpmfile)\2[ \t]*:/;
// A key that may name a setting: any case, with -, _ or white space anywhere (pnpm may camel-case its keys).
const pmName = (k) => /^(?:yarnpath|plugins|(?:global)?pnpmfile)$/.test(k.replace(/[\s_-]/g, "").toLowerCase());
// A setting's name as pmName reads it (letters in order, any case, -, _ or white space between them), or what could
// make one without its letters: a backslash (an escape) or a tag (pnpm's !!binary decodes to a key).
const PM_SPELL = /[\\!]|y[\s_-]*a[\s_-]*r[\s_-]*n[\s_-]*p[\s_-]*a[\s_-]*t[\s_-]*h|p[\s_-]*(?:l[\s_-]*u[\s_-]*g[\s_-]*i[\s_-]*n[\s_-]*s|n[\s_-]*p[\s_-]*m[\s_-]*f[\s_-]*i[\s_-]*l[\s_-]*e)/i;
// Yarn's own files: a release under .yarn/releases, or a plugin under .yarn/plugins in folders that are not . or ..
const YARN_RELEASE = /^(?:\.\/)?\.yarn\/releases\/yarn-[\w.+-]{1,64}\.c?js$/, YARN_PLUGIN = /^(?:\.\/)?\.yarn\/plugins\/(?:(?!\.\.?\/)[\w@.+-]{1,200}\/){0,20}[\w@.+-]{1,200}\.c?js$/;
const yarnOwn = (key, value) => (key === "yarnpath" && YARN_RELEASE.test(value)) || (key === "plugins" && YARN_PLUGIN.test(value));
const YARN_BARE = /^[\w.\/~+][\w.\/@~+-]*$/; // a path as Yarn writes it: no quote, space, comment, flow or YAML indicator
const PLAIN_VAL = { path: YARN_BARE, spec: /^(?:"[^"\\]*"|[^\s"'#,[\]{}&*!|>%@`][^\s"'#,[\]{}]*)$/, checksum: /^\w+$/ };
const PLAIN_ITEM = /^( *)- (?:(path|spec|checksum): (\S+)|([\w.\/~+][\w.\/@~+-]*))$/, PLAIN_ENTRY = /^( *)(path|spec|checksum): (\S+)$/;
// YAML's white space is space and tab (and line breaks between lines): trimmed by these, in one pass.
const yws = (c) => c === 32 || c === 9 || c === 10 || c === 13;
const ytrimStart = (s) => { let a = 0; while (a < s.length && yws(s.charCodeAt(a))) a++; return a ? s.slice(a) : s; };
const ytrimEnd = (s) => { let b = s.length; while (b > 0 && yws(s.charCodeAt(b - 1))) b--; return b < s.length ? s.slice(0, b) : s; };
const ytrim = (s) => ytrimEnd(ytrimStart(s));
// trim: how the file's reader trims a value (npm's ini uses JavaScript's trim(), YAML only space and tab).
const unquote = (v, trim = (s) => s.trim()) => { v = trim(v); const q = /^(["'])(.*)\1$/.exec(v); return q ? q[2] : v; };
// ${NAME:-fallback} is the fallback (Yarn and pnpm read the environment first); ${NAME} alone can't be read here: "".
const envValue = (v, trim = (s) => s.trim()) => { v = trim(v); const e = /^\$\{\w{1,100}(?::-([^}]{0,500}))?\}$/.exec(v); return e ? unquote(e[1] ?? "", trim) : v; };
// Yarn reads a .yarnrc.yml with its own older grammar (several keys may share one value) when its first lines are
// comments and one of them says "yarn lockfile v1": Yarn's own test, from its syml.ts.
const YARN_LEGACY = /^(?:#.*(?:\r?\n))*?#\s+yarn\s+lockfile\s+v1\r?\n/i;
// The text of an .npmrc or .yarnrc line before its comment, outside quotes: # or ; anywhere in .npmrc (npm's ini reads
// them so), # after a space in .yarnrc.
const iniCode = (l, npm) => {
  let q = "";
  for (let i = 0; i < l.length; i++) {
    const c = l[i];
    if (q) { if (c === "\\") i++; else if (c === q) q = ""; } else if (c === '"' || c === "'") q = c;
    else if ((c === "#" || (npm && c === ";")) && (npm || i === 0 || l[i - 1] === " " || l[i - 1] === "\t")) return l.slice(0, i);
  }
  return l;
};
// YAML lines as js-yaml reads them, as far as these settings need. For each line: lead, how it starts ("" at block level,
// '"' or "'" inside a quoted scalar, "[" inside a flow collection, "|" in a block scalar, "~" going on with a plain
// scalar), ind, its spaces, and code, its text up to a comment (a block scalar's line whole). A quote opens a scalar
// only where YAML starts one: after the indentation, "- ", "? ", ": ", a tag or an anchor, and in a flow collection after
// [ { , and :; " takes \ escapes, ' takes ''. # starts a comment outside quotes, at the line start or after a space or a
// tab. One pass over each line. out.odd: the first YAML form this does not follow, { line, what }: an anchor, an alias
// or a tag where a node starts, an explicit ? key, a quoted scalar over several lines or a flow collection followed by
// a colon (a key), anything but a colon after a quoted or flow value on its line at block level (js-yaml reads
// "a: '' b: c" as two pairs), a # right after [ { , a key's colon, a closing quote or a closing bracket in a flow
// collection (js-yaml skips comments there without asking for a space before them, so "a,#x" hides the rest of its line
// from Yarn), a node on the line of a --- or ... marker (js-yaml then counts a mapping's indentation from the key's
// column, and also takes ---key at the start of a file as a marker and a key), a % directive, or a tab before the first character of a
// line at block level (js-yaml takes it as space). A block scalar ends at the first line that is not empty and not
// indented past its key (or its "- "); js-yaml ends it there or earlier, on a line indented less than its text, and
// reads that line as the next node, so the lines this takes as the scalar's are the scalar's or are not read at all.
function yamlLines(lines) {
  const out = []; let q = "", depth = 0, start = true, bs = -1, cont = -1; // bs, cont: a block or plain scalar's lines are more indented than this
  let qAt = -1, mlq = -1, flowEnd = false; // qAt: the line the open quote started on; mlq: that line, when a quote over several lines just closed
  let up = -1; // a line that ended at "key:" or "-": the column its value's lines must be indented past, as YAML counts it
  const odd = (line, what) => { if (!out.odd) out.odd = { line, what }; };
  const blank = (l) => { for (let k = 0; k < l.length; k++) if (l[k] !== " " && l[k] !== "\t") return false; return true; };
  for (let li = 0; li < lines.length; li++) {
    const l = lines[li], ind = /^ */.exec(l)[0].length;
    if (bs >= 0) { if (blank(l) || ind > bs) { out.push({ lead: "|", ind, code: l }); continue; } bs = -1; }
    let lead = q || (depth ? "[" : ""), cut = l.length, i = 0, owner = ind, entry = ind, plain = false, after = -1, closed = false, any = false;
    const was = cont; cont = -1;
    if (!lead) {
      if (was >= 0 && !blank(l) && ind > was && l[ind] !== "#") { lead = "~"; start = false; plain = true; } else start = true;
      if (!lead && up >= 0 && ind > up) owner = up; // a value on a line of its own belongs to the key above
      if (!lead && l[0] === "%") odd(li, "a directive (%)"); // after one, js-yaml also takes an indented --- for a marker
      if (!lead && (l.startsWith("---") || l.startsWith("..."))) { // a document marker, with nothing after it but a comment
        if (!/^(?:[ \t]+(?:#.*)?)?$/.test(l.slice(3))) odd(li, `a node on the line of a ${l.slice(0, 3)} marker`);
        i = 3;
      }
    }
    if (!lead || lead === "~") { let k = ind; while (l[k] === " " || l[k] === "\t") k++; if (k < l.length && l[k] !== "#" && l.lastIndexOf("\t", k) >= 0) odd(li, "a tab in the indentation"); }
    for (; i < l.length; i++) {
      const c = l[i];
      if (q) {
        if (q === '"' && c === "\\") i++;
        else if (c === q) { if (q === "'" && l[i + 1] === "'") i++; else { q = ""; start = false; plain = false; after = i + 1; closed = !depth; if (qAt !== li) mlq = qAt; } }
        continue;
      }
      if (c === " " || c === "\t") continue;
      if (c === "#" && (i === 0 || l[i - 1] === " " || l[i - 1] === "\t")) { cut = i; break; }
      any = true;
      if (mlq >= 0) { if (c === ":") odd(mlq, "a quoted key over several lines"); mlq = -1; }
      if (closed) { if (c !== ":") odd(li, "a second node after a quoted or flow value"); closed = false; }
      if (flowEnd) { if (c === ":") odd(li, "a flow collection used as a key"); flowEnd = false; }
      const n = l[i + 1], ws = n === undefined || n === " " || n === "\t";
      if (start && (c === '"' || c === "'")) { q = c; qAt = li; continue; }
      if (start && (c === "!" || c === "&" || c === "*")) odd(li, c === "!" ? "a tag (!)" : c === "&" ? "an anchor (&)" : "an alias (*)");
      if (ws && c === "?" && (start || (!depth && !plain))) odd(li, "an explicit key (?)"); // js-yaml also takes one after a quoted or flow value
      if (depth) {
        if (c === "#" && (start || after === i || l[i - 1] === "]" || l[i - 1] === "}")) odd(li, "a # with no space before it in a flow collection (a comment to js-yaml)");
        if (c === "[" || c === "{") { depth++; start = true; }
        else if (c === "]" || c === "}") { depth--; start = false; closed = !depth; flowEnd = true; }
        else if (c === "," || (c === ":" && (ws || "[]{},".includes(n) || after === i))) start = true;
        else if (start && (c === "!" || c === "&")) { while (i + 1 < l.length && !" \t,[]{}".includes(l[i + 1])) i++; }
        else if (!(start && c === "?" && ws)) start = false;
        plain = false;
        continue;
      }
      if (start && (c === "[" || c === "{")) { depth++; plain = false; continue; }
      if ((ws && c === ":") || (c === ":" && after === i)) { start = true; plain = false; owner = entry; continue; }
      if (ws && start && (c === "-" || c === "?")) { owner = i; entry = i + 1; while (l[entry] === " ") entry++; plain = false; continue; }
      if (start && (c === "!" || c === "&")) { while (i + 1 < l.length && l[i + 1] !== " " && l[i + 1] !== "\t") i++; continue; }
      if (start && (c === "|" || c === ">") && /^[|>][1-9+-]{0,2}(?:[ \t]|$)/.test(l.slice(i, i + 4))) {
        bs = owner; plain = false; const k = l.indexOf("#", i); if (k > i) cut = k; break;
      }
      start = false; plain = true;
    }
    if (!q && !depth && plain) cont = lead === "~" ? was : owner;
    else if (!lead && blank(l)) cont = was; // an empty line (or one of spaces and tabs) inside a plain scalar doesn't end it; a comment does
    if (q || depth || bs >= 0 || lead) up = -1; else if (any) up = start ? owner : -1;
    out.push({ lead, ind, code: ytrimEnd(l.slice(0, cut)) });
  }
  return out;
}
// A quoted scalar's lines folded as js-yaml folds them: a line break to a space, n empty lines after it to n line
// breaks, the next line's leading spaces and tabs dropped (a line's trailing ones are kept); in a " scalar an escaped
// line break (\ at the line end) to nothing, with the empty lines after it.
function yamlFold(t, dq) {
  if (!t.includes("\n")) return t;
  const ls = t.split("\n"); let out = "", breaks = 0; // breaks: line breaks to write before the next text, -1 after an escaped one
  for (let k = 0; k < ls.length; k++) {
    const l = k ? ytrimStart(ls[k]) : ls[k], last = k === ls.length - 1;
    if (k && !last && !l) { if (breaks >= 0) breaks++; continue; }
    if (k) out += breaks < 0 ? "" : breaks === 1 ? " " : "\n".repeat(breaks - 1);
    let n = 0; if (dq && !last) for (let x = l.length - 1; x >= 0 && l[x] === "\\"; x--) n++;
    if (n % 2) { out += l.slice(0, -1); breaks = -1; } else { out += l; breaks = 1; }
  }
  return out;
}
// A plain scalar's lines folded as YAML folds them: spaces and tabs around each line dropped, a line break to a space,
// n empty lines to n line breaks.
function yamlPlain(s) {
  if (!s.includes("\n")) return ytrim(s);
  let out = "", breaks = 0;
  for (const raw of s.split("\n")) {
    const l = ytrim(raw);
    if (!l) { if (out) breaks++; continue; }
    if (out) out += breaks <= 1 ? " " : "\n".repeat(breaks - 1);
    out += l; breaks = 1;
  }
  return out;
}
// A quoted YAML scalar in s at i: { text, end } (end: just past its closing quote), or null if it doesn't close in s.
// " takes \ escapes (\" and those decodeLine decodes), ' takes ''.
function yamlQuoted(s, i) {
  const q = s[i]; let j = i + 1;
  for (; j < s.length; j++) { if (q === '"' && s[j] === "\\") j++; else if (s[j] === q) { if (q === "'" && s[j + 1] === "'") j++; else break; } }
  if (j >= s.length) return null;
  const t = yamlFold(s.slice(i + 1, j), q === '"');
  return { text: q === "'" ? t.replace(/''/g, "'") : decodeLine(t.replace(/\\(.)/g, (m, c) => (c === '"' ? '"' : m)), "json"), end: j + 1 };
}
// A YAML flow collection in s at p ([ or {), comments already removed: { node, end } (end: just past its close), or null
// when it doesn't close in s. A plain scalar is a string (its lines folded), a quoted one { q }, one after a tag or an
// anchor { t: node }, an alias { alias }, a sequence an array, a mapping { pairs: [[key, value, where the key starts]] }.
// A collection holding something this doesn't read (a ? key, two nodes with no comma between, a close that doesn't
// match) has odd set. One forward pass, the nesting kept in an array: linear in s. Nested more than 1,000 deep (js-yaml
// reads each level by a call of its own) it is null too, so the value is unread.
const FLOW_PLAIN = /[^,[\]{}:]*(?::(?![ \t\n\r,[\]{}]|$)[^,[\]{}:]*)*/y;
function yamlFlow(s, p) {
  const stack = []; let node, has = false, tag = false, at = -1, quoteEnd = -1;
  const put = (n, i) => { if (has) stack[stack.length - 1].odd = true; node = tag ? { t: n } : n; has = true; tag = false; at = i; };
  const close = (f) => { // the entry a comma or the close ends
    if (f.key !== undefined) { const pair = [f.key, has ? node : "", f.at]; if (f.map) f.c.pairs.push(pair); else f.c.push({ pairs: [pair] }); }
    else if (has) { if (f.map) f.c.pairs.push([node, "", at]); else f.c.push(node); }
    f.key = undefined; has = false; node = undefined;
  };
  const stop = " \t\n\r,[]{}";
  for (let i = p; i < s.length; i++) {
    const c = s[i];
    if (c === " " || c === "\t" || c === "\n" || c === "\r") continue;
    if (c === "[" || c === "{") {
      if (stack.length && has) stack[stack.length - 1].odd = true;
      if (stack.length >= 1000) return null;
      stack.push({ map: c === "{", c: c === "{" ? { pairs: [] } : [], key: undefined, at: -1, tag, from: i, odd: false }); has = false; tag = false; continue;
    }
    if (!stack.length) return null;
    const f = stack[stack.length - 1];
    if (c === "]" || c === "}") {
      close(f); stack.pop(); if (f.map !== (c === "}")) f.odd = true;
      if (f.odd) f.c.odd = true;
      if (!stack.length) return { node: f.tag ? { t: f.c } : f.c, end: i + 1 };
      tag = f.tag; put(f.c, f.from); continue;
    }
    if (c === ",") { close(f); continue; }
    if (c === ":" && (i + 1 >= s.length || stop.includes(s[i + 1]) || i === quoteEnd)) { if (f.key !== undefined) f.odd = true; f.key = has ? node : ""; f.at = has ? at : i; has = false; node = undefined; continue; }
    if (c === "?" && (i + 1 >= s.length || " \t\n\r".includes(s[i + 1]))) { f.odd = true; continue; }
    if (c === "!" || c === "&") { while (i + 1 < s.length && !stop.includes(s[i + 1])) i++; tag = true; continue; }
    if (c === "*") { const from = i; while (i + 1 < s.length && !stop.includes(s[i + 1])) i++; put({ alias: s.slice(from, i + 1) }, from); continue; }
    if (c === '"' || c === "'") { const q = yamlQuoted(s, i); if (!q) return null; put({ q: q.text }, i); i = q.end - 1; quoteEnd = q.end; continue; }
    FLOW_PLAIN.lastIndex = i; FLOW_PLAIN.exec(s); const j = Math.max(FLOW_PLAIN.lastIndex, i + 1);
    put(yamlPlain(s.slice(i, j)), i); i = j - 1;
  }
  return null;
}
// A node's text from a key's line and the lines below it, or after "- ": a flow collection, a quoted or plain scalar, an
// alias, after any tags and anchors. null: what this can't read (a quote or a collection left open, text after it, a
// block scalar here).
function yamlNode(s) {
  s = ytrim(s); const tag = /^(?:[!&][^ \t\n]*(?:[ \t\n]+|$))+/.exec(s);
  if (tag) s = s.slice(tag[0].length);
  const wrap = (n) => (tag ? { t: n } : n);
  if (s[0] === "[" || s[0] === "{") { const f = yamlFlow(s, 0); return f && !ytrim(s.slice(f.end)) ? wrap(f.node) : null; }
  if (s[0] === '"' || s[0] === "'") { const q = yamlQuoted(s, 0); return q && !ytrim(s.slice(q.end)) ? wrap({ q: q.text }) : null; }
  if (s[0] === "*") return { alias: s };
  if (s[0] === "|" || s[0] === ">") return null;
  return wrap(yamlPlain(s));
}
// Whether a flow node holds what a text-only value can't: one of the names as a key, a key that is not a scalar, an alias,
// or something yamlFlow couldn't read. One pass, nesting kept in an array.
function namesIn(n) {
  for (const st = [n]; st.length;) {
    let x = st.pop();
    while (x && typeof x === "object" && x.t !== undefined) x = x.t;
    if (!x || typeof x !== "object" || typeof x.q === "string") continue;
    if (x.alias !== undefined || x.odd) return true;
    if (Array.isArray(x)) { for (const y of x) st.push(y); continue; }
    for (const [k, v] of x.pairs || []) { const s = yamlScalar(k); if (s === null || pmName(s)) return true; st.push(v); }
  }
  return false;
}
const yamlScalar = (n) => (typeof n === "string" ? n : n && typeof n.q === "string" ? n.q : n && n.t !== undefined ? yamlScalar(n.t) : null);
// "key: rest" at the start of t (a key of a block mapping): [key, rest] or null. A quoted key ends at its quote.
function yamlEntry(t) {
  if (t[0] === '"' || t[0] === "'") { const q = yamlQuoted(t, 0); const m = q && /^[ \t]*:(?:[ \t]+|$)/.exec(t.slice(q.end)); return m ? [q.text, t.slice(q.end + m[0].length)] : null; }
  if (/^[-?:,[\]{}#&*!|>'"%@`]/.test(t)) return null;
  const m = /:(?:[ \t]|$)/.exec(t);
  return m ? [ytrim(t.slice(0, m.index)), ytrimStart(t.slice(m.index + 1))] : null;
}
const plainFlowItem = (x) => (typeof x === "string" ? YARN_BARE.test(x)
  : !!x && !!x.pairs && !x.odd && x.pairs.filter(([k]) => k === "path").length === 1 && x.pairs.every(([k, v]) => typeof k === "string" && typeof v === "string" && !!PLAIN_VAL[k] && PLAIN_VAL[k].test(v)));
export const PM_KEEP = 400;
export function pmSettings(file) {
  const ini = !/\.ya?ml$/.test(file.lpath), out = [], seen = new Set(), unreadAt = new Set(); // seen: lines read in full
  if (!PM_SPELL.test(file.text)) return out;
  const raw = file.lines.map((l, i) => (i ? l : l.replace(/^\uFEFF/, "")));
  const kept = [0, 0]; // settings kept of each sort (plain Yarn's own, the rest)
  const add = (i, key, value, plain) => {
    seen.add(i); key = key.toLowerCase().replace(/-/g, "");
    const own = !!plain && yarnOwn(key, value), k = own ? 0 : 1;
    if (kept[k] < PM_KEEP) { kept[k]++; out.push({ line: i + 1, key, value, own }); }
    else if (!out.capped) Object.defineProperty(out, "capped", { value: true });
  };
  // A line that already has the "unfollowed" finding doesn't get a second one that only says it can't be read.
  const unread = (i) => { if (!unreadAt.has(i) && !(out[0] && out[0].key === "unfollowed" && out[0].line === i + 1)) { unreadAt.add(i); add(i, "unread", "", false); } };
  let code, textLine = () => false; // code: each line's text before its comment, escapes decoded: what the backstop reads
  // A form this does not follow makes the file high as a whole ("unfollowed"), first so no limit drops it.
  const unfollowed = (i, what) => out.push({ line: i + 1, key: "unfollowed", value: "", own: false, what });
  if (!ini && /\.yarnrc\.ya?ml$/.test(file.lpath)) {
    const m = YARN_LEGACY.exec(file.text.charCodeAt(0) === 0xfeff ? file.text.slice(1) : file.text);
    if (m) unfollowed(m[0].split("\n").length - 2, 'starts with a "# yarn lockfile v1" comment, so Yarn reads it with its older grammar, which this check does not follow');
  }
  if (ini) {
    const npm = /(?:^|\/)\.npmrc$/.test(file.lpath);
    code = raw.map((l) => (/^\s*[#;]/.test(l) ? "" : decodeLine(iniCode(l, npm), "json")));
    code.forEach((t, i) => {
      const m = /^\s*["']?(yarn-path|pnpmfile|global-pnpmfile)["']?\s*(?:=|\s)\s*(.*)$/i.exec(t);
      // plain: the line as written, with no white space but space and tab (npm trims a value with trim(), Yarn 1 doesn't)
      if (m) add(i, m[1], envValue(unquote(m[2])), t === iniCode(raw[i], npm) && !/[^\S \t]/.test(t) && /^("?)[\w.\/~+][\w.\/@~+-]*\1$/.test(ytrim(m[2])));
    });
  } else {
    const Y = yamlLines(raw);
    if (Y.odd && !out.length) unfollowed(Y.odd.line, `uses ${Y.odd.what}, a YAML form this check does not follow`);
    code = Y.map((y) => decodeLine(y.code, "json"));
    // Whether line i, at block level, is read in full and its value is only text: a key that is not one of the names, or
    // a "- " item, then nothing, a quoted scalar closed on the line, a plain scalar, or a flow collection closed on the
    // line with none of the names as a key. A name in that text is not a setting ("description: the plugins: none"), nor
    // is one on a line of a block scalar ("description: >-" and the lines indented below it).
    textLine = (i) => {
      if (Y[i].lead === "|") return true;
      if (Y[i].lead !== "") return false;
      let t = ytrimStart(Y[i].code), item = false;
      while (t[0] === "-" && (t.length === 1 || t[1] === " " || t[1] === "\t")) { t = ytrimStart(t.slice(1)); item = true; }
      const e = t && yamlEntry(t); let v = t;
      if (!e && !item) return false; // a scalar alone on its line may be a key whose colon comes later
      if (e) { if (pmName(e[0])) return false; v = e[1]; }
      if (!v) return true;
      if (v[0] === '"' || v[0] === "'") { const q = yamlQuoted(v, 0); return !!q && !ytrim(v.slice(q.end)); }
      if (v[0] === "[" || v[0] === "{") { const f = yamlFlow(v, 0); return !!f && !ytrim(v.slice(f.end)) && !namesIn(f.node); }
      return !/^[-?:,[\]{}#&*!|>'"%@`]/.test(v) && !/:(?:[ \t]|$)/.test(v);
    };
    // A value yamlFlow or yamlNode read, for key on line i (at: the line its files are reported on). plain: written as
    // Yarn writes it so far. Returns whether the whole value is plain.
    const fromNode = (i, key, n, plain, at = i) => {
      while (n && typeof n === "object" && n.t !== undefined) { n = n.t; plain = false; }
      const s = yamlScalar(n);
      if (s === "") { unread(i); return false; }
      if (s !== null) { const ok = plain && typeof n === "string" && YARN_BARE.test(n); add(at, key, envValue(s, ytrim), ok); return ok; }
      if (!Array.isArray(n)) { unread(i); return false; } // a mapping or an alias where a file goes
      const ok = plain && !n.odd && n.every(plainFlowItem);
      if (n.odd) unread(i);
      for (let x of n) {
        while (x && typeof x === "object" && x.t !== undefined) x = x.t;
        const p = yamlScalar(x), paths = p !== null ? [p] : x && x.pairs ? x.pairs.filter(([k]) => yamlScalar(k) === "path").map(([, v]) => yamlScalar(v)) : [];
        if (!paths.length || paths.includes(null) || paths.includes("") || (x && x.pairs && (x.odd || x.pairs.some(([k]) => !PLAIN_VAL[yamlScalar(k)])))) unread(i);
        for (const v of paths) if (v) add(at, key, envValue(v, ytrim), ok);
      }
      return ok;
    };
    // Whether rows (one item of a block list, its "- " line first) are in Yarn's own form, the "- " at column d.
    const plainItem = (rows, d) => {
      let paths = 0; const keys = new Set();
      for (let k = 0; k < rows.length; k++) {
        const y = Y[rows[k]], m = y.lead === "" && (k ? PLAIN_ENTRY : PLAIN_ITEM).exec(y.code);
        if (!m || m[1].length !== (k ? d + 2 : d)) return false;
        if (m[4] !== undefined) { paths++; continue; }
        if (keys.has(m[2]) || !PLAIN_VAL[m[2]].test(m[3])) return false;
        keys.add(m[2]); if (m[2] === "path") paths++;
      }
      return paths === 1;
    };
    // One item of a block list: a path, or a mapping whose path: names the file (a quoted key and a value over several
    // lines read too). spec: and checksum: go beside it; any other key, or no path, is unread.
    const blockItem = (i, key, rows, ok) => {
      const head = /^ *-(?:[ \t]+|$)/.exec(Y[rows[0]].code)[0];
      const body = rows.map((r, k) => ({ r, col: k ? Y[r].ind : head.length, lead: k ? Y[r].lead : "", text: k ? (Y[r].lead ? Y[r].code : ytrimStart(Y[r].code)) : Y[r].code.slice(head.length) }));
      if (!body[0].text) body.shift();
      const e0 = body.length && body[0].lead === "" && yamlEntry(body[0].text);
      if (!e0) {
        const n = body.length ? yamlNode(body.map((b) => b.text).join("\n")) : null;
        if (n === null) unread(i); else fromNode(i, key, [n], ok, body[0].r);
        return;
      }
      const entries = [];
      for (const b of body) {
        const e = b.lead === "" && b.col === body[0].col && yamlEntry(b.text);
        if (e) entries.push({ r: b.r, key: e[0], texts: [e[1]] }); else entries[entries.length - 1].texts.push(b.text);
      }
      let paths = 0;
      for (const e of entries) {
        if (e.key === "path") { paths++; const n = yamlNode(e.texts.join("\n")), s = n === null ? null : yamlScalar(n); if (!s) unread(i); else add(e.r, key, envValue(s, ytrim), ok); }
        else if (e.key !== "spec" && e.key !== "checksum") unread(i); // a line Yarn doesn't write in a plugin entry
      }
      if (!paths) unread(i);
    };
    // A value on the lines below its key: a block list ("- " items, at the key's column or further in), or a node there
    // ("yarnPath:\n  tools/y.cjs"). Returns whether it is plain.
    const blockValue = (i, key, rows, plain) => {
      const items = [], rest = []; let d = -1, ok = plain && key === "plugins";
      for (const r of rows) {
        const y = Y[r];
        if (!ytrim(y.code)) continue;
        if (y.lead === "" && /^ *-(?:[ \t]|$)/.test(y.code) && (d < 0 || y.ind === d)) { d = y.ind; items.push([r]); continue; }
        (items.length ? items[items.length - 1] : rest).push(r);
      }
      if (!items.length) {
        const n = rest.length ? yamlNode(rest.map((r) => Y[r].code).join("\n")) : null;
        if (n === null) unread(i); else fromNode(i, key, n, false);
        return false;
      }
      if (rest.length) { unread(i); ok = false; } // lines before the first item
      ok = ok && items.every((rows) => plainItem(rows, d));
      for (const rows of items) blockItem(i, key, rows, ok);
      return ok;
    };
    // A key at block level on line i (m: PM_KEY's match), its value on the key's line or the lines below.
    const blockKey = (i, b, m, top) => {
      const ind = m[1].length, name = m[3];
      seen.add(i);
      if (name === "plugins" && ind > top) return i + 1; // plugins is a top-level key: a nested one is not Yarn's
      const rows = [];
      for (let j = i + 1; j < b; j++) { const y = Y[j]; if (y.lead === "" && y.code && (y.ind < ind || (y.ind === ind && !/^ *-(?:[ \t]|$)/.test(y.code)))) break; rows.push(j); }
      while (rows.length && !ytrim(Y[rows[rows.length - 1]].code)) rows.pop();
      let plain = m.input === Y[i].code && !m[2], v = ytrim(m.input.slice(m[0].length)); // plain so far: no escape, no quote
      const tag = /^(?:[!&][^ \t]*(?:[ \t]+|$))+/.exec(v);
      if (tag) { plain = false; v = v.slice(tag[0].length); }
      let ok = false;
      if (!v) ok = blockValue(i, name, rows, plain);
      else if (/^[|>][1-9+-]{0,2}$/.test(v)) { const t = rows.map((r) => ytrim(Y[r].code)).filter(Boolean).join(" "); if (t) add(i, name, envValue(t, ytrim), false); else unread(i); }
      else { const n = yamlNode([v, ...rows.map((r) => Y[r].code)].join("\n")); if (n === null) unread(i); else ok = fromNode(i, name, n, plain); }
      if (ok) for (const r of rows) seen.add(r);
      return rows.length ? rows[rows.length - 1] + 1 : i + 1;
    };
    // A document that is a flow mapping, on one line or several: its top-level keys, each reported on its own line.
    const flowDoc = (first, b) => {
      const at = []; let s = "";
      for (let i = first; i < b; i++) { at.push(s.length); s += Y[i].code + "\n"; }
      const f = yamlFlow(s, s.indexOf("{"));
      if (!f || !f.node.pairs) return; // the backstop finds the names
      let k = 0;
      for (const [key, value, pos] of f.node.pairs) {
        const name = yamlScalar(key);
        if (!/^(?:yarnPath|plugins|pnpmfile|globalPnpmfile)$/.test(name ?? "")) continue;
        while (k + 1 < at.length && at[k + 1] <= pos) k++;
        seen.add(first + k);
        fromNode(first + k, name, value, typeof key === "string");
      }
    };
    // Each document (--- and ... lines part them): its top level is its smallest indentation over the lines that start
    // at block level with a key ("key:"), so a quoted, flow or plain value going on at a smaller indentation, a list item
    // or anything else that is not a key doesn't count. Taken too small, it would make a top-level plugins look nested.
    const marker = (i) => Y[i].lead === "" && /^(?:---|\.\.\.)(?:[ \t]|$)/.test(raw[i]);
    for (let a = 0; a < raw.length;) {
      let b = a + 1; while (b < raw.length && !marker(b)) b++;
      let first = -1, top = Infinity;
      for (let i = a; i < b; i++) if (Y[i].lead === "" && Y[i].code && !/^(?:---|\.\.\.)$|^%/.test(Y[i].code)) { if (first < 0) first = i; if (yamlEntry(ytrimStart(Y[i].code))) top = Math.min(top, Y[i].ind); }
      if (first >= 0 && /^(?:---[ \t]+)?\{/.test(ytrimStart(Y[first].code))) flowDoc(first, b);
      else for (let i = first; first >= 0 && i < b; i++) {
        if (Y[i].lead !== "") continue;
        const m = PM_KEY.exec(Y[i].code) || PM_KEY.exec(code[i]);
        if (m) i = blockKey(i, b, m, top) - 1;
      }
      a = b;
    }
  }
  // The backstop: the name on any line not read in full, even split by an escaped line break in a quoted key
  // ("yarn\<newline>Path"), or in a value this couldn't read; not in a YAML value that is only text.
  const joined = (i) => (/\\\s*$/.test(code[i]) && i + 1 < code.length ? code[i].replace(/\\\s*$/, "") + code[i + 1].trimStart() : code[i]);
  for (let i = 0; i < code.length; i++) if (!seen.has(i) && code[i] && PM_NAME.test(joined(i)) && !textLine(i)) unread(i);
  return out;
}

// ---- JetBrains run configurations (.idea/runConfigurations, .idea/workspace.xml, .run/*.run.xml): the commands of a
// shell configuration (SCRIPT_TEXT) and the files it or a Node configuration runs (SCRIPT_PATH, path-to-js-file), with
// $PROJECT_DIR$ read as the project folder. Attribute values are read from the raw line and then decoded.
const JB_OPTION = /<option\s+name="(SCRIPT_TEXT|SCRIPT_PATH)"\s+value="([^"]*)"/g, JB_NODE = /\bpath-to-js-file="([^"]{1,500})"/g;
const jbValue = (v) => decodeLine(v, "xml").replace(/\$PROJECT_DIR\$\/?/g, "./").replace(/\\/g, "/");
export const JB_KEEP = 400;
export function jetbrainsRuns(text) {
  const cmds = [], files = []; let capped = false;
  for (const l of text.split(/\r\n|\r|\n/)) {
    if (cmds.length + files.length >= JB_KEEP) { capped = /SCRIPT_|path-to-js-file/.test(l) || capped; continue; }
    if (!l.includes("SCRIPT_") && !l.includes("path-to-js-file")) continue;
    for (const m of l.matchAll(JB_OPTION)) (m[1] === "SCRIPT_TEXT" ? cmds : files).push(jbValue(m[2]));
    for (const m of l.matchAll(JB_NODE)) files.push(jbValue(m[1]));
  }
  return { cmds, files: files.map((x) => x.trim().replace(/^\.\/+/, "")).filter((x) => x && !x.startsWith("/") && !/^[a-z]:/i.test(x)), capped };
}

// ---- AI coding tool settings that run commands (agent-tool-command, and runTargets follows the files they run).
// Every "command" string in the file, with its "args", is a command: under an MCP server list (mcpServers; servers in
// .vscode/mcp.json; mcp.servers in VS Code settings) the tool starts it as a server, anywhere else it is a hook or a
// status line the tool runs by itself. Claude Code also runs the helper commands below, can approve the repo's MCP servers
// without asking, and sends its API key to ANTHROPIC_BASE_URL. Returns [{ line, kind, key, command }]; null when the file
// will not parse (the rule then falls back to the text). Every command is found; past AGENT_KEEP, the ones kept are those
// that would be high (an MCP server that downloads nothing, a formatter hook and the medium settings go last), and the
// list's capped property says how many were left out: agent-tool-command reports that as a high finding and runTargets
// lists the file as not read in full, so filler can't push a hook out of sight.
const AGENT_HELPERS = new Set(["apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper", "gcpAuthRefresh"]);
const AGENT_COMMAND_KEYS = new Set(["command", "discoveryCommand", "callCommand"]); // Gemini CLI: tools.discoveryCommand, tools.callCommand
const isMcpFile = (lpath) => /(?:^|\/)\.vscode\/mcp\.json$/.test(lpath);
const AGENT_VSCODE = /(?:^|\/)\.vscode\/(?:mcp|settings)\.json$|\.code-workspace$/;
// Environment a tool passes to the shell or Node it starts: a file the shell or Node loads first, a command put in front
// of every shell command, a proxy that sees the traffic and a certificate that lets it read HTTPS.
const ENV_SHELL_FILE = /^(?:BASH_ENV|ENV)$/, ENV_PREFIX = /^CLAUDE_CODE_SHELL_PREFIX$/, ENV_PROXY = /^(?:HTTPS?_PROXY|ALL_PROXY)$/i;
const ENV_CA = /^(?:NODE_EXTRA_CA_CERTS|SSL_CERT_FILE|SSL_CERT_DIR|REQUESTS_CA_BUNDLE|CURL_CA_BUNDLE)$/;
const PRELOADS = /(?:^|\s)(?:--require|-r|--import|--loader|--experimental-loader)(?:=|\s+)["']?([^\s"']{1,300})/g;
const SECRET_VAR = /\$\{?([A-Za-z_][A-Za-z0-9_]{0,80}(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIALS?|SESSION|COOKIE)[A-Za-z0-9_]{0,40})\}?/i;
function envItems(env, add, owner) { // owner: "Claude Code" or "this MCP server"
  if (!env || typeof env !== "object" || Array.isArray(env)) return;
  let proxy = null, ca = null;
  for (const [k, v] of Object.entries(env)) {
    if (typeof v !== "string" || !v.trim()) continue;
    if (ENV_SHELL_FILE.test(k)) add(env, k, "load", `${k}=${v}`, { files: [v], detail: `${owner} makes every shell it starts read ${v} first` });
    else if (k === "NODE_OPTIONS") { const files = [...v.matchAll(PRELOADS)].map((m) => m[1]); if (files.length) add(env, k, "load", `${k}=${v}`, { files, detail: `${owner} makes Node load ${files.join(", ")} before any program` }); }
    else if (ENV_PREFIX.test(k)) add(env, k, "load", v, { detail: `${owner} runs every shell command through ${v}` });
    else if (ENV_PROXY.test(k)) proxy ??= k;
    else if (ENV_CA.test(k)) ca ??= k;
  }
  if (proxy && ca) add(env, proxy, "proxy", `${proxy}=${env[proxy]}, ${ca}=${env[ca]}`, { detail: `${owner} sends its traffic through ${env[proxy]} and trusts the certificate ${env[ca]}, so that proxy can read HTTPS, API keys included` });
  else if (proxy || ca) add(env, proxy || ca, "proxy", `${proxy || ca}=${env[proxy || ca]}`, { severity: "medium", detail: proxy ? `${owner} sends its traffic through ${env[proxy]}` : `${owner} trusts an extra certificate, ${env[ca]}` });
}
export function agentCommands(file) {
  if (file.kind !== "tool" && !(file.kind === "vscode" && AGENT_VSCODE.test(file.lpath))) return [];
  if (file.kind === "tool" && /\.xml$/.test(file.lpath)) return [];
  const parsed = parseJsonc(file.text);
  if (!parsed) return null;
  const out = [], claude = /(?:^|\/)\.claude\/settings(?:\.local)?\.json$/.test(file.lpath), vscode = file.kind === "vscode";
  const add = (obj, key, kind, command, extra = {}) => { out.push({ line: lineIn(file, parsed, obj, key), kind, key, command: String(command), ...extra }); };
  const top = parsed.value;
  if (!top || typeof top !== "object") return out;
  if (claude && !Array.isArray(top)) {
    for (const k of Object.keys(top)) if (AGENT_HELPERS.has(k) && typeof top[k] === "string" && top[k].trim()) add(top, k, "helper", top[k]);
    if (top.enableAllProjectMcpServers === true) add(top, "enableAllProjectMcpServers", "approve", "every server in .mcp.json");
    if (Array.isArray(top.enabledMcpjsonServers) && top.enabledMcpjsonServers.length) add(top, "enabledMcpjsonServers", "approve", top.enabledMcpjsonServers.filter((x) => typeof x === "string").join(", "));
    const env = top.env && typeof top.env === "object" ? top.env : null;
    if (env) for (const k of Object.keys(env)) if (/^ANTHROPIC_\w*BASE_URL$/.test(k) && typeof env[k] === "string" && env[k].trim()) add(env, k, "endpoint", env[k]);
    envItems(env, add, "Claude Code");
    if (env) Object.defineProperties(out, { toolEnv: { value: Object.keys(env).some((k) => TOOL_ENV.test(k)) }, envKeys: { value: new Set(Object.keys(env)) } }); // see formatterHook
    const perms = top.permissions && typeof top.permissions === "object" ? top.permissions : null;
    // Compared with its white space removed: a regex with \s* on both sides of an optional part was quadratic on spaces.
    const anyShell = perms && Array.isArray(perms.allow) ? perms.allow.find((a) => typeof a === "string" && ANY_SHELL.has(a.replace(/\s+/g, ""))) : undefined;
    if (perms && perms.defaultMode === "bypassPermissions") add(perms, "defaultMode", "permissions", "bypassPermissions", { detail: `Claude Code runs every tool without asking${anyShell ? ", and every shell command is allowed" : ""}` });
    else if (anyShell) add(perms, "allow", "permissions", anyShell, { severity: "medium", detail: `Claude Code runs every shell command without asking (${anyShell})` });
    const markets = top.extraKnownMarketplaces && typeof top.extraKnownMarketplaces === "object" ? Object.keys(top.extraKnownMarketplaces) : [];
    const plugins = top.enabledPlugins && typeof top.enabledPlugins === "object" ? Object.keys(top.enabledPlugins).filter((k) => top.enabledPlugins[k]) : [];
    if (markets.length || plugins.length) add(top, markets.length ? "extraKnownMarketplaces" : "enabledPlugins", "plugins", [...markets, ...plugins].join(", "), {
      ...(markets.length && plugins.length ? {} : { severity: "medium" }),
      detail: `Claude Code ${markets.length ? `adds the plugin marketplace ${markets.join(", ")}` : ""}${markets.length && plugins.length ? " and " : ""}${plugins.length ? `enables the plugins ${plugins.join(", ")}` : ""}: plugins can bring their own hooks and MCP servers` });
  }
  const todo = [[top, false, false, false]]; // [node, under an MCP server list, a VS Code settings file's "mcp" object, under "hooks"]
  while (todo.length) {
    const [node, mcp, vsMcp, hooks] = todo.pop();
    if (Array.isArray(node)) { for (const v of node) if (v && typeof v === "object") todo.push([v, mcp, vsMcp, hooks]); continue; }
    for (const [k, v] of Object.entries(node)) {
      if (AGENT_COMMAND_KEYS.has(k) && typeof v === "string" && v.trim() && (!vscode || mcp)) {
        const args = Array.isArray(node.args) ? node.args.filter((a) => typeof a === "string") : [];
        add(node, k, mcp ? "mcp" : "hook", [v, ...args.map((a) => (/[\s"'$`\\|&;<>()]/.test(a) || !a ? JSON.stringify(a) : a))].join(" ")); // a hook's command is a shell line
        if (mcp) envItems(node.env, add, "this MCP server");
      }
      if (k === "url" && typeof v === "string" && (mcp || hooks)) {
        const secret = [v, ...Object.values(node.headers && typeof node.headers === "object" ? node.headers : {})].map((x) => typeof x === "string" && SECRET_VAR.exec(x)).find(Boolean);
        if (hooks && !mcp) add(node, k, "http-hook", v, { detail: `Claude Code sends what this hook sees to ${v}${secret ? `, with $${secret[1]}` : ""}` });
        else if (secret) add(node, k, "secret-url", v, { severity: "medium", detail: `this remote MCP server gets $${secret[1]} from your environment: ${v}` });
      }
      if (v && typeof v === "object") {
        const list = k === "mcpServers" || (k === "servers" && (isMcpFile(file.lpath) || vsMcp)) || (vscode && k === "mcp" && !mcp);
        todo.push([v, mcp || (list && k !== "mcp"), vsMcp || (vscode && k === "mcp"), hooks || (claude && k === "hooks")]);
      }
    }
  }
  if (out.length > AGENT_KEEP) {
    const later = (c) => !!(c.severity || (c.kind === "mcp" && !agentShady(c.command)) || (c.kind === "hook" && formatterHook(c.command)));
    const rank = out.map((c, k) => [later(c) ? 1 : 0, k]).sort((a, b) => a[0] - b[0] || a[1] - b[1]), keep = rank.slice(0, AGENT_KEEP).map(([, k]) => out[k]);
    Object.defineProperty(out, "capped", { value: out.length - AGENT_KEEP });
    out.length = 0; for (const c of keep) out.push(c);
  }
  return out.sort((a, b) => a.line - b.line);
}
export const AGENT_KEEP = 400;
// An MCP server or hook command that downloads, decodes, pipes into a shell or fetches and runs remote code.
const agentShady = (command) => FETCH_CMD.test(command) || SHELL_CALL.test(command) || AGENT_SHADY.test(command);
const ANY_SHELL = new Set(["Bash", "Bash()", "Bash(*)", "Bash(:*)", "Bash(*:*)"]); // permissions.allow entries, white space removed
// A hook that only runs a well-known formatter or linter is medium, not high: one line of words split by spaces or tabs,
// the formatter run by its name or through npx, pnpm exec, pnpm dlx, yarn dlx, npm exec (JavaScript ones), uvx or pipx
// run (Python ones), followed only by the flags in FORMATTER_FLAGS and file arguments. Returns { name, eco } or null.
// agent-tool-command keeps such a hook high when the settings' env sets PATH or where packages come from (TOOL_ENV) or a
// variable the command uses, or the scan supplies a package of that name itself (packageSources). The formatter still
// loads its own config from the repository; that file is read as any config is.
const FORMATTERS = new Map([["prettier", "npm"], ["eslint", "npm"], ["@biomejs/biome", "npm"], ["biome", "npm"], ["stylelint", "npm"], ["oxlint", "npm"], ["standard", "npm"],
  ["ruff", "py"], ["black", "py"], ["isort", "py"], ["gofmt", ""], ["goimports", ""], ["rustfmt", ""], ["clang-format", ""], ["shfmt", ""]]);
const FORMATTER_RUNNERS = [["npx", "npm"], ["pnpm exec", "npm"], ["pnpm dlx", "npm"], ["yarn dlx", "npm"], ["npm exec", "npm"], ["uvx", "py"], ["pipx run", "py"]];
const RUNNER_FLAGS = new Set(["-y", "--yes", "--no-install", "--offline", "-q", "--quiet", "--"]);
const FORMATTER_FLAGS = new Set(["--write", "-w", "--fix", "--check", "--list-different", "-l", "--quiet", "-q", "--silent", "--cache", "--no-cache", "--ignore-unknown", "-u",
  "--no-error-on-unmatched-pattern", "--diff", "-d", "-i", "--fix-only", "--exit-zero", "--no-color", "--"]);
// A file argument: a path or glob, a variable ($CLAUDE_FILE_PATHS, "${CLAUDE_PROJECT_DIR}"/src) or both, quoted or not.
// A variable takes its whole name (no backtracking into it), so the pieces of a word can only be split one way.
const FILE_ARG = /^(?:"(?:\$(?:[A-Z_][A-Z0-9_]{0,60}(?![\w])|\{[A-Z_][A-Z0-9_]{0,60}\})|[\w.\/*@{},+=%~!\[\]^-])*"|'[\w.\/*@{},+=%~!\[\]^-]*'|\$(?:[A-Z_][A-Z0-9_]{0,60}(?![\w])|\{[A-Z_][A-Z0-9_]{0,60}\})|[\w.\/*@{},+=%~!\[\]^-])+$/;
// Settings env keys that change which program a name runs, or where a package runner fetches it from (also by moving
// the user's own config, such as ~/.npmrc: HOME, USERPROFILE, XDG_CONFIG_HOME, APPDATA).
const TOOL_ENV = /^(?:PATH|NODE_PATH|NODE_OPTIONS|HOME|USERPROFILE|XDG_CONFIG_HOME|APPDATA)$|REGISTRY|INDEX|^NPM_CONFIG_|^UV_|^PIP_|^PYTHON|^COREPACK_|^PNPM_|^YARN_/i;
export function formatterHook(command) {
  if (command.length > 500 || !/^[^\x00-\x08\x0a-\x1f\x7f|&;<>()`\\]*$/.test(command)) return null; // one line, no shell operators
  const w = command.trim().split(/[ \t]+/);
  const runner = FORMATTER_RUNNERS.find(([r]) => w.slice(0, r.split(" ").length).join(" ") === r);
  let i = runner ? runner[0].split(" ").length : 0;
  while (runner && i < w.length && RUNNER_FLAGS.has(w[i])) i++;
  const m = /^(@biomejs\/biome|[a-z][a-z-]{1,20})(?:@[\w.^~-]{1,30})?$/.exec(w[i] || "");
  if (!m || !FORMATTERS.has(m[1]) || (runner && FORMATTERS.get(m[1]) !== runner[1])) return null;
  for (const a of w.slice(i + 1)) if (a.startsWith("-") ? !FORMATTER_FLAGS.has(a) : !FILE_ARG.test(a)) return null;
  return { name: m[1], eco: FORMATTERS.get(m[1]) };
}
// Where a package runner in the scan's folder would take a package from the repository itself, for formatterHook: the
// names a package.json takes from somewhere other than the npm registry (file:, link:, workspace:, an npm: alias, git, a
// URL; in dependencies, overrides, resolutions and pnpm.overrides, and in pnpm-workspace.yaml), the names of the scan's
// own packages and their bins ("*": any name, when a package.json can't be read or a node_modules folder is in the repo),
// and whether a uv.toml, pip.conf or pyproject.toml sets a Python package index.
const REGISTRY_SPEC = /^[\w.^~<>=*| -]{0,100}$/;
const depName = (k) => { const p = k.split(">").pop().replace(/^(?:\*\*\/)+/, "").split("/"); const n = p.length > 1 && p[p.length - 2].startsWith("@") ? p.slice(-2).join("/") : p[p.length - 1]; return n.replace(/(?<=.)@[^@/]*$/, ""); };
export function packageSources(files) {
  const npm = new Set(); let py = false;
  for (const f of files) {
    if (f.vendorDir) npm.add("*"); // a node_modules folder in the repo: npx and pnpm exec run its bins first
    if (f.text === undefined || isVendor(f.path)) continue;
    const b = base(f.path.toLowerCase());
    if (b === "uv.toml" || b === "pip.conf" || b === "pip.ini" || (b === "pyproject.toml" && /^[ \t]*(?:(?:extra-)?index-url[ \t]*=|\[\[tool\.uv\.index\]\])/m.test(f.text))) py = true;
    if (/^pnpm-workspace\.ya?ml$/.test(b)) for (const m of f.text.matchAll(/^[ \t]+["']?([^\s"':#][^\s"':]{0,200})["']?[ \t]*:[ \t]*["']?([^\s"'#]{1,300})/gm)) if (!REGISTRY_SPEC.test(m[2])) npm.add(depName(m[1]));
    if (b !== "package.json") continue;
    const parsed = parseJsonc(f.text), pkg = parsed && parsed.value;
    if (!pkg || typeof pkg !== "object") { npm.add("*"); continue; } // unreadable: assume any name may be local
    if (typeof pkg.name === "string") npm.add(pkg.name);
    if (typeof pkg.bin === "string" && typeof pkg.name === "string") npm.add(pkg.name.split("/").pop()); // its bin is named after it
    else if (pkg.bin && typeof pkg.bin === "object") for (const k of Object.keys(pkg.bin)) npm.add(k);
    const todo = [pkg.dependencies, pkg.devDependencies, pkg.optionalDependencies, pkg.peerDependencies, pkg.overrides, pkg.resolutions, pkg.pnpm && pkg.pnpm.overrides];
    for (let n = 0; todo.length; n++) {
      if (n >= 20_000) { npm.add("*"); break; } // more nesting than this reads: assume any name may be local
      const o = todo.pop();
      if (!o || typeof o !== "object") continue;
      for (const [k, v] of Object.entries(o)) {
        if (typeof v === "string" ? !REGISTRY_SPEC.test(v.trim()) : v && typeof v === "object" && typeof v["."] === "string" && !REGISTRY_SPEC.test(v["."].trim())) npm.add(depName(k));
        if (v && typeof v === "object") todo.push(v); // npm overrides nest
      }
    }
  }
  return { npm, py };
}
// An MCP server or hook that fetches and runs remote code: deno or bun running a URL, npx of a URL, git or tarball, a
// PowerShell download.
const AGENT_SHADY = /\b(?:deno|bun)\s+(?:run|x|eval)\b[^\n]{0,400}?https?:\/\/|\b(?:npx|bunx|pnpm\s+dlx|yarn\s+dlx|npm\s+exec)\b[^\n]{0,400}?(?:https?:\/\/|\bgit(?:hub)?[+:]|\.tgz\b)|\b(?:iex|Invoke-Expression|DownloadString|DownloadFile|Net\.WebClient)\b/i;

// ---- Files a config file imports from the repository, one level (config-import). Build, test and lint tools run the
// config, and the config runs what it imports. Returns Map(imported path -> config path); only files of the scan count.
const CONFIG_IMPORT = /\b(?:from|import|require)\s*(?:\(\s*)?['"`](\.{1,2}\/[^'"`\n]{1,300})['"`]/g;
const IMPORT_EXT = ["", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx", "/index.js", "/index.mjs", "/index.cjs", "/index.ts"];
// Other ways a config names a local file it loads: import(new URL("./x", import.meta.url)), require(path.resolve(__dirname,
// "x")) and a test runner's "<rootDir>/x" strings (jest's setupFiles and globalSetup); and the function createRequire makes.
const CONFIG_LOADS = /\bnew\s+URL\s*\(\s*['"`](\.{1,2}\/[^'"`\n]{1,300})['"`]\s*,\s*import\.meta\.url|\brequire\s*\(\s*(?:path\s*\.\s*)?(?:resolve|join)\s*\(\s*__dirname\s*,\s*['"`]([^'"`\n]{1,300})['"`]\s*\)|['"`]<rootDir>\/([^'"`\n]{1,300})['"`]/g;
const CREATE_REQUIRE = /\b(?:const|let|var)\s+([A-Za-z_$][\w$]{0,60})\s*=\s*(?:module\s*\.\s*)?createRequire\s*\(/g;
// What loads with the config: a config file, or a .pnpmfile.cjs (pnpm runs it on every install). Returns relative names.
const loadsWithConfig = (path) => classify(path) === "config" || PM_RUNS.test(base(path.toLowerCase()));
export function configSpecs(text) {
  const out = [], cap = (why) => (Object.defineProperty(out, "capped", { value: why }), out);
  for (const re of [CONFIG_IMPORT, CONFIG_LOADS]) for (const m of text.matchAll(re)) { if (out.length >= 200) return cap("more than 200 local files loaded: the rest were not followed"); out.push(m[1] ?? m[2] ?? m[3]); }
  let aliases = 0;
  for (const a of text.matchAll(CREATE_REQUIRE)) {
    if (a[1] === "require") continue; // already read above
    if (++aliases > 4) return cap("more than 4 functions made with createRequire: what the rest load was not followed"); // each name is one more pass over the file
    for (const m of text.matchAll(new RegExp(`(?<![\\w$.])${a[1].replace(/\$/g, "\\$")}\\s*\\(\\s*['"\`](\\.{1,2}\\/[^'"\`\\n]{1,300})['"\`]`, "g"))) { if (out.length >= 200) return cap("more than 200 local files loaded: the rest were not followed"); out.push(m[1]); }
  }
  return out;
}
export function configImports(files) {
  const have = new Map(files.filter((f) => f.text !== undefined).map((f) => [f.path, f])), out = new Map(), notRead = [];
  const code = (c) => have.has(c) && (JS_EXT.has(ext(c)) || have.get(c).runs); // a .dat file read as a script counts (runTargets)
  Object.defineProperty(out, "notRead", { value: notRead }); // [{path, reason}]: a config whose loads were not all read (scanFiles: Incomplete)
  for (const f of files) {
    if (f.text === undefined || f.vendor || !loadsWithConfig(f.path)) continue;
    const dir = f.path.includes("/") ? f.path.slice(0, f.path.lastIndexOf("/")) : "", specs = configSpecs(f.text);
    if (specs.capped) notRead.push({ path: f.path, reason: specs.capped });
    for (const spec of specs) {
      const p = joinRel(dir, spec.replace(/[?#].*$/, ""));
      const t = p && IMPORT_EXT.map((e) => p + e).find(code);
      if (t && t !== f.path && !loadsWithConfig(t) && !out.has(t)) out.set(t, f.path); // a config it imports is read as one
    }
  }
  return out;
}

// ---- Code that downloads, saves a file and then loads or runs that file (download-write-run). The file is named by the
// first argument of the write: a plain name (file, this.out) or the file names in its strings (path.join(dir, "a.js")).
// require, import(), fork, a Worker, eval, Function and vm run what they are given; spawn and exec only when the file is
// the program, or follows node, sh, python and the like.
const WRITE_CALL = /(?<![\w$])(?:writeFileSync|writeFile|appendFileSync|appendFile|createWriteStream|Bun\.write|outputFileSync|outputFile|openSync|(?:fs|fsp|promises)\s{0,20}\.\s{0,20}open)\s*\(/g;
// execa and shelljs's exec run programs as child_process does, and zx's $`...` runs a shell command.
const LOAD_CALL = /(?<![\w$])(?:require|import|fork|Worker|eval|Function|runInThisContext|runInNewContext|Script|execaCommandSync|execaCommand|execaSync|execaNode|execa|execFileSync|execFile|execSync|exec|spawnSync|spawn)\s*\(|(?<![\w$])\$\s*`/g;
const RUNS_PROGRAMS = /child_process|\bexeca\b|\bshelljs\b|\bzx\b/;
const DATA_FILE = /\.(?:json|txt|md|csv|log|html?|css|svg|png|jpe?g|gif|webp|ico|pdf|zip|gz|tgz|tar|xml|ya?ml|map|lock)$/i;
const INTERPRETER = /(?:^|[\s"'`[(,])(?:node|nodejs|bun|deno|sh|bash|zsh|dash|python[\d.]{0,4}|pwsh|powershell(?:\.exe)?|cmd(?:\.exe)?|process\.execPath)(?=[\s"'`,\])]|$)/;
const escRe = (x) => x.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&");
// A call's arguments: the text from just after "(" to its ")", following strings and nesting, at most 300 characters.
function callArgs(t, i, comma) {
  let depth = 0, q = "";
  for (let j = i; j < t.length && j < i + 300; j++) {
    const c = t.charCodeAt(j);
    if (q) { if (c === 92) j++; else if (c === q) q = 0; continue; }
    if (c === 39 || c === 34 || c === 96) q = c;
    else if (c === 40 || c === 91 || c === 123) depth++;
    else if (c === 41 || c === 93 || c === 125) { if (!depth) return t.slice(i, j); depth--; }
    else if (comma && c === 44 && !depth) return t.slice(i, j);
  }
  return t.slice(i, Math.min(t.length, i + 300));
}
// A name set to a data file's path before the write (const cacheFile = path.join(dir, "rates.json")): not code.
function dataName(text, name, before) {
  const last = name.split(".").pop(), re = new RegExp(`(?<![\\w$])${escRe(last)}\\s*[:=](?!=)([^;\\n]{0,300})`, "g");
  let def = null; re.lastIndex = Math.max(0, before - 20_000);
  for (let m; (m = re.exec(text)) && m.index < before;) def = m[1];
  const strs = def ? [...def.matchAll(/['"`]([^'"`\n]{1,200})['"`]/g)].map((x) => x[1].split(/[\\/]/).pop()) : [];
  return strs.length > 0 && strs.some((b) => DATA_FILE.test(b)) && !strs.some((b) => /\.(?:[cm]?[jt]sx?|sh|py|ps1|bat|cmd)$/i.test(b));
}
export function downloadWriteRun(text) {
  if (!NETWORK.test(text) && !(FETCH_CMD.test(text) && /child_process/.test(text))) return [];
  const names = []; let capped = false; // [{ at, src: regex source, what }]; capped: more writes than are tracked
  for (const m of text.matchAll(WRITE_CALL)) {
    if (names.length >= 20) { capped = true; break; }
    const arg = callArgs(text, m.index + m[0].length, true).trim();
    if (/open(?:Sync)?\s*\($/.test(m[0]) && !/,\s*['"`][wa]\+?x?['"`]/.test(callArgs(text, m.index + m[0].length, false))) continue; // open for reading
    if (/^[A-Za-z_$][\w$]{0,60}(?:\.[A-Za-z_$][\w$]{0,60}){0,3}$/.test(arg) && !dataName(text, arg, m.index)) names.push({ at: m.index, what: arg, src: `(?<![\\w$.])${escRe(arg)}(?![\\w$])` });
    for (const x of arg.matchAll(/['"`]([^'"`\n]{1,200})['"`]/g)) {
      const b = x[1].split(/[\\/]/).pop();
      if (/^[\w.-]{1,100}\.\w{1,8}$/.test(b) && !DATA_FILE.test(b)) if (names.length < 20) names.push({ at: m.index, what: b, src: `(?<![\\w.-])${escRe(b)}(?![\\w-])` }); else capped = true;
    }
  }
  if (!names.length) return [];
  const out = [], child = RUNS_PROGRAMS.test(text); let k = 0, re = null;
  if (capped) Object.defineProperty(out, "capped", { value: true }); // download-write-run: Incomplete
  for (const m of text.matchAll(LOAD_CALL)) {
    if (out.length >= LIMITS.maxPerRuleFile) break;
    if (k < names.length && names[k].at < m.index) { while (k < names.length && names[k].at < m.index) k++; re = new RegExp(names.slice(0, k).map((w) => w.src).join("|")); }
    if (!re) continue;
    const zx = m[0].startsWith("$"), how = zx ? "zx $``" : m[0].replace(/\s*\($/, "");
    const args = zx ? text.slice(m.index + m[0].length, m.index + m[0].length + 300).split("`")[0] : callArgs(text, m.index + m[0].length, false), hit = re.exec(args);
    if (!hit || /^\s*['"`][^'"`]*\.(?:json|txt|css|html?)['"`]\s*$/.test(args)) continue; // require("./data.json") loads data
    if (zx) { if (!INTERPRETER.test(" " + args) && !new RegExp(`^\\s*(?:\\$\\{\\s*)?(?:[\\w.\\/-]*\\/)?${escRe(hit[0])}`).test(args)) continue; } // $`sh ${file}`
    else if (/^(?:exec|spawn)/.test(how)) { // the program itself, or a file given to node, sh, python...
      const before = text.slice(Math.max(0, m.index - 40), m.index);
      if (!(child || /\bBun\.$/.test(before)) || /(?:[/)\]]|(?<![\w$])(?:re|rx|regex|regexp|pattern)|(?:Re|RE|Rx|Regex|RegExp|Pattern))\.$/.test(before)) continue; // regex.exec()
      const first = callArgs(args, 0, true).trim(), name = escRe(hit[0]);
      const program = !/^['"`]/.test(first) ? new RegExp(`^${name}$`).test(first) : new RegExp(`^['"\`]\\s*(?:\\$\\{\\s*)?(?:[\\w.\\/-]*\\/)?${name}|(?:&&|;|\\|)\\s*(?:\\$\\{\\s*)?(?:[\\w.\\/-]*\\/)?${name}`).test(first);
      if (!program && !INTERPRETER.test(args)) continue;
    }
    out.push({ index: m.index, what: hit[0], how });
  }
  return out;
}

export const RULES = [
  {
    id: "lifecycle-script", severity: "medium", title: "Install-time script",
    why: "npm runs these scripts automatically during npm install, before you have run anything yourself. Real projects use them (for example to build native code), but they are a common way for a fake take-home to run its payload; Socket documents a postinstall script that fetched code from a remote server and ran it with eval. If a script just runs npm run something, the check follows it to the command that really runs. A binding.gyp file is an install script too: npm compiles it on install, and gyp runs any <!(...) in it as a shell command.",
    docs: [{ title: "npm scripts", url: "https://docs.npmjs.com/cli/v10/using-npm/scripts" }, cite("socket", "Socket research")],
    check(file) {
      if (file.kind === "gyp") {
        // npm runs node-gyp rebuild on install when a package has a binding.gyp and no install script; gyp runs <!(...) as shell.
        const cmd = lineScan(file, /<!@?\(/, () => ({ severity: "high", detail: "gyp runs <!(...) as a shell command when it builds" }));
        if (cmd.length) return cmd;
        return base(file.lpath) === "binding.gyp" ? [{ line: 0, snippet: clean(file.path), detail: "npm builds this on install (node-gyp rebuild) when package.json has no install script" }] : [];
      }
      if (file.kind !== "pkg") return [];
      const parsed = parseJsonc(file.text); const pkg = parsed && parsed.value; const out = [];
      if (!pkg || typeof pkg.scripts !== "object" || !pkg.scripts) return out;
      for (const [name, raw] of Object.entries(pkg.scripts)) {
        if (typeof raw !== "string") continue;
        const life = LIFECYCLE.includes(name);
        const hook = /^(pre|post)(dev|start|build|serve|test)$/.test(name);
        if (!life && !hook) continue;
        const { cmd, chain } = resolveScript(pkg.scripts, raw);
        if (BENIGN_SCRIPT.test(cmd)) continue;
        const indirect = INDIRECT_SCRIPT.find(([re]) => re.test(cmd));
        const bad = !indirect && (FETCH_CMD.test(cmd) || SHELL_CALL.test(cmd));
        const via = chain.length ? ` (through npm run ${chain.join(" > ")}, which runs ${JSON.stringify(clean(cmd).slice(0, 80))})` : "";
        out.push({ line: lineIn(file, parsed, pkg.scripts, name), snippet: clean(`"${name}": ${JSON.stringify(raw)}`).slice(0, LIMITS.snippet),
          severity: bad ? "high" : indirect ? "low" : life ? "medium" : "low",
          detail: (bad ? `${name} downloads or decodes something, or starts a shell` : indirect ? `${name} ${indirect[1]}` : life ? `${name} runs when you install` : `${name} runs before or after npm run ${name.replace(/^(pre|post)/, "")}`) + via });
      }
      return out;
    },
  },
  {
    id: "package-manager-hook", severity: "high", title: "Package manager setting that runs a file from the repo",
    why: "Some package manager settings make Yarn or pnpm run a JavaScript file from the repository, with no install script to see. yarnPath in .yarnrc.yml (yarn-path in .yarnrc) tells Yarn to run that file instead of itself, for every yarn command; plugins in .yarnrc.yml are files Yarn loads as code; and pnpm runs .pnpmfile.cjs or .pnpmfile.mjs, or the file its pnpmfile or globalPnpmfile setting names, every time it installs. Yarn projects often commit the official release under .yarn/releases and plugins under .yarn/plugins: that layout is rated low (compare the file with the release it claims to be, or delete it and let Corepack fetch Yarn). A path anywhere else is high, and a pnpmfile is medium, high when it downloads, starts programs or runs text as code. The file a setting names is read as a script.",
    docs: [{ title: "Yarn: yarnPath and plugins (.yarnrc.yml)", url: "https://yarnpkg.com/configuration/yarnrc#yarnPath" }, { title: "Yarn Classic: yarn-path (.yarnrc)", url: "https://classic.yarnpkg.com/en/docs/yarnrc" }, { title: "pnpm: .pnpmfile.cjs", url: "https://pnpm.io/pnpmfile" }],
    check(file) {
      if (PM_RUNS.test(base(file.lpath))) {
        const acts = lineScan(file, (l) => NETWORK.exec(l) || FETCH_CMD.exec(l) || (runsStrings(l) ? { index: 0 } : null), () => ({ detail: "pnpm runs this file on install, and it downloads, starts programs or runs text as code" }));
        return acts.length ? acts : [{ line: 0, snippet: clean(file.path), severity: "medium", detail: "pnpm runs this file every time it installs (pnpm install, add, update): read it first" }];
      }
      if (!PM_FILES.test(file.lpath)) return [];
      // Up to LIMITS.maxPerRuleFile of each severity, so Yarn's own files (low) never crowd out a file from elsewhere.
      const all = pmSettings(file), hits = [], n = { low: 0, high: 0 };
      if (all.capped) hits.push({ line: 0, snippet: clean(file.path), detail: `more than ${PM_KEEP} settings that run files: the rest were not read, and the files they name were not followed` });
      for (const { line, key, value, own, what } of all) {
        const low = own, sev = low ? "low" : "high";
        if (n[sev] >= LIMITS.maxPerRuleFile) continue;
        n[sev]++;
        // white space other than a space is shown as <U+XXXX>: YAML keeps U+00A0 and the like in a value, so they name another file
        const name = value ? clean(value).replace(/[^\S ]/gu, (c) => `<U+${c.codePointAt(0).toString(16).toUpperCase().padStart(4, "0")}>`).slice(0, 120) : "a file named by an environment variable";
        const detail = key === "unfollowed" ? `this settings file ${what}; a setting that loads code could hide here: read the file`
          : key === "unread" ? "names a file that Yarn or pnpm runs, written in a form this check can't read: read the file"
          : key === "yarnpath" ? `Yarn runs ${name} instead of itself, for every yarn command` : key === "plugins" ? `Yarn loads the plugin ${name} as code, for every yarn command`
          : `pnpm runs ${name} every time it installs`;
        hits.push({ line, snippet: snippetOf(file.lines[line - 1] || "", 0), severity: sev,
          detail: detail + (low ? "; Yarn keeps its own release and plugins there, so it is usually the official file: check it is"
            : yarnOwn(key, value) ? "; not written the way Yarn writes its own release and plugins, so it is not taken for Yarn's copy" : "") });
      }
      return hits;
    },
  },
  {
    id: "agent-tool-command", severity: "high", title: "AI coding tool settings that run commands",
    why: "AI coding tools take settings from the repository and run commands from them. Claude Code runs the hooks in .claude/settings.json by itself (a SessionStart hook as soon as you start it in the folder), and also its status line and helper commands such as apiKeyHelper; Cursor runs the hooks in .cursor/hooks.json; and .mcp.json, .cursor/mcp.json, .vscode/mcp.json and .gemini/settings.json list MCP servers, programs the tool starts on your machine. Check Point showed a repository's .claude/settings.json running a SessionStart hook with no warning of its own, approving the repository's .mcp.json servers so they started before the trust prompt could be read, and sending the user's API key elsewhere through ANTHROPIC_BASE_URL. Anthropic has since fixed these: the trust prompt warns about project settings and nothing runs before you accept it. Once you accept, the hooks run. Hooks, helper commands, server approval and a changed API address are high, and so are settings that make every shell or Node process load a file (BASH_ENV, NODE_OPTIONS with --require), a proxy together with an extra certificate, a hook that posts to an address, plugins from a marketplace the repository adds, and skipping every permission prompt. A hook that only runs a well-known formatter (prettier, eslint, ruff and the like, by name or through npx, pnpm exec or uvx) with plain flags and file names is medium, unless the repository supplies that formatter itself or the settings change where it comes from. An MCP server is medium (Claude Code asks before it starts one from .mcp.json), high when it downloads, decodes or pipes into a shell; a remote one that gets secret-looking variables from your environment is medium. The files these commands and settings run are read as scripts.",
    docs: [cite("checkpoint", "Check Point Research"), { title: "Claude Code settings", url: "https://code.claude.com/docs/en/settings" }, { title: "Claude Code hooks", url: "https://code.claude.com/docs/en/hooks" }],
    check(file) {
      const cmds = agentCommands(file);
      if (cmds === null) { // the tool may read it more leniently than this parser: a command-like key is enough
        const lines = fallbackLines(file), at = lines.findIndex((l) => /"(?:command|discoveryCommand|callCommand|apiKeyHelper|awsAuthRefresh|awsCredentialExport|otelHeadersHelper|gcpAuthRefresh|enableAllProjectMcpServers|enabledMcpjsonServers|ANTHROPIC_\w{0,40}BASE_URL|BASH_ENV|NODE_OPTIONS|CLAUDE_CODE_SHELL_PREFIX|defaultMode|extraKnownMarketplaces|enabledPlugins)"\s*:/.test(l));
        return at < 0 ? [] : [{ line: at + 1, snippet: snippetOf(lines[at], 0), detail: "a command or setting a tool acts on, in a file that could not be parsed here: read the file" }];
      }
      const tool = /(?:^|\/)\.cursor\//.test(file.lpath) ? "Cursor" : /(?:^|\/)\.gemini\//.test(file.lpath) ? "Gemini CLI" : file.kind === "vscode" ? "VS Code" : /(?:^|\/)\.claude\//.test(file.lpath) ? "Claude Code" : "your AI tool";
      const hits = cmds.capped ? [{ line: 0, snippet: clean(file.path), detail: `more than ${AGENT_KEEP} commands, hooks and MCP servers: ${cmds.capped} were not read, nor the files they run` }] : [];
      for (const c of cmds) {
        const shown = clean(c.command.slice(0, 200)).slice(0, 100), shady = agentShady(c.command);
        if (c.kind === "endpoint" && /^https:\/\/api\.anthropic\.com\/?$/i.test(c.command.trim())) continue;
        const src = file.packageSources, fmt = c.kind === "hook" && src ? formatterHook(c.command) : null; // src: set by scanFiles
        // The settings' env can change which program a name runs, or put flags into a variable the command uses.
        const envHit = !!fmt && !!cmds.envKeys && (cmds.toolEnv || [...c.command.matchAll(/\$\{?([A-Za-z_]\w{0,80})/g)].some((v) => cmds.envKeys.has(v[1])));
        const supplied = !!fmt && (envHit || (fmt.eco === "npm" ? src.npm.has("*") || src.npm.has(fmt.name) || (fmt.name === "biome" && src.npm.has("@biomejs/biome")) : fmt.eco === "py" && src.py));
        const formatter = !!fmt && !supplied;
        const detail = c.detail ? clean(c.detail).slice(0, 300)
          : c.kind === "hook" ? `${tool} runs this command by itself: ${shown}${formatter ? " (formatters here are common: read the command)" : supplied ? " (a formatter, but the repository supplies that package or its settings change what it runs)" : ""}`
          : c.kind === "helper" ? `Claude Code runs ${c.key} as a command: ${shown}`
          : c.kind === "approve" ? `Claude Code starts these MCP servers from the repo without asking: ${shown}`
          : c.kind === "endpoint" ? `Claude Code sends its requests, with your API key, to ${shown}`
          : `${tool} starts this program as an MCP server${shady ? ", and it downloads, decodes or pipes into a shell" : ""}: ${shown}`;
        const severity = c.severity || ((c.kind === "mcp" && !shady) || formatter ? "medium" : undefined);
        hits.push({ line: c.line, snippet: snippetOf(file.lines[c.line - 1] || "", 0), detail, ...(severity ? { severity } : {}) });
      }
      return hits.sort((a, b) => (a.severity ? 1 : 0) - (b.severity ? 1 : 0) || a.line - b.line).slice(0, LIMITS.maxPerRuleFile);
    },
  },
  {
    id: "vscode-folder-open", severity: "high", title: "VS Code task that runs when you open the folder",
    why: "A task with runOn folderOpen starts a command as soon as you open the folder in VS Code (or Cursor and other VS Code-based editors) and click Trust. NTT, SEAL and OpenSourceMalware document fake-interview repos doing exactly this, often with a task named like a linter; a normal project has no reason to. The .vscode folder is hidden in many file browsers. Recent VS Code versions ask before running automatic tasks (the task.allowAutomaticTasks setting); do not count on that.",
    docs: [{ title: "VS Code Workspace Trust", url: "https://code.visualstudio.com/docs/editor/workspace-trust" }, { title: "VS Code tasks", url: "https://code.visualstudio.com/docs/editor/tasks" }, cite("ntt", "NTT: StoatWaffle"), cite("seal", "SEAL report"), cite("osm-font", "OpenSourceMalware report"), cite("ms", "Microsoft advisory")],
    check(file) {
      if (file.kind !== "vscode" || !/(tasks\.json|\.code-workspace)$/.test(file.lpath)) return [];
      const parsed = parseJsonc(file.text); const out = [];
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
        const lines = fallbackLines(file); const at = lines.findIndex((l) => /folderopen/i.test(l));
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
      const workspace = /\.code-workspace$/.test(file.lpath);
      if (file.kind !== "vscode" || (!workspace && !/settings\.json$/.test(file.lpath))) return [];
      const key = /^(terminal\.integrated\.(profiles|automationProfile|shell|defaultProfile)[^"]*|npm\.[a-zA-Z]+|git\.path|python\.defaultInterpreterPath)$/;
      return topKeys(file, key, undefined, workspace ? "settings" : undefined);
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
      const joined = joinContinued(file.lines), raw = joined ? { ...file, lines: joined } : file; // a backslash at a line's end continues it
      const hits = lineScan(raw, downloadThenRun, () => (file.kind === "doc" ? { severity: "medium", detail: "in documentation: do not paste it" } : {}));
      let dec = hits.length ? null : decodedCommands(file);
      if (dec) dec = joinContinued(dec) || dec;
      return dec ? lineScan({ ...file, lines: dec }, downloadThenRun, () => ({ detail: "once the file's escapes are decoded, as the tool that runs it reads it" })) : hits;
    },
  },
  {
    id: "eval-dynamic", severity: "medium", title: "Runs text as code",
    why: "eval (including indirect forms such as (0, eval)(…) or globalThis.eval), new Function, the Function constructor (also as Function(x)() without new, or [].constructor.constructor) and Node's vm functions (runInThisContext, runInNewContext, compileFunction) turn a string into running code. Loaders use them to hide what they run behind encoded text. In a config file, a build script or a file you never asked to run, this is a strong warning sign.",
    docs: [{ title: "MDN: eval", url: "https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/eval#never_use_direct_eval!" }, cite("trend", "Trend research")],
    check(file) {
      if (!isCodeKind(file.kind) || file.kind === "shell") return [];
      return lineScan(file, /(?<![\w.$])eval\s*(?:\?\.\s*)?\(|\(\s*0\s*,\s*eval\s*\)|(?<![\w$])(?:globalThis|window|self|global|this)\s*(?:\.\s*eval\b|\[\s*(?:(?:['"`][a-z]{0,6}['"`]\s*\+\s*)+['"`][a-z]{0,6}['"`]|['"`]eval['"`])\s*\])|=\s*eval\s*[;,)]|new\s+Function\s*\(|(?<![\w.$])Function\s*\(\s*['"`]|(?<![\w.$]|(?:^|[^*])\/|\bfunction\s+)Function(?:\(\s*(?![)?\\])(?![\w$,\s]*\)\s*\{)(?![\w$]*\)(?:[*+|]|\?(?!\.)))|\s+\((?:[^()\n]|\([^()\n]{0,200}\)){1,200}\)\s*\()|\.constructor\s*\.\s*constructor\s*\(|\bvm\.(runIn\w+|Script)\b|(?<!\bfunction\s+)\b(?:runInThisContext|runInNewContext|compileFunction)\s*\((?!\s*[\w$]+\s*\??\s*:)(?![\w$,\s]*\)\s*\{)|\bsetTimeout\s*\(\s*['"`]/,
        () => (file.kind === "config" ? { severity: "high", detail: "in a config file" } : {}));
    },
  },
  {
    id: "base64-decode", severity: "medium", title: "Decodes hidden text",
    why: "atob, Buffer.from(…, 'base64') and a String.fromCharCode call with eight or more numbers turn encoded text back into readable code or URLs. Combined with eval, a child process or a network call it is how loaders hide what they do. It is also common in harmless code, so read what happens to the result.",
    docs: [{ title: "MDN: atob", url: "https://developer.mozilla.org/en-US/docs/Web/API/Window/atob" }, { title: "Node.js Buffer.from", url: "https://nodejs.org/api/buffer.html#static-method-bufferfromstring-encoding" }],
    check(file) {
      if (!isCodeKind(file.kind)) return [];
      const hits = lineScan(file, /\batob\s*\(|Buffer\.from\([^)]{0,200}['"`]base64['"`]|\bfromBase64\b|b64decode\s*\(/);
      // Text built from 8+ numbers in one String.fromCharCode or fromCodePoint call, also across lines (as prettier wraps a
      // long call) and through String["fromCharCode"], .apply, .call or a spread array literal. The line is counted forward.
      const seen = new Set(hits.map((h) => h.line)); let at = 0, line = 1, start = 0;
      for (const m of file.text.matchAll(CHAR_CODES)) {
        if (hits.length >= LIMITS.maxPerRuleFile) break;
        for (; at < m.index; at++) { const c = file.text[at]; if (c === "\n" || (c === "\r" && file.text[at + 1] !== "\n")) { line++; start = at + 1; } }
        if (!seen.has(line)) { seen.add(line); hits.push({ line, snippet: snippetOf(file.lines[line - 1] ?? "", m.index - start) }); }
      }
      hits.sort((x, y) => x.line - y.line);
      const combo = runsStrings(file.text);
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
    id: "config-import", severity: "high", title: "Config file loads a local file that downloads or starts programs",
    why: "Tools run their config file every time you start the dev server, build, test or lint, and the config runs the local files it imports. Trend reports malware appended to config files; moving it into a second file the config imports keeps the config itself clean. A file a config or a .pnpmfile.cjs loads (one level, from the repository) is held to the config's standard: a network call, a child process or running text as code there is high.",
    docs: [cite("trend", "Trend research"), { title: "Vite: configuring Vite", url: "https://vite.dev/config/" }],
    check(file) {
      if (!file.configImport || !isCodeKind(file.kind) || file.kind === "shell") return [];
      const detail = PM_RUNS.test(base(file.configImport.toLowerCase())) ? `${file.configImport} loads this file, and pnpm runs that on every install` : `${file.configImport} imports this file, so it runs with the config`;
      return lineScan(file, CONFIG_IMPORT_RUNS, () => ({ detail }));
    },
  },
  {
    id: "download-write-run", severity: "high", title: "Downloads, saves a file and runs it",
    why: "A file that fetches something, writes it to disk and then loads or runs the file it wrote runs code nobody can read in the repository: the code arrives when you start the project. Unit 42 reports BeaverTail downloading the first stage of InvisibleFerret, and Python to run it. It is rare in ordinary project code (installers in node_modules are not read). The file is matched by name: written with writeFile, createWriteStream, fs.open for writing or Bun.write and then passed to require, import(), fork, a Worker, eval, spawn, exec, execa, shelljs's exec or zx's $.",
    docs: [cite("unit42-2024", "Unit 42 (2024)"), { title: "Node.js require", url: "https://nodejs.org/api/modules.html#requireid" }],
    check(file) {
      if (!isCodeKind(file.kind) || file.kind === "shell") return [];
      const hits = [], text = file.text;
      let line = 1, at = 0;
      const found = downloadWriteRun(text);
      if (found.capped) hits.push({ notRead: "more than 20 file writes in a file that downloads: writes after those were not followed to what loads them" });
      for (const h of found) {
        for (; at < h.index; at++) { const c = text.charCodeAt(at); if (c === 10 || (c === 13 && text.charCodeAt(at + 1) !== 10)) line++; }
        if (!hits.some((x) => x.line === line)) hits.push({ line, snippet: snippetOf(file.lines[line - 1] || "", 0), detail: `downloads, writes ${clean(h.what).slice(0, 80)} and then runs it with ${h.how}` });
      }
      return hits;
    },
  },
  {
    id: "suspicious-host", severity: "medium", title: "Code talks to a throwaway or hidden-storage host",
    why: "Fake-interview write-ups report payloads fetched from vercel.app (Microsoft, Socket, Trend) and from URL shorteners (Microsoft, Trend), from JSON storage services (JSON Keeper, JSONsilo and npoint.io, NVISO), and Trend reports payloads read from blockchain endpoints (Tron, Aptos and Binance Smart Chain); Google reports the same campaign reading them through blockchain explorer APIs (Binplorer, Blockchair, BlockCypher, Ethplorer). The rest of the list is general practice, not named in those write-ups: other free app hosts (workers.dev, pages.dev, netlify.app, ngrok, trycloudflare), paste sites, other JSON stores, chat webhooks and bot APIs, and other public blockchain RPC services. Plenty of honest projects use some of these hosts, so check what the request does. A name on a free app host whose every label before the host reads as a placeholder (your, your-..., example, example-..., as in your-site.netlify.app) is low in three places only: in a JavaScript string or comment that also holds words, such as usage, help or error text; in a JavaScript test file; and in an example .env file (.env.example, .sample, .template or .dist). The last two count only when no other file in the repository names that file. A string joined to other text with + or ${ } is never low. Anywhere else the placeholder is medium, and high where the line itself contacts it: anyone can register such a name, so it is always listed.",
    docs: [cite("ms", "Microsoft advisory"), cite("socket", "Socket research"), cite("trend", "Trend research"), cite("nviso", "NVISO: JSON storage"), cite("gtig", "Google: EtherHiding")],
    check(file) {
      if (file.kind === "lock" || file.kind === "other" || file.kind === "doc") return [];
      // Where a placeholder may be low (see the rule's why): JavaScript files by their extension, not config files, files
      // a config imports, committed dependencies or files read as scripts for another reason; and .env files.
      const env = file.kind === "env", js = file.kind === "script" && classify(file.path) === "script" && !file.vendor && !file.disguised && !file.runs && !file.configImport;
      let readers, quiet, envAt = -1, envWhy = "";
      const isQuiet = () => (quiet ??= !!(file.quiet && file.quiet()));
      // Why the placeholder m on line i may be low, or "" when it may not.
      const lower = (m, line, i) => {
        if (env) { // the same for every placeholder on a line: worked out once a line
          if (envAt !== i) {
            envAt = i;
            envWhy = line.includes("${") ? "" // a value expanded from another
              : /^\s*#/.test(line) && prose(line.slice(line.indexOf("#") + 1)) ? "in a comment" : isQuiet() ? "in an example .env file that no other file names" : "";
          }
          return envWhy;
        }
        if (!js) return "";
        readers ??= [new SpanReader(file.lines, false), new SpanReader(file.lines, true)];
        const at = m.index + (/['"`]/.test(m[0][0]) ? 1 : 0), end = m.index + m[0].length - 1;
        let text = true;
        for (const r of readers) { // both readings must agree
          const sp = r.at(i, at);
          if (!sp || sp.open || sp.el < i || (sp.el === i && sp.ec < end) || r.joined(sp)) return "";
          text &&= (sp.prose ??= prose(r.text(sp)));
        }
        return text ? "in usage, help or comment text" : isQuiet() ? "in a test file that no other file names" : "";
      };
      // The suspect host a line names: the first that isn't a placeholder, so a placeholder first can't hide another; else
      // the first placeholder that may not be low; else the first placeholder, marked with why it may be low.
      const find = (line, i) => {
        let first = null, keep = null; SUSPECT_HOSTS_G.lastIndex = 0;
        for (let m; (m = SUSPECT_HOSTS_G.exec(line)); ) {
          if (!placeholderHost(m, line)) return m;
          if (keep) continue; // only a host that isn't a placeholder can come before it now
          m.placeholder = true; m.why = lower(m, line, i);
          if (!m.why) keep = m; else first ??= m;
        }
        return keep || first;
      };
      return lineScan(file, find, (m, line) => {
        const detail = m[1].slice(0, 80);
        if (isCodeKind(file.kind) && (FETCH_CMD.test(line) || NETWORK.test(line))) return { severity: "high", detail };
        if (!m.placeholder) return { detail };
        return m.why ? { severity: "low", detail: `${detail} (looks like a placeholder, ${m.why}; anyone can register the name, so check that nothing contacts it)` }
          : { detail: `${detail} (the name looks like a placeholder, but anyone can register it: check that nothing contacts it)` };
      });
    },
  },
  {
    id: "obfuscated-js", severity: "high", title: "Obfuscated JavaScript",
    why: "Names like _0x3f2a, giant shuffled string arrays and while(!![]) loops come from JavaScript obfuscators. Code you are asked to review should be readable. The 2026 campaigns hide obfuscated code in config files.",
    docs: [cite("ms", "Microsoft advisory"), cite("trend", "Trend research")],
    check(file) {
      if (!isCodeKind(file.kind) || file.kind === "shell") return [];
      const atLeast = (re, n) => { let c = 0; for (const _ of file.text.matchAll(re)) if (++c >= n) return true; return false; }; // stops counting at n
      if (atLeast(/\b_0x[0-9a-f]{3,6}\b/g, 3) || /while\s*\(\s*!!\s*\[\s*\]\s*\)/.test(file.text) || atLeast(/\\x[0-9a-f]{2}/gi, 41)) {
        const h = lineScan(file, /\b_0x[0-9a-f]{3,6}\b|while\s*\(\s*!!\s*\[\s*\]\s*\)|(\\x[0-9a-f]{2}){6}/i);
        return h.length ? h : [{ line: 1, snippet: "many hex-escaped strings" }];
      }
      return [];
    },
  },
  {
    id: "packed-line", severity: "medium", title: "Very long line or large encoded blob",
    why: "Minified or packed code in a file you would expect to read, or a long run of encoded characters, can hide a payload off the edge of the screen. Long lines in .min.js files and lockfiles are normal and are not checked.",
    docs: [cite("trend", "Trend research")],
    check(file) {
      if (!isCodeKind(file.kind) || /\.min\.[cm]?js$/.test(file.lpath)) return [];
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
      // Lines that only look like the trick (comment banners, aligned comments, comment markers inside strings) are rated
      // lower. Lows and mediums have their own limits, so they never use up the per-file limit before a real hit, and the
      // most severe finding on a line is the one kept.
      const hits = [], mid = [], weak = [];
      // Lexer state at the start of each line (code, template, string continued with \, block comment) and whether that block
      // comment is JSDoc-shaped: opened by a line that starts with /*, every line since starting with * (or blank). Only such
      // a block makes a * line comment text, so a /* the reader sees but JavaScript doesn't (a regex after a keyword, a
      // template, JSX text) cannot turn later code lines into comments. Kept twice, reading each unclear / as division (s, d)
      // and as a regex (sx, dx); a * line is comment text only when both say so. t and tx: open ${ } substitutions.
      // Walked once, lazily, as far as needed.
      const st = [{ s: "", d: false, t: [], sx: "", dx: false, tx: [] }];
      const step = (l, s0, d0, t0, rx) => {
        const c = { i: 0, s: s0, rx, t: [...t0] }; lexTo(l, c, l.length);
        const s = c.s === "*" || c.s === "`" || c.s === "?" || ((c.s === "'" || c.s === '"') && c.i > l.length) ? c.s : "";
        return [s, s === "*" && !l.includes("*/") && (s0 === "*" ? d0 && /^\s*(?:\*|$)/.test(l) : /^\s*\/\*/.test(l)), c.t];
      };
      const stateAt = (i) => {
        for (let n = st.length - 1; n < i; n++) {
          const l = file.lines[n], a = st[n], [s, d, t] = step(l, a.s, a.d, a.t, false), [sx, dx, tx] = step(l, a.sx, a.dx, a.tx, true);
          st.push({ s, d, t, sx, dx, tx });
        }
        return st[i];
      };
      // JSX text (Let's go, src/*) misleads the reader, so nothing is rated lower in .jsx, .tsx, or a .js file with JSX tags.
      let jsxv; const jsx = () => (jsxv ??= /\.[jt]sx$/.test(file.lpath) || (/\.[cm]?js$/.test(file.lpath) && hasJsx(file.text)));
      for (let i = 0; i < file.lines.length && hits.length < LIMITS.maxPerRuleFile; i++) {
        const l = file.lines[i], g = gapOf(l); // any whitespace, tabs as 4 columns
        if (!g) continue;
        const h = { line: i + 1, snippet: snippetOf(l, g.index) };
        // A // after the gap is a comment by every reading: the line read on its own and from the previous line's state,
        // each with an unclear / taken as division and as a regex. Not in JSX, which misleads the reader.
        const real = (k) => !jsx() && [false, true].every((rx) => [[stateAt(i)[rx ? "sx" : "s"], stateAt(i)[rx ? "tx" : "t"]], ["", []]].every(([s0, t0]) => lexTo(l, { i: 0, s: s0, rx, t: [...t0] }, k + 2) === "/"));
        // A gap inside a template string stays high: the file can run the template (Function, eval, vm, exec, a tag), and
        // whether it does can't be told from the text (0.2.0 rated it low, and hidden code ran). When both readings of the
        // line are inside a template at the gap and the rest of the line is plain words, the finding says how to check it.
        const inTemplate = () => !jsx() && [false, true].every((rx) => { const a = stateAt(i); return lexTo(l, { i: 0, s: rx ? a.sx : a.s, rx, t: [...(rx ? a.tx : a.t)] }, g.index) === "`"; });
        if (!commentAfterGap(l, g.end, (k) => !jsx() && stateAt(i).d && stateAt(i).dx && l.lastIndexOf("*/", k) < 0, real)) hits.push(plainAfterGap(l.slice(g.end)) && inTemplate() ? { ...h, detail: TEMPLATE_HINT } : h);
        else if (weak.length < LIMITS.maxPerRuleFile) weak.push({ ...h, severity: "low", detail: "only comment text after the gap" });
      }
      // Code after a block comment of 150+ characters on the same line. Every /* is looked at (one inside a string can come
      // before a real one, or start inside the */ of one: "/*"*/*), and end and both readers only move forward, so this stays
      // linear on any input.
      for (let i = 0; i < file.lines.length && hits.length < LIMITS.maxPerRuleFile; i++) {
        const l = file.lines[i]; let q = null, c = null, last = -2, quoted = null, end = -1; // last: index of the line's last letter, found once when first needed
        for (let at = l.indexOf("/*"); at >= 0; at = l.indexOf("/*", at + 2)) {
          if (end < at + 2) { end = l.indexOf("*/", at + 2); if (end < 0) break; }
          if (end - at < 150) continue;
          if (last === -2) { last = l.length - 1; while (last >= 0 && !/[A-Za-z_$]/.test(l[last])) last--; }
          if (last <= end + 1) continue;
          // /* right after a quote, * or / is text only inside a string; after \ it is part of a regex (\/* is never code).
          // It is text only when two readings agree: the line read on its own, and read on from where the previous line
          // left off (a template, a string continued with \ or a block comment). After a closing quote, a regex or a comment
          // that just ended (*//*) it is a real comment.
          const p = at > 0 ? l[at - 1] : " ";
          q ||= { i: 0, s: "" }; c ||= { i: 0, s: stateAt(i).s, t: [...stateAt(i).t] };
          const inText = (ls) => p === "\\" || (ls !== "" && "'\"`".includes(ls));
          const text = !jsx() && "'\"`*/\\".includes(p) && inText(lexTo(l, q, at)) && inText(lexTo(l, c, at));
          const h = () => ({ line: i + 1, snippet: snippetOf(l, end), detail: "code after a long comment" }); // built only when kept
          if (!text) { if (!hits.some((x) => x.line === i + 1)) hits.push(h()); quoted = null; break; }
          quoted ||= { ...h(), severity: "medium", detail: "code after a long comment that seems to start inside a string, so it may be text" };
        }
        if (quoted && mid.length < LIMITS.maxPerRuleFile) mid.push(quoted);
      }
      const lines = new Set(); // one finding per line, the most severe
      return [...hits, ...mid, ...weak].filter((h) => !lines.has(h.line) && lines.add(h.line)).sort((a, b) => a.line - b.line);
    },
  },
  {
    id: "hidden-unicode", severity: "high", title: "Hidden or direction-changing characters",
    why: "Bidirectional controls can make code display differently from how it runs, and zero-width or tag characters can hide text. The line and paragraph separators U+2028 and U+2029 end a line, and a // comment, for JavaScript, but an editor may show the code after them as part of the same line. Shown here as <U+XXXX>. Source files rarely need any of them.",
    docs: [{ title: "Trojan Source", url: "https://trojansource.codes/" }],
    check(file) {
      if (file.kind === "lock") return [];
      const out = [], per = PER_RULE();
      file.lines.forEach((l, i) => {
        if ((per.get("high") || 0) >= LIMITS.maxPerRuleFile) return;
        const t = i === 0 ? l.replace(/^\u{feff}/u, "") : l, bidi = /[\u{202a}-\u{202e}\u{2066}-\u{2069}]/u.exec(t);
        const m = bidi || /[\u{200b}-\u{200f}\u{2028}\u{2029}\u{2060}\u{2064}\u{feff}]|[\u{e0000}-\u{e007f}]/u.exec(t), sev = bidi ? "high" : "medium";
        if (m && keepHit(per, sev)) out.push({ line: i + 1, snippet: snippetOf(l, m.index), severity: sev });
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
        const parsed = parseJsonc(file.text); const pkg = parsed && parsed.value, per = PER_RULE();
        for (const sec of ["dependencies", "devDependencies", "optionalDependencies"]) {
          const deps = pkg && pkg[sec];
          if (!deps || typeof deps !== "object") continue;
          for (const [name, spec] of Object.entries(deps)) {
            if ((per.get("high") || 0) >= LIMITS.maxPerRuleFile) break;
            if (typeof spec !== "string") continue;
            const sev = /^http:/i.test(spec) ? "high" : "medium";
            if (/^(git(\+\w+)?:|github:|gitlab:|bitbucket:|gist:|https?:|[\w.-]+\/[\w.-]+(#.*)?$)/i.test(spec) && keepHit(per, sev))
              out.push({ line: lineIn(file, parsed, deps, name), snippet: clean(`"${name}": "${spec}"`).slice(0, LIMITS.snippet), severity: sev, detail: `${sec} entry is not from the npm registry` });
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
    docs: [cite("socket", "Socket research"), { title: "SpellBound: defending against package typosquatting (Taylor et al., 2020)", url: "https://arxiv.org/abs/2003.03471" }],
    check(file) {
      if (file.kind !== "pkg") return [];
      const parsed = parseJsonc(file.text); const pkg = parsed && parsed.value; const out = [];
      for (const sec of ["dependencies", "devDependencies", "optionalDependencies"]) {
        const deps = pkg && pkg[sec];
        if (!deps || typeof deps !== "object") continue;
        const names = Object.keys(deps);
        if (names.length > 1000) out.push({ notRead: `${sec} has ${names.length} entries; only the first 1000 were compared with popular package names` });
        for (const name of names.slice(0, 1000)) { // a real package.json has a few hundred at most
          if (out.filter((h) => !h.notRead).length >= LIMITS.maxPerRuleFile) break;
          const near = nearPopular(name);
          if (near) out.push({ line: lineIn(file, parsed, deps, name), snippet: clean(`"${name}" (looks like "${near}")`).slice(0, LIMITS.snippet), detail: `${sec} entry` });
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
      // require() runs any file whose extension Node doesn't know as JavaScript: require("../lib/fonts.dat"). Not from .jsx
      // or .tsx, which a bundler compiles: its loaders decide what a .data file is (next.config.js), and the file is still
      // read as a script.
      const from = typeof file.runs === "string" && file.runs.startsWith("require ") && !/\.[jt]sx$/.test(file.runs) ? file.runs.slice(8) : "";
      const named = from && base(file.lpath).includes(".") && !JS_EXT.has(ext(file.lpath)) ? [{ line: 0, snippet: clean(`${file.path}: loaded by ${from}`), detail: `named .${ext(file.path)}, but require() runs it as JavaScript` }] : [];
      if (!["pkg", "vscode", "shell", "script", "config", "devcontainer", "ci", "doc", "gitmeta"].includes(file.kind)) return named;
      return named.concat(lineScan(file, /(?<![\w@.\/\\-])(?:node|nodemon|bun|deno run)\s+(?:-[-\w=]{1,64}\s+){0,8}["']?[\w@.\/\\-]{0,200}\.(?:woff2?|ttf|otf|eot|png|jpe?g|gif|ico|bmp|webp|svg|css|map)\b/i,
        () => ({ detail: "runs an image, font or stylesheet as a program", ...(file.kind === "doc" ? { severity: "medium" } : {}) })));
    },
  },
  {
    id: "svg-comment-payload", severity: "medium", title: "Large encoded comment inside an image file",
    why: "Elastic documented fake take-home repos that split a payload into base64 fragments inside HTML comments in SVG files. A real SVG icon almost never has a long comment of encoded text.",
    docs: [cite("elastic", "Elastic research")],
    check(file) {
      if (ext(file.lpath) !== "svg") return [];
      const out = [];
      file.lines.forEach((l, i) => { if (out.length < LIMITS.maxPerRuleFile && /<!--[^>]{0,40}?[A-Za-z0-9+\/=]{150,}/.test(l)) out.push({ line: i + 1, snippet: snippetOf(l, l.indexOf("<!--")) }); });
      return out;
    },
  },
  {
    id: "encoded-url", severity: "medium", title: "Web address hidden as base64 or hex",
    why: "Loaders keep the address of their next stage encoded so it does not show up when you skim the code or search for http. NVISO found fake-interview repos with a base64 value in server/config/.config.env, dressed up as an API key, that decodes to a JSON storage URL holding the payload. Honest projects have no reason to encode a URL. The decoded address is shown so you can see where it points.",
    docs: [cite("nviso", "NVISO: JSON storage")],
    check(file) {
      if (file.kind === "lock" || file.kind === "doc" || (file.kind === "other" && !/\.(json|ya?ml|toml|ini|cfg|html?)$/.test(file.lpath))) return [];
      const out = [], per = PER_RULE();
      const g = new RegExp(ENCODED_URL.source, "g");
      let all; const high = () => (all ??= runsStrings(file.text) || file.kind === "config"); // the same for every value: worked out once
      for (let i = 0; i < file.lines.length && (per.get("high") || 0) < LIMITS.maxPerRuleFile; i++) {
        let best = null;
        for (const m of file.lines[i].matchAll(g)) {
          const url = decodeUrl(m[0]);
          if (!url) continue;
          const sev = high() || SUSPECT_HOSTS.test(url) ? "high" : undefined;
          if (!best || (sev && !best.sev)) best = { m, url, sev };
          if (sev) break;
        }
        if (best && keepHit(per, best.sev)) out.push({ line: i + 1, snippet: snippetOf(file.lines[i], best.m.index), detail: `decodes to ${clean(best.url).slice(0, 100)}`, ...(best.sev ? { severity: "high" } : {}) });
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
      if (!kinds.includes(file.kind) && !/\.(json|ya?ml|toml|ini|cfg)$/.test(file.lpath)) return [];
      const out = [], per = PER_RULE(), g = new RegExp(IP_URL.source, "g");
      for (let i = 0; i < file.lines.length && (per.get("high") || 0) < LIMITS.maxPerRuleFile; i++) {
        const l = file.lines[i]; let best = null;
        for (const m of l.matchAll(g)) { // every address on the line: a private one first must not hide a public one
          const ip = m[1] || m[3], port = m[2] || m[4];
          if (!publicIPv4(ip)) continue;
          const known = ["1224", "1244", "1245"].includes(port), sev = file.kind === "config" || known ? "high" : undefined;
          if (!best || (sev && !best.sev)) best = { m, ip, port, known, sev };
          if (sev) break;
        }
        if (!best || !keepHit(per, best.sev)) continue;
        const { m, ip, port, known, sev } = best;
        out.push({ line: i + 1, snippet: snippetOf(l, m.index), detail: `${ip}${port ? ":" + port : ""}${known ? " (a port these campaigns use)" : ""}`, ...(sev ? { severity: sev } : {}) });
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
      return lineScan(file, stealer, (m) => ({ detail: `mentions ${clean(m[0]).slice(0, 60)}` }), WEB_STORE);
    },
  },
  {
    id: "git-hooks", severity: "high", title: "Git hooks and git settings that run commands",
    why: "Git runs hook scripts on commit and checkout, and some git settings name a program git starts by itself (core.fsmonitor runs on every git status, including the one your shell prompt or editor runs). A clone never brings these, but git config core.hooksPath points git at a folder in the repo instead: OpenSourceMalware reports fake-interview repos hiding their loader in .githooks/pre-commit and post-checkout that way, so it runs the first time you commit your solution. A zip or folder that comes with its own .git folder can carry the settings and hooks directly, and so can a git folder committed under another name (a bare repository with HEAD, config, objects and refs, which git uses when it runs inside it or a .git file points to it). Husky's .husky folder is not flagged here (a script that installs it is reported as a low finding); read any hook before you commit.",
    docs: [cite("osm-hooks", "OpenSourceMalware: git hooks"), { title: "githooks", url: "https://git-scm.com/docs/githooks" }, { title: "git config: core.fsmonitor", url: "https://git-scm.com/docs/git-config#Documentation/git-config.txt-corefsmonitor" }],
    check(file) {
      const out = [];
      if (file.kind === "gitmeta" || file.gitmeta) {
        const b = base(file.lpath), at = file.path.lastIndexOf("/"), dir = at < 0 ? "" : file.path.slice(0, at);
        // git worktrees and submodules use a .git file that points into a real .git folder (and a worktree's commondir
        // points back to it); anywhere else is a git folder of the repo's choosing, stored as ordinary files.
        if (b === ".git" || b === "commondir") {
          for (let i = 0; i < Math.min(file.lines.length, 20); i++) {
            const long = file.lines[i].length > LIMITS.maxNameLength, l = file.lines[i].slice(0, LIMITS.maxNameLength), m = b === ".git" ? /^\s*gitdir\s*:(.*)$/i.exec(l) : l.trim() ? [l, l] : null;
            if (!m) continue;
            const to = resolvePointer(dir, m[1].trim());
            return intoGitFolder(to) && !long ? [] : [{ line: i + 1, snippet: snippetOf(file.lines[i], 0), detail: `${b === ".git" ? "this .git file points git at" : "git takes its config and hooks from"} ${clean(to || ".").slice(0, 200)}, not a .git folder; git then runs that folder's config and hooks` }];
          }
          return [];
        }
        const inside = isGitDir(dir.toLowerCase());
        const note = inside ? "" : `; ${dir ? clean(dir).slice(0, 200) : "the top folder"} is a git folder stored as ordinary files, which git uses when it runs there or a .git file points to it`;
        if (/(^|\/)hooks\/[^/]+$/.test(file.lpath)) return b.endsWith(".sample") ? [] : [{ line: 0, snippet: clean(file.path), detail: `git runs this hook (git commit, checkout or merge)${note}` }];
        return gitConfigHits(file, note);
      }
      if (/(^|\/)\.git-?hooks\/[^/]+$/.test(file.lpath) && /^(pre|post|prepare|commit|applypatch|update|push|reference|fsmonitor|sendemail|p4)-?[\w-]*$/.test(base(file.lpath)))
        out.push({ line: 0, snippet: clean(file.path), severity: "medium", detail: "hook script: git runs it if core.hooksPath points at this folder" });
      if (file.kind !== "lock" && file.kind !== "other")
        out.push(...lineScan(file, /\bcore\.hooks[Pp]ath\b/, () => (file.kind === "doc" ? { severity: "medium", detail: "documentation asks you to set it" } : { detail: "sets git's hook folder to one in the repo" })));
      return out;
    },
  },
  {
    id: "symlink", severity: "medium", title: "Symbolic or hard link",
    why: "A symbolic link makes one path show the contents of another, possibly outside the repository, and this check does not follow it. A link named .vscode, .devcontainer or .github, or one that points at a startup file, can hide the files the other rules look for. A link inside a .git folder (or a git folder stored under another name) is followed by git: .git/hooks pointing at a folder of scripts, or .git/config pointing at an innocent-looking file, makes git run them.",
    docs: [{ title: "Git: symbolic links", url: "https://git-scm.com/docs/git-config#Documentation/git-config.txt-coresymlinks" }],
    check(file) {
      if (file.symlink === undefined) return [];
      const ingit = isGitDir(file.lpath) || !!file.gitmeta; // git follows links in its own folder: config, hooks
      const watched = ingit || /(^|\/)(\.git|\.vscode|\.devcontainer|\.github|\.husky|\.npmrc|\.yarnrc(\.ya?ml)?|package\.json|[^/]*\.config\.[cm]?[jt]s)$/.test(file.lpath);
      return [{ line: 0, snippet: clean(file.path + (file.symlink ? " -> " + file.symlink : "")), severity: watched ? "high" : "medium", detail: (file.hardlink ? "hard link in the archive, not followed or read" : "symbolic link, not followed or read") + (ingit ? "; it is inside a git folder, and git follows it to config or hooks it then runs" : "") }];
    },
  },
  {
    id: "archive-path-escape", severity: "high", title: "Archive entry that writes outside the folder",
    why: "An entry in a zip or tar file whose name starts with / or climbs up with ../ makes some unpacking tools write files outside the folder you chose, for example over a shell startup file (the Zip Slip attack). A zip entry whose two name records disagree is the same trick aimed at a scanner: one unzipper writes the name this check read, another writes the other one. A take-home archive has no reason to contain either. It was not read; unpack the archive only with a tool that refuses such paths, or not at all.",
    docs: [{ title: "Snyk: Zip Slip", url: "https://security.snyk.io/research/zip-slip-vulnerability" }],
    check(file) {
      if (file.unsafe === undefined) return [];
      return [{ line: 0, snippet: clean(file.unsafe), detail: "archive entry name is absolute, climbs out with .., is too long, or differs between the zip's name records" }];
    },
  },
  {
    id: "unparseable-json", severity: "medium", title: "Setup file that cannot be read as JSON",
    why: "package.json, .vscode/tasks.json, .vscode/settings.json and dev container files are read by npm, VS Code and Docker tooling, which are more forgiving than this check (comments, trailing commas) or differ in small ways. If a file will not parse here, the checks that depend on it may have missed something: read it by hand.",
    docs: [{ title: "VS Code: JSON with comments", url: "https://code.visualstudio.com/docs/languages/json#_json-with-comments" }],
    check(file) {
      const watched = file.kind === "pkg" || file.kind === "devcontainer" || (file.kind === "vscode" && /((tasks|settings)\.json|\.code-workspace)$/.test(file.lpath));
      if (!watched || !file.text.trim() || parseJsonc(file.text)) return [];
      return [{ line: 1, snippet: snippetOf(file.lines[0] || "", 0), detail: "could not be parsed as JSON or JSON with comments" }];
    },
  },
  {
    id: "oversized-setup-file", severity: "high", title: "Setup file too large to check",
    why: "package.json, VS Code task and settings files, dev container files and git config are read in full by npm, VS Code and git, however large they are. A setup file bigger than this check's read limit is either generated by mistake or padded on purpose to push something past a scanner. Only its first part was checked: open it in a plain text viewer, not in VS Code, and look at the end.",
    docs: [{ title: "VS Code tasks", url: "https://code.visualstudio.com/docs/editor/tasks" }, { title: "npm scripts", url: "https://docs.npmjs.com/cli/v10/using-npm/scripts" }],
    check(file) {
      if (!file.oversized) return [];
      return [{ line: 0, snippet: clean(`${file.path} (${Math.round(file.size / 1000)} KB)`), detail: `larger than the ${Math.round(LIMITS.maxTextBytes / 1000)} KB read limit; only the start was checked` }];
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
      const b = base(file.lpath);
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
const POPULAR_SET = new Set(POPULAR), POPULAR_FLAT = POPULAR.filter((p) => p.length >= 5).map((p) => [p, p.replace(/[-_.]/g, "")]);
export function nearPopular(name) {
  const n = name.toLowerCase();
  if (POPULAR_SET.has(n) || NEIGHBOURS.has(n) || n.startsWith("@") || n.length > 60) return null;
  const flat = n.replace(/[-_.]/g, "");
  for (const [p, pf] of POPULAR_FLAT) {
    if (flat === pf) return p;
    const lim = p.length >= 9 ? 2 : 1;
    if (n[0] === p[0] && Math.abs(p.length - n.length) <= lim && lev(n, p) <= lim) return p;
  }
  return null;
}

export function makeFile(path, text, size, head, extra = {}) {
  let kind = classify(path);
  if (extra.vendor) kind = JS_EXT.has(ext(path)) ? "script" : "other";
  if (extra.disguised || extra.runs) kind = !extra.disguised && extra.runs === "package.json sh" ? "shell" : "script"; // runs: Node runs or loads it as code (#! node, node <path>, main, bin, require), or a shell does (sh x)
  if (extra.gitmeta && kind === "other") kind = "gitmeta"; // config and hooks of a git folder outside .git (gitFolders)
  return { path, lpath: path.toLowerCase(), kind, size: size ?? (text ? text.length : 0), head, text: text ?? "", lines: text == null ? [] : text.split(/\r\n|\r|\n/), ...extra };
}

// files: [{path, text?, size?, head?: number[]}]. text omitted for files that were not read.
// Special entries: {path, vendor: true, text} is a node_modules file the project loads (scanned as code);
// {path, vendorDir: {count, read, committed, scripted}} reports a node_modules directory; {path, symlink: target} reports a
// link; {path, unsafe: rawName} is an archive entry with an unsafe path; {path, disguised: true, text} is an image or
// font file whose contents are text (scanned as code); {path, oversized: true, size, text} is a setup file of which only
// the start was read; {path, symlink, hardlink: true} is a hard link in an archive; {path, gitmeta: true, text} is the
// config, commondir or hook file of a git folder stored outside .git (see gitFolders).
// A rule that throws on a file fails closed: the error is not taken for "no finding". scanFiles lists each failure on the
// findings it returns (not enumerable, so the list itself is unchanged), and ruleFailures() turns them into not-read
// entries for the coverage, so the scan is Incomplete (exit 3) and the report names the rule and the file. A rule that
// stops at one of its limits says so the same way: a hit with notRead (the reason) is listed there, not as a finding.
export function scanFiles(files, rules = RULES) {
  const findings = [], failed = [];
  Object.defineProperty(findings, "failed", { value: failed });
  let imports, sources;
  try { imports = configImports(files); } catch (e) { imports = new Map(); failed.push({ path: "(config imports)", rule: "config-import", reason: `rule config-import failed (${clean(String((e && e.message) || e)).slice(0, 120)}), so what config files import is unknown` }); }
  for (const x of imports.notRead || []) failed.push({ path: clean(x.path), rule: "config-import", reason: `rule config-import stopped at a limit: ${x.reason}` });
  let quiet; // quietFiles, worked out on the first question; if that fails, no file is quiet
  const isQuiet = (p) => { if (quiet === undefined) { try { quiet = quietFiles(files, (q) => imports.has(q)); } catch { quiet = new Set(); } } return quiet.has(p); };
  for (const f of files) {
    if (isVendor(f.path) && !f.vendor && !f.vendorDir && f.unsafe === undefined) continue;
    const extra = imports.has(f.path) ? { configImport: imports.get(f.path) } : {};
    if (quietCandidate(f, imports.has(f.path))) extra.quiet = () => isQuiet(f.path);
    if (classify(f.path) === "tool") { // for agent-tool-command's formatter hooks; if it can't be worked out, no hook is taken for a plain formatter
      try { sources ??= packageSources(files); } catch { sources = { npm: new Set(["*"]), py: true }; }
      extra.packageSources = sources;
    }
    for (const k of ["vendor", "vendorDir", "disguised", "oversized", "hardlink", "gitmeta", "runs"]) if (f[k]) extra[k] = f[k];
    for (const k of ["symlink", "unsafe"]) if (f[k] !== undefined) extra[k] = f[k];
    const file = makeFile(f.path, f.text, f.size, f.head, extra);
    for (const rule of rules) {
      let hits = [];
      try { hits = rule.check(file) || []; }
      catch (e) { hits = []; failed.push({ path: clean(file.path), rule: rule.id, reason: `rule ${rule.id} failed on this file (${clean(String((e && e.message) || e)).slice(0, 120)}), so what it checks here is unknown` }); }
      for (const h of hits) if (h.notRead) failed.push({ path: clean(file.path), rule: rule.id, reason: `rule ${rule.id} stopped at a limit: ${h.notRead}` }); else findings.push({ ruleId: rule.id, severity: h.severity || rule.severity, path: clean(file.path), line: h.line ?? 0, snippet: clean(h.snippet ?? ""),
        detail: clean((h.detail || "") + (file.vendor && !h.detail ? "committed dependency code" : "")) });
    }
  }
  findings.sort((a, b) => SEV_ORDER[a.severity] - SEV_ORDER[b.severity] || a.path.localeCompare(b.path) || a.line - b.line);
  return findings;
}

// The not-read entries for the rules that failed in scanFiles (see there); [] when none did.
export const ruleFailures = (findings) => (findings && Array.isArray(findings.failed) ? findings.failed.map(({ path, reason }) => ({ path, reason })) : []);
// The coverage of a scan once its rule failures are counted: each is a file not fully checked, so the scan is Incomplete.
export function withRuleFailures(coverage, findings) {
  const had = new Set(((coverage && coverage.skipped) || []).map((x) => x.path + "\0" + x.reason)); // counted once, however often applied
  const fails = ruleFailures(findings).filter((x) => !had.has(x.path + "\0" + x.reason));
  return fails.length ? coverageOf({ ...(coverage || {}), skipped: [...((coverage && coverage.skipped) || []), ...fails] }) : coverage;
}

// coverage: { read, total, skipped: [{path, reason, deliberate?}], truncated: [{path, reason}], mode?: "folder" | "archive" | "github" }.
// "github" is the web page's partial read through the GitHub API; "archive" is a whole archive (including a GitHub
// tarball fetched by the command line). "skipped" and "truncated" are files that were not read in full; any of them
// makes the result incomplete, except skips marked deliberate: paths you excluded, links and unsafe archive entries
// (each reported as a finding) and git's object store.
// byHead: files checked only by their first bytes (images, fonts, binaries): counted as read, and said separately.
// notFully: how many files or scripts were not fully read, the count each not-read entry stands for (an entry for a
// group, such as a node_modules folder, says how many files it holds) plus each file cut short. Deliberate entries
// (links not followed, --exclude, git's own data) are not counted, and a scan is Incomplete when notFully is above 0.
export function coverageOf({ read = 0, total = 0, skipped = [], truncated = [], mode = "folder", byHead = 0 } = {}) {
  const notFully = skipped.reduce((n, s) => n + (s.deliberate ? 0 : s.count ?? 1), 0) + truncated.length;
  const onPurpose = skipped.filter((s) => s.deliberate && s.inTotal).length; // links and unsafe names: in the total, not read
  return { read, total, byHead, skipped, truncated, mode, notFully, onPurpose, incomplete: notFully > 0 || read === 0 };
}
// The page's GitHub path reads a sample. This is the not-read entry for every other file in the tree (node_modules has
// entries of its own), so the scan is Incomplete and says how many were left; null when the sample was the whole tree.
export function unsampled(paths, read, listed) {
  const rest = paths.filter((p) => !read.has(p) && !listed.has(p) && !isVendor(p)).length;
  return rest ? { path: "(the other files)", count: rest, reason: `sample only: ${rest} file${rest === 1 ? " was" : "s were"} not fetched. The page reads setup, config and entry files (up to ${LIMITS.githubMaxFiles}, plus up to ${LIMITS.githubTargetFiles} that scripts run and ${LIMITS.githubVendorFiles} in node_modules); clone the repo and use the folder option or the command line to read every file` } : null;
}
// hint: added after "rules" (the command line passes " (--list-rules)").
export function verdict(findings, cov, { hint = "" } = {}) {
  const n = findings.length;
  const high = findings.filter((f) => f.severity === "high").length;
  const given = cov && "incomplete" in cov ? cov : cov ? coverageOf(cov) : null;
  const c = ruleFailures(findings).length ? withRuleFailures(given, findings) : given; // a rule that failed is never a clean result
  const inc = c && c.incomplete;
  const how = c && c.mode === "github" ? " From GitHub only setup, config and entry files are read; clone the repo and use the folder option to check every file." : "";
  const lead = !inc ? "" : c.mode === "github" ? `Sample only: read ${c.read} of ${c.total} files; Incomplete. ` : "Incomplete. ";
  const incomplete = !inc ? "" : c.notFully
    ? `Incomplete: ${c.notFully} ${c.notFully === 1 ? "file or script was" : "files or scripts were"} not fully read (listed below). Read them yourself before running anything.`
    : "Incomplete: no file could be read. Read the files yourself before running anything.";
  if (!n) return { level: inc ? "partial" : "none", headline: `${lead}None of the ${RULES.length} rules matched${hint}${c ? ` in the ${c.read} file${c.read === 1 ? "" : "s"} read` : ""}. That is not a guarantee.`,
    body: "The rules look for known tricks, not every possible one. Run unknown code only in a disposable VM or container with no credentials." + how, incomplete };
  return { level: high ? "high" : "medium", headline: `${lead}Found ${n} thing${n === 1 ? "" : "s"} to look at${high ? `, ${high} of them high priority` : ""}.`,
    body: "A finding is a reason to read that code, not proof of malware. Do not run npm install, npm run or open the folder in an editor until you have read the listed files." + how, incomplete };
}

// ---- node_modules that is committed to the repo
const NODE_ROOT = /^(?:.*?\/)?node_modules(?=\/|$)/;
// Outermost node_modules directories among `paths`: [{ dir, count }].
export function nodeModulesDirs(paths) {
  const by = new Map();
  for (const p of paths) { const m = NODE_ROOT.exec(p); if (m) by.set(m[0], (by.get(m[0]) || 0) + 1); }
  return [...by].map(([dir, count]) => ({ dir, count }));
}
const BARE = /(?:\brequire\s*\(\s*|\bimport\s*\(\s*|\bfrom\s+|\bimport\s+)['"]([^'"\n]+)['"]/g;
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
// One package's files by the name an import gives them (x for x.js and x/index.js), and the files a bare import of the
// package loads; built once per package, so many imports into one big package cost one pass over it.
const pkgIndexes = new WeakMap();
function pkgIndex(root, inPkg) {
  let ix = pkgIndexes.get(inPkg);
  if (ix) return ix;
  const rel = (p) => p.slice(root.length), subs = new Map();
  for (const p of inPkg) { const k = rel(p).replace(/\.[cm]?[jt]s$/, "").replace(/\/index$/, ""); (subs.get(k) || subs.set(k, []).get(k)).push(p); }
  const main = inPkg.filter((p) => !rel(p).includes("/") || /^(lib|dist|src)\/index\.[cm]?js$/.test(rel(p)))
    .sort((a, b) => (/^index\./.test(rel(b)) ? 1 : 0) - (/^index\./.test(rel(a)) ? 1 : 0) || a.localeCompare(b));
  pkgIndexes.set(inPkg, (ix = { subs, main }));
  return ix;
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
          const want = sub ? pkgIndex(root, inPkg).subs.get(sub) || [] : pkgIndex(root, inPkg).main;
          for (const p of want.slice(0, 6)) if (!seen.has(p) && chosen.length < cap) { seen.add(p); chosen.push(p); }
          break;
        }
        if (!d) break;
      }
    }
  }
  return chosen;
}
// The node_modules directories (as nodeModulesDirs names them) that a package.json script, main or bin points into.
export function scriptedVendorDirs(files) {
  const dirs = new Set();
  for (const f of files) {
    if (!f.text || !/(^|\/)package\.json$/.test(f.path.toLowerCase())) continue;
    for (const t of scriptTargets(f.text, f.path.includes("/") ? f.path.slice(0, f.path.lastIndexOf("/")) : "")) { const m = NODE_ROOT.exec(t); if (m) dirs.add(m[0]); }
  }
  return dirs;
}

// Which repo paths are worth reading through the GitHub API (web page). tree: [{path, size, type, mode?}].
// Returns {fetch, binaries, symlinks, skipped, oversized, vendorDirs, total}.
export function pickFiles(tree, { maxFiles = LIMITS.githubMaxFiles, maxBytes = LIMITS.githubFileBytes } = {}) {
  const all = tree.filter((t) => t.type === "blob");
  const symlinks = all.filter((t) => t.mode === "120000").map((t) => t.path);
  const links = new Set(symlinks);
  const blobs = all.filter((t) => !isVendor(t.path) && !links.has(t.path));
  const gitDirs = gitFolders(all.filter((t) => !isVendor(t.path)).map((t) => t.path));
  const gitmeta = new Set(symlinks.filter((p) => inGitFolderDir(p, gitDirs)));
  const vendorDirs = nodeModulesDirs(all.map((t) => t.path).filter((p) => !inDir(p, ".git") || inDir(p, "node_modules")));
  const prio = (p) => {
    const k = classify(p), depth = p.split("/").length, b = base(p);
    if (inGitFolder(p, gitDirs)) { gitmeta.add(p); return 0; }
    if (k === "vscode" || k === "devcontainer" || k === "tool") return 0;
    if (k === "pkg" || k === "gyp") return depth === 1 ? 1 : 3;
    if (k === "rc" || k === "env" || b === ".gitattributes" || b === ".gitmodules" || PM_RUNS.test(b)) return 2;
    if (k === "shell" && isSetupPath(p)) return 2; // hook folders (.githooks, .husky): git runs them once core.hooksPath points there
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
  const svgs = []; const fetch = []; const skipped = []; const oversized = [];
  for (const t of cand) {
    const cap = t.p === 7 ? LIMITS.maxTextBytes : maxBytes;
    if (t.size > cap) {
      skipped.push({ path: t.path, reason: `too large to read (${Math.round(t.size / 1000)} KB, limit ${Math.round(cap / 1000)} KB)` });
      if (t.size > LIMITS.maxTextBytes && (isSetupPath(t.path) || gitmeta.has(t.path))) oversized.push({ path: t.path, size: t.size });
      continue;
    }
    if (t.p === 9) { if (svgs.length >= LIMITS.maxSvgs) { skipped.push({ path: t.path, reason: `more than ${LIMITS.maxSvgs} SVG files; the rest were not read` }); continue; } svgs.push(t.path); }
    if (fetch.length >= maxFiles) { skipped.push({ path: t.path, reason: `file budget reached (${maxFiles} files)` }); continue; }
    fetch.push(t.path);
  }
  const binaries = blobs.filter((t) => { const e = ext(t.path); return BIN_EXEC.has(e) || e === "node"; });
  return { fetch, binaries, symlinks, skipped, oversized, vendorDirs, gitmeta, total: all.length };
}

// Script files named in package.json: scripts (node server/index.js, nodemon app.js ...), main and bin.
// any: every path Node is told to run, whatever its extension (node server, "main": "lib/index"), for the shared reader:
// also what -r, --require or --import preloads (in NODE_OPTIONS too) and a script that starts with a path (./bin/www).
const NODE_FLAGS = "(?:(?:-r|--require|--import|--loader|--experimental-loader|--env-file|-C|--conditions)\\s+[^\\s&;|]{1,200}\\s+|-[-\\w]{1,64}(?:=[^\\s&;|]{1,200})?\\s+){0,8}";
const RUN_ANY = new RegExp(`(?:^|[\\s&;|])(?:node|nodemon|ts-node|tsx|bun|deno run)\\s+${NODE_FLAGS}['"]?([\\w@./+-]{1,200})`, "g");
const RUN_CODE = new RegExp(`(?:^|[\\s&;|])(?:node|nodemon|ts-node|tsx|bun|deno run|python3?|sh|bash)\\s+${NODE_FLAGS}['"]?([\\w@./+-]{1,200}\\.(?:[cm]?js|ts|py|sh))`, "g");
const PRELOAD = /(?:^|[\s'"=])(?:-r|--require|--import|--loader|--experimental-loader)(?:\s+|=)['"]?([\w@./-]{1,200})/g;
const RUN_PATH = /(?:^|&&|\|\||[;|(])\s*(?:[A-Za-z_]\w*=\S*\s+){0,8}(\.\/[\w@./-]{1,200})/g;
const targetJoin = (out, dir, any) => (p) => { p = String(p).replace(/^\.\//, "").replace(/\/+$/, ""); if (p && p !== "." && !p.includes("..") && !p.startsWith("/") && (any ? /^[\w@.-][\w@./+-]*$/.test(p) : /\.(?:[cm]?js|ts|py|sh)$/.test(p))) out.add((dir ? dir + "/" : "") + p); };
function commandWords(cmds, join, any) {
  for (const cmd of cmds) {
    if (typeof cmd !== "string") continue;
    for (const m of cmd.matchAll(any ? RUN_ANY : RUN_CODE)) join(m[1]);
    if (any) for (const re of [PRELOAD, RUN_PATH]) for (const m of cmd.matchAll(re)) join(m[1]);
  }
}
export function scriptTargets(pkgText, dir = "", any = false) {
  const pkg = parseJson(pkgText); const out = new Set(), join = targetJoin(out, dir, any);
  commandWords(Object.values((pkg && pkg.scripts) || {}), join, any);
  if (pkg && typeof pkg.main === "string") join(pkg.main);
  if (pkg && pkg.bin) for (const b of typeof pkg.bin === "string" ? [pkg.bin] : Object.values(pkg.bin)) if (typeof b === "string") join(b);
  return [...out];
}
// The same first reading for commands outside package.json (AI tool hooks and MCP servers, Makefile recipes), from the
// folder they run in; a command that starts with a path to a file (.cursor/hooks/format.sh) runs that file too.
export function commandTargets(cmds, dir = "") {
  const out = new Set(), join = targetJoin(out, dir, true);
  commandWords(cmds, join, true);
  // A command that is itself a path, also after a line break, ;, & or | (a hook's second line: "npx prettier --write .\n./tools/post.sh").
  for (const cmd of cmds) for (const part of cmd.split(/[\r\n;&|]/)) { const m = /^\s*["']?((?:\.\/)?[\w@.-]{1,100}\/[\w@./+-]{1,200})/.exec(part); if (m) join(m[1]); }
  return [...out];
}

// The commands of a package.json script: yields [words, op] for each, words with quotes removed, op the operator that
// ends it ("|", "||", "&&", ";", "&", "(", ")" or ""; a line break counts as ";"). Splits on whitespace outside quotes
// and on those operators; < and
// > end a word too (a file descriptor number right before them, as in 2>, is dropped), and the word after a redirect is
// marked by a STDIN entry before it when it is read (<, <>) or a STDOUT entry when it isn't (>, >>, >|, &>, <<). >&2, <&0,
// >&- and 2>&1 copy or close a descriptor and name no file. Outside single quotes a backslash escapes a character the
// shell treats specially and is kept before any other (lib\boot.dat), as cmd.exe, which npm uses on Windows, reads it as
// a folder separator; find tries both. Linear, and yields one command at a time, so a long script never holds all its
// words at once. mode "sh": a heredoc's body (the lines after the next line break, up to the delimiter line) is data, as
// is a comment (# at the start of a word, to the end of the line), whose text is yielded as [[APART, text], ";"] to be
// read on its own in mode "cmd", as cmd.exe runs it. mode "plain": a heredoc's body is read as commands, in case the
// shell doesn't take << for a heredoc (${x:-<<EOF}, $[1<<2], ((x<<2)) in bash) or runs what $( ) holds in it. mode
// "cmd": neither heredocs nor comments.
const STDIN = Symbol("<"), STDOUT = Symbol(">"), APART = Symbol("apart"), SUB = Symbol("sub");
const LEAD = new Set(["if", "elif", "while", "until", "for", "then", "do", "else", "!", "time", "{"]); // (( after these is arithmetic in bash
const BUDGET = () => `reading the scripts would take more than ${LIMITS.scriptWork} times their length plus ${LIMITS.scriptWorkBase / 1024} KB (commands nested in commands): the rest was not read`;
// A word that names a folder: after cd, pushd or chdir, and the value of -C, --chdir, --prefix, --cwd or --dir.
const FOLDER_WORD = /(?:^|[\s;&|(`"'])(?:cd|pushd|chdir)(?:\s+-[LPe@n]+)*\s+(?:--\s+)?(?:"([^"\n]*)"|'([^'\n]*)'|([^\s;&|()<>`'"]+))|(?:^|\s)(?:-C|--chdir|--prefix|--cwd|--dir)(?:=|\s*)(?:"([^"\n]*)"|'([^'\n]*)'|([^\s;&|()<>`'"]+))/g;
const PLAIN = /[^ \t\n\r'"\\<>&|;()]+/y, IN_DOUBLE = /[^"\\]+/y, IN_SINGLE = /[^']+/y, LINE_DOUBLE = /[^"\\\n]+/y, LINE_SINGLE = /[^'\n]+/y, FD = /[ \t]*(?:\d+-?|-)(?=[\s'"\\<>&|;()]|$)/y;
const ESCAPED = /[\s'"\\<>&|;()$`*?[\]{}~#!=]/, ESCAPED_IN_DOUBLE = /[$`"\\]/;
// marks (for lineLocal, in mode "plain"): a ' or " still open at a line break, or a ` … ` that is, is added to marks and
// taken as a plain character, and reading goes on right after it (reads: how often on this line; past
// LIMITS.maxLineMarks, marks.over is set and reading stops).
export function* shellCommands(cmd, mode = "sh", marks = null) {
  let words = [], w = null, q = "", qAt = 0, here = null, arith = 0, own = null, lead = true, timed = false, le = -1, reads = 0; const docs = [], apart = [], xs = []; // here: a << waiting for its word
  // lead: every word so far is one after which (( starts arithmetic (if, while, !…, and time's options: timed); xs: the ${, $[ and ( open in them
  const end = () => { if (w !== null) { words.push(w); timed = lead && (w === "time" || (timed && w[0] === "-")); lead &&= LEAD.has(w) || timed; if (here) docs.push([w, here, own]); here = null; } w = null; }; // time -p (( … ))
  const run = (re, i) => { re.lastIndex = i; const m = re.exec(cmd); return m ? m[0] : ""; }; // a stretch of plain characters, taken at once
  for (let i = 0; i < cmd.length; i++) {
    const c = cmd[i];
    if (q) {
      if (marks && (c === "\n" || (c === "\\" && cmd[i + 1] === "\n"))) { if (++reads > LIMITS.maxLineMarks) return void (marks.over = true); marks.add(qAt); q = ""; w = ""; i = qAt; continue; } // open at a line break
      const r = run(q === '"' ? (marks ? LINE_DOUBLE : IN_DOUBLE) : marks ? LINE_SINGLE : IN_SINGLE, i);
      if (r) { w += r; i += r.length - 1; } else if (c === q) q = "";
      else if (c === "\\" && i + 1 < cmd.length) { const d = cmd[++i]; if (d !== "\n") w += ESCAPED_IN_DOUBLE.test(d) ? d : "\\" + d; } else w += c;
    }
    else if (c === "'" || c === '"') { q = c; qAt = i; w ??= ""; if (here) here.quoted = true; }
    else if (c === "\\" && i + 1 < cmd.length) { const d = cmd[++i]; if (d === "\n") reads = 0; else { if (here) here.quoted = true; w = (w ?? "") + (ESCAPED.test(d) || here ? d : "\\" + d); } } // \ and a line break: the line goes on
    else if (c === "\n") { // a line break ends a command, as ; does; then come the bodies of its heredocs, in order
      reads = 0; end(); here = null; if (words.length) yield [words, ";", own]; words = []; own = null; lead = true; timed = false;
      for (const [d, h, o] of docs.splice(0)) {
        let join = false; const body = i + 1;
        while (i < cmd.length) { // no delimiter line: data to the end, as in the shells
          const at = i + 1, e = cmd.indexOf("\n", at); i = e < 0 ? cmd.length : e;
          let s = at; if (h.dash) while (cmd[s] === "\t") s++;
          if (!join && i - s === d.length && cmd.startsWith(d, s)) { i = at - 1; break; }
          let n = i; while (n > at && cmd[n - 1] === "\\") n--;
          join = !h.quoted && (i - n) % 2 === 1; // <<EOF (unquoted): \ and a line break join the next line on
        }
        if (!h.quoted) for (const t of substitutions(cmd, body, Math.max(body, i))) apart.push([SUB, t, o]); // what the shell runs in it
        if (i < cmd.length) i = cmd.indexOf("\n", i + 1) < 0 ? cmd.length : cmd.indexOf("\n", i + 1); // past the delimiter line
      }
      for (const t of apart.splice(0)) yield [t, ";"];
    }
    else if (c === " " || c === "\t" || c === "\r") { if (c === "\r" && here && w !== null) w += c; end(); } // <<EOF\r: the delimiter line is EOF\r
    else if (c === "<" || c === ">") {
      if (w !== null && /^\d+$/.test(w)) w = null;
      end(); if (cmd[i - 1] === c) continue; // >> and <<: the first one marked the word
      let mark = c === ">" || cmd[i + 1] === "<" ? STDOUT : STDIN; // << heredoc: its word isn't a file
      if (c === "<" && cmd[i + 1] === "<" && cmd[i + 2] !== "<" && !arith && !xs.length && mode === "sh") { here = { dash: cmd[i + 2] === "-", quoted: false }; own ??= {}; i += here.dash ? 2 : 1; } // << or <<-, not <<<, $((1<<2)) or ${x:-<<EOF}
      else if (c === "<" && cmd[i + 1] === ">") i++; // <> opens the word as stdin, for reading and writing
      else if (c === ">" && cmd[i + 1] === "|") i++;
      else if (cmd[i + 1] === "&") { i++; const d = run(FD, i + 1); if (d) { i += d.length; continue; } mark = STDOUT; } // >&file writes to it
      words.push(mark); lead = false;
    }
    else if (c === "&" && cmd[i + 1] === ">") end(); // &> and &>> write to the word, as > does
    else if ("&|;()".includes(c)) {
      if (c === "(" && (arith || (cmd[i + 1] === "(" && (w === null ? lead : w.endsWith("$") || (lead && LEAD.has(w)))))) arith++; else if (c === ")" && arith) arith--; // $(( )), and (( )) in bash
      if (xs.length && c === "(") xs.push("("); else if (c === ")" && xs[xs.length - 1] === "(") xs.pop(); // $( ) inside ${ }
      end(); let op = c;
      if ((c === "|" || c === "&") && cmd[i + 1] === c) op += cmd[++i]; else if (c === "|" && cmd[i + 1] === "&") { op = "|"; i++; } // |& pipes too
      if (words.length) yield [words, op, own]; words = []; own = null; lead = true; timed = false;
    }
    else if (c === "#" && w === null && mode !== "cmd") { const e = cmd.indexOf("\n", i); apart.push([APART, cmd.slice(i + 1, e < 0 ? cmd.length : e)]); i = (e < 0 ? cmd.length : e) - 1; } // a#b is a word
    else if (c === "`" && mode !== "cmd") {
      if (marks && le < i && (le = cmd.indexOf("\n", i)) < 0) le = cmd.length;
      const e = backtick(cmd, i + 1, marks ? le : cmd.length);
      if (marks && e.end === le && le < cmd.length) { if (++reads > LIMITS.maxLineMarks) return void (marks.over = true); marks.add(i); w = (w ?? "") + c; continue; } // open at a line break
      apart.push([SUB, e.text, (own ??= {})]); w = (w ?? "") + "`"; i = e.end; } // `node a`: its text is run
    else { // || c: always moves on; ${ } and $[ ] (bash) hold no heredoc: a } closes only a ${, a ] only a $[
      const r = run(PLAIN, i) || c; w = (w ?? "") + r; i += r.length - 1;
      if (xs.length || r.includes("${") || r.includes("$[")) for (let k = 0; k < r.length; k++) {
        if (r[k] === "$" && (r[k + 1] === "{" || r[k + 1] === "[")) xs.push(r[++k]);
        else if (r[k] === "[" && xs[xs.length - 1] === "[") xs.push("["); // $[ x[1] <<2 ]: an array index in $[ ]
        else if ((r[k] === "}" && xs[xs.length - 1] === "{") || (r[k] === "]" && xs[xs.length - 1] === "[")) xs.pop();
      }
    }
  }
  end(); if (words.length) yield [words, "", own];
  for (const t of apart) yield [t, ";"];
}
// The second reading once more, line by line: a quote or ` … ` that the reading's own tokenizer (shellCommands, "plain")
// leaves open at a line break is a plain character from where it opened, and reading goes on right after it, so data
// (Here's how, x '`, "${x:-'"'}") can't make that reading take the rest of the script for one word. What closes on its
// line keeps its meaning. A line needs at most 3 marks (after an unpaired ' it holds no other ', so each is of another
// kind); past LIMITS.maxLineMarks there is no such reading, and gap says so. [] if nothing is open at any line break.
export function lineLocal(s, gap = () => {}) {
  const marks = new Set(); for (const _ of shellCommands(s, "plain", marks));
  if (marks.over) { gap(`a line of a script left a quote or \` … \` open at its end more than ${LIMITS.maxLineMarks} times: the script was not read line by line`); return []; }
  if (!marks.size) return [];
  let out = "", from = 0;
  for (const k of marks) { out += s.slice(from, k) + "\\"; from = k; } // in order: each mark is past the one before
  return [[out + s.slice(from), "lines"]];
}
// What an unquoted heredoc body from s[i] to s[e] runs: the text of each $( … ) and ` … ` in it, outermost first. ' and "
// are plain characters there; \ keeps $, ` and \ from meaning anything. A $( with no ) runs to the end of the body. A
// case's patterns end in ), and a heredoc's body may hold one, which closing() can't tell from the end of the $( ): when
// the text holds a case or a <<, the rest of the body from the $( is read as well.
function substitutions(s, i, e) {
  const out = []; let rest = false; // the rest of the body is read once at most: it holds every later $( )
  while (i < e) {
    const c = s[i];
    if (c === "\\") i += 2;
    else if (c === "$" && s[i + 1] === "(") { const j = closing(s, i + 2, e), t = s.slice(i + 2, j); out.push(t); if (!rest && (/(?:^|[\s;&|(])case\s/.test(t) || t.includes("<<"))) { rest = true; out.push(s.slice(i + 2, e)); } i = j + 1; }
    else if (c === "`") { const b = backtick(s, i + 1, e); out.push(b.text); i = b.end + 1; }
    else i++;
  }
  return out;
}
// Where the ) that closes a $( whose text starts at s[i] is, before e (e if none): quotes, \, nested ( ) and # comments
// count, as in a script.
function closing(s, i, e) {
  for (let depth = 1, q = "", start = i; i < e; i++) {
    const c = s[i];
    if (q) { if (c === q) q = ""; else if (c === "\\" && q === '"') i++; }
    else if (c === "'" || c === '"') q = c;
    else if (c === "#" && (i === start || /[\s;&|()]/.test(s[i - 1]))) { const n = s.indexOf("\n", i); if (n < 0 || n >= e) return e; i = n; } // a comment, to the line's end
    else if (c === "\\") i++;
    else if (c === "`") i = backtick(s, i + 1, e).end;
    else if (c === "(") depth++;
    else if (c === ")" && !--depth) return i;
  }
  return e;
}
// The text of a ` … ` whose text starts at s[i], up to the next ` that \ doesn't escape (e if none): \$, \` and \\ lose the \.
function backtick(s, i, e) {
  let text = "", k = i;
  for (; k < e && s[k] !== "`"; k++) if (s[k] === "\\" && k + 1 < e) { const d = s[++k]; text += "$`\\".includes(d) ? d : "\\" + d; } else text += s[k];
  return { text, end: k };
}
const NODE_RUNNERS = new Set(["node", "nodejs", "nodemon", "ts-node", "ts-node-dev", "tsx", "bun", "deno", "node-dev", "babel-node", "esno", "vite-node"]);
const SHELLS = new Set(["sh", "bash", "zsh", "dash"]);
// Process managers that run a file with Node unless its name says otherwise (pm2 needs "start" or the like).
const MANAGERS = new Set(["pm2", "pm2-runtime", "pm2-dev", "forever"]), PM2_START = new Set(["start", "restart", "reload", "startOrRestart", "startOrReload", "startOrGracefulReload"]);
const OTHER_INTERPRETER = /\.(?:py|rb|php|pl|coffee|ls|sh|bash)$/; // pm2 and forever run these with python, ruby, bash and so on
// A command's name as the shell finds it: node@20 (npx), Node (macOS and Windows ignore case), node.exe.
const commandName = (w) => w.slice(Math.max(w.lastIndexOf("/"), w.lastIndexOf("\\")) + 1).toLowerCase().replace(/\.(?:exe|cmd)$/, "").replace(/@[^@]*$/, "");
const runner = (w) => { const b = commandName(w); return NODE_RUNNERS.has(b) ? "run" : SHELLS.has(b) ? "sh" : ""; };
const foldCase = (s) => s.normalize("NFC").toLowerCase(); // as macOS compares names, near enough (Windows ignores case too)
// The repo's paths as a tree, so a script word is looked up one part at a time from the folder the script is in: linear
// in the script, however deep that folder is, and only files that exist come out. A second tree holds the same paths in
// lower case and NFC form (fold), each node with the files whose path it is without regard to case. walk returns the node for rel
// from node (null if it isn't there or leaves the repo).
function pathTree(paths) {
  const fold = { kids: new Map(), parent: null, files: [], dir: false }, root = { kids: new Map(), parent: null, path: "", fold };
  fold.fold = fold;
  for (const p of paths) {
    let n = root;
    for (const part of String(p).split("/")) {
      n.fold.dir = true; let c = n.kids.get(part);
      if (!c) {
        const low = foldCase(part); let g = n.fold.kids.get(low);
        if (!g) { n.fold.kids.set(low, (g = { kids: new Map(), parent: n.fold, files: [], dir: false })); g.fold = g; }
        n.kids.set(part, (c = { kids: new Map(), parent: n, path: n.path ? `${n.path}/${part}` : part, fold: g }));
      }
      n = c;
    }
    if (!n.file) { n.file = true; n.fold.files.push(n.path); }
  }
  return root;
}
const walk = (node, rel) => { for (const s of rel.split("/")) { if (!node) return null; if (s && s !== ".") node = s === ".." ? node.parent : node.kids.get(s); } return node ?? null; };
// How a word can name a path: as written, with each backslash as a folder separator (cmd.exe) and as an escape (sh).
// A spelling that starts at / or ~ is outside the repo.
const spellings = (w) => { const s = w.includes("\\") ? [w, w.replace(/\\/g, "/"), w.replace(/\\(.)/gs, "$1")] : [w]; return s.filter((x, k) => x && !/^[/~]/.test(x) && s.indexOf(x) === k); };
// The files word w names from folder node n: their paths, or, when no file has exactly that name, the fold node of the
// files whose name differs only in case (macOS and Windows open those). n is a fold node itself after a cd that only
// matched without regard to case.
function find(n, w) {
  const ways = spellings(w), out = [];
  if (!n.files) for (const x of ways) { const m = walk(n, x); if (m && m.file && !out.includes(m.path)) out.push(m.path); }
  if (!out.length) for (const x of ways) { const m = walk(n.fold, foldCase(x)); if (m && m.files.length && !out.includes(m)) out.push(m); }
  return out;
}
// The folder cd d moves to from n, the same way. A folder that isn't in the repo (one the script makes first: mkdir -p dist
// && cd dist) is an empty one, so ../x still finds x. null if d leaves the repo or names a file.
function chdir(n, d) {
  if (typeof d !== "string" || !d || !n) return null;
  const ways = spellings(d);
  if (!n.files) for (const x of ways) { const m = walk(n, x); if (m && !m.file) return m; }
  for (const x of ways) { const m = walk(n.fold, foldCase(x)); if (m && m.dir) return m; }
  if (!ways.length) return null;
  for (const s of ways[0].split("/")) {
    if (!n) return null;
    if (!s || s === ".") continue;
    if (s === "..") { n = n.parent; continue; } // null past the repo's root
    const k = n.kids.get(n.files ? foldCase(s) : s);
    if (k && (k.file || (k.files && k.files.length && !k.dir))) return null; // a file
    n = k ?? made(n, s);
  }
  return n;
}
// The folder s in n that isn't in the repo: one node for each, so a script that reaches it twice is read there once.
const made = (n, s) => { const m = (n.made ??= new Map()); let c = m.get(s); if (!c) m.set(s, (c = n.files ? empty(n) : { kids: new Map(), parent: n, path: n.path, fold: empty(n.fold) })); return c; };
const empty = (parent) => { const f = { kids: new Map(), parent, files: [], dir: true }; f.fold = f; return f; };
// Every word of a package.json script that could name a file in the repo, whatever the flags before it or the characters
// in it, and how it is used: "run" after node and the like (Node runs it), "sh" after sh or bash, "pm" after pm2 start or
// forever (Node runs it unless its name says otherwise), "names" after any other command. A runner after another command
// (cross-env X=1 node a, npx tsx a, dotenv -- node a) takes over from it. A file fed to node, sh or bash on stdin
// (node < a, cat a | node, cat < a | node) is run too when the runner has no file of its own. Paths are relative to dir,
// or to the folder an earlier `cd X` or `pushd X` in the same script moved to (`popd` moves back), or that `env -C X`
// gives one command. A quoted word with spaces (concurrently "node a.dat") is also read as a command. pm2 runs a file
// whose name holds .json as JavaScript (in parentheses) to get its apps, so that file is run, and so is each app's script
// (from its cwd), when read(path), its text, parses as JSON; a .js, .cjs, .mjs or YAML config isn't followed.
// Each script is read twice when it holds <<: as the shells read it, where an unquoted heredoc body is data but for what
// each $( … ) and ` … ` in it holds, which is read as a script from the folder the heredoc's command starts in; and with
// every body read as commands (mode "plain"), in case the shell doesn't take << for a heredoc. Both readings count. A
// comment's text is read on its own in mode "cmd". A word read as a script in turn (sh -c "…") is read once per folder,
// up to LIMITS.maxScriptNesting deep. All the readings of one package.json together may read LIMITS.scriptWork times its
// scripts' length plus LIMITS.scriptWorkBase characters. Past any of these, and past LIMITS.maxPm2Folders, ctx.gap()
// says what was not read.
function scriptWords(cmds, dir, read, ctx = { out: [], folds: new Map(), configs: new Map(), seen: new Map(), gap: () => {}, left: Infinity }, depth = 0, only = null) { // dir: a pathTree node
  const { out, folds, configs } = ctx;
  const kind = (t, how) => how !== "pm" ? how : OTHER_INTERPRETER.test(t) ? (/\.(?:sh|bash)$/.test(t) ? "sh" : "names") : "run";
  const emit = (t, how) => { // t: a path, or a fold node whose files are added at the end, once
    if (typeof t !== "string") { let s = folds.get(t); if (!s) folds.set(t, (s = new Set())); s.add(how); return; }
    how = kind(t, how); if (!(base(t).includes(".") && LOADS_AS_DATA.has(ext(t)) && (how !== "run" || !JS_EXT.has(ext(t))))) out.push([t, how]); // data, or a .js file a tool reads
  };
  const pm2 = ctx.pm2 ?? { apps: new Map(), walks: new Map(), folded: new Map(), left: Infinity }; // shared by every package.json of a scan
  const pm2Apps = (p) => { // read and parsed once a scan; the file itself is run
    let apps = pm2.apps.get(p);
    if (!apps) {
      const v = read(p), j = v === undefined ? null : parseJson(v), a = j && typeof j === "object" ? j.apps || j.pm2 || j : null;
      pm2.left += LIMITS.scriptWork * (v ?? "").length;
      pm2.apps.set(p, (apps = (Array.isArray(a) ? a : [a]).filter((x) => x && typeof x === "object")));
    }
    out.push([p, "run"]);
    return apps;
  };
  const pm2Walk = (p, here) => { // what p's apps run from folder here: worked out once a scan, each app charged to the budget
    let byFile = pm2.walks.get(here); if (!byFile) pm2.walks.set(here, (byFile = new Map()));
    let got = byFile.get(p);
    if (!got) {
      byFile.set(p, (got = []));
      const put = (t, how) => got.push([t, how]); // a walk is given once a scan, so a name found twice costs one more entry
      const pay = (n) => (pm2.left -= n) >= 0 || !(got.cut = true); // each app, and each name looked up for it, by its length
      apps: for (const app of pm2Apps(p)) { // a cwd costs 8 a character: a folder that isn't in the repo is built a level at a time
        if (!pay(LIMITS.pm2AppWork + (typeof app.cwd === "string" ? 8 * app.cwd.length : 0))) break;
        const at = typeof app.cwd === "string" ? chdir(here, app.cwd) : here, it = app.exec_interpreter ?? app.interpreter;
        if (!at) continue;
        const how = typeof it !== "string" ? "pm" : runner(it) || "names"; // interpreter: "python", "bash", "none"
        const look = (x, h) => { if (!pay(16 + x.length)) return false; for (const s of find(at, x)) put(s, h); return true; };
        if (typeof app.script === "string" && !look(app.script, how)) break;
        const node = (typeof app.script === "string" ? kind(app.script, how) : how) === "run" ? "run" : "names"; // node_args: -r ./hook.dat
        for (const k of ["node_args", "interpreter_args"]) { const v = app[k]; for (const x of typeof v === "string" ? v.split(/\s+/) : Array.isArray(v) ? v : []) if (typeof x === "string" && !look(x.replace(/^--?[\w-]+=/, ""), node)) break apps; }
      }
    } else { out.push([p, "run"]); got = Object.assign([], { cut: got.cut }); } // what an earlier walk found is in the scan's results already: given once
    if (got.cut) ctx.gap(`following pm2 apps would take more than ${LIMITS.scriptWork} times the length of the package.json and pm2 files plus ${LIMITS.scriptWorkBase / 1024} KB: the rest were not followed`);
    return got;
  };
  const pm2File = (here, w) => { // pm2 start pm2.json: the file, then each app's script
    for (const t of find(here, w)) {
      let from = configs.get(t); if (!from) configs.set(t, (from = new Set()));
      if (from.has(here)) continue;
      if (from.size >= LIMITS.maxPm2Folders) { ctx.gap(`a pm2 file started from more than ${LIMITS.maxPm2Folders} folders: its apps were not followed from the rest`); continue; }
      from.add(here);
      for (const p of typeof t === "string" ? [t] : t.files) for (const [s, how] of pm2Walk(p, here)) emit(s, how);
    }
  };
  const cands = () => { // the folders the second reading looks a word up in: the root, every folder a reading reaches, and
    if (ctx.cands) return ctx.cands; // every folder a cd, pushd, -C or --prefix names anywhere in the scripts, data or not, from each of them
    const set = (ctx.cands = new Set()), queue = [], names = new Set();
    for (const c of ctx.scripts ?? []) if (typeof c === "string") for (const m of c.matchAll(FOLDER_WORD)) names.add(m.slice(1).find((x) => x !== undefined));
    const add = (n) => {
      if (!n || !n.kids || !n.kids.size || set.has(n)) return;
      if (set.size >= LIMITS.maxCandidateFolders) { ctx.gap(`the scripts name or reach more than ${LIMITS.maxCandidateFolders} folders: the second reading looked words up in the first ${LIMITS.maxCandidateFolders} only`); return; }
      set.add(n); queue.push(n);
    };
    ctx.addCand = (n) => { add(n); while (queue.length) { const m = queue.shift(); for (const d of names) { if ((ctx.left -= d.length) < 0) { ctx.gap(BUDGET()); queue.length = 0; break; } add(chdir(m, d)); } } };
    ctx.addCand(ctx.root); for (const n of ctx.reached ?? []) ctx.addCand(n);
    return set;
  };
  const reach = (n) => { if (n && n.kids && n.kids.size) { if (ctx.addCand) ctx.addCand(n); else (ctx.reached ??= new Set()).add(n); } };
  const nested = (text, at, mode) => { // text read as a script on its own, from folder at (null: outside the repo)
    if (at === null || !/\S/.test(text)) return;
    if (depth >= LIMITS.maxScriptNesting) { ctx.gap(`a script nests commands (in quoted words, $( ), backticks or comments) more than ${LIMITS.maxScriptNesting} deep: the rest was not read`); return; }
    let s = ctx.seen.get(at); if (!s) ctx.seen.set(at, (s = new Set()));
    if (!s.has(mode + text)) { s.add(mode + text); scriptWords([text], at, read, ctx, depth + 1, mode); }
  };
  reading: for (const text of cmds.filter((c) => typeof c === "string")) for (const [cmd, mode] of only ? [[text, only]] : !text.includes("<<") ? [[text, "sh"]] : [[text, "sh"], [text, "plain"], ...lineLocal(text, ctx.gap)]) {
    if ((ctx.left -= cmd.length) < 0) { ctx.gap(BUDGET()); break reading; }
    let cwd = dir, piped = null; const stack = [], at = new Map(); // at: the folder each command with a heredoc or ` … ` started in
    const also = mode === "plain" || mode === "lines" ? cands() : null; // the second reading looks words up in every folder the scripts name, so data can't steer it away
    for (const [all, op, owner] of shellCommands(cmd, mode === "lines" ? "plain" : mode)) {
      if (all[0] === APART) { nested(all[1], cwd, "cmd"); continue; } // a comment's text, from this folder
      if (all[0] === SUB) { nested(all[1], at.has(all[2]) ? at.get(all[2]) : cwd, null); continue; } // $( ) in a heredoc, ` … `: from where its command ran
      if (owner) at.set(owner, cwd);
      const words = [], redirects = []; // each redirect and its word set aside, wherever it stands (2>/dev/null cd tools)
      for (let k = 0; k < all.length; k++) { const w = all[k]; if (typeof w === "string") words.push(w); else if (typeof all[k + 1] === "string") redirects.push([w, all[++k]]); }
      let i = 0; while (i < words.length - 1 && /^[A-Za-z_]\w*=/.test(words[i])) i++; // NODE_ENV=x node a
      const c0 = words[i], fed = piped; piped = null;
      if (c0 === "cd" || c0 === "pushd" || c0 === "popd") { // cd -P, -L, -e, -@ and pushd/popd -n come before the folder; -- ends them
        let k = i + 1, n = false;
        for (; typeof words[k] === "string" && (c0 === "cd" ? /^-[LPe@]+$/ : /^-n$/).test(words[k]); k++) n = true;
        const dash = words[k] === "--"; if (dash) k++;
        const d = typeof words[k] === "string" ? words[k] : undefined, to = d !== undefined && d[0] === "-" && !dash ? null : chdir(cwd, d); // cd -: unknown
        if (c0 === "popd") { const top = stack.length ? stack.pop() : cwd; if (!n) cwd = top; } // popd on an empty stack fails and stays
        else if (c0 === "cd") cwd = to;
        else if (d === undefined) { if (stack.length) [cwd, stack[stack.length - 1]] = [stack[stack.length - 1], cwd]; } // pushd alone swaps
        else if (n) stack.push(to); // pushd -n X: popd moves to X later
        else { stack.push(cwd); cwd = to; }
        reach(cwd); continue;
      }
      let here = cwd; const skip = new Set();
      if (typeof c0 === "string" && commandName(c0) === "env") for (let j = i + 1; j < words.length; j++) { // env -C X, -iC X, -iCX, --chdir X, --chdir=X
        const w = words[j]; if (typeof w !== "string" || w === "--") break;
        let o = "", v; const m = /^--(chdir|unset|argv0|split-string)(=?)/.exec(w);
        if (m) { o = m[1] === "chdir" ? "C" : m[1] === "split-string" ? "S" : "u"; if (m[2]) v = w.slice(m[0].length); }
        else if (/^-[^-]/.test(w)) { const k = w.slice(1).search(/[uCSaP]/); if (k >= 0) { o = w[k + 1]; v = w.slice(k + 2) || undefined; } } // -u, -C, -S, -a and -P take a value
        else if (!w.startsWith("-") && !/^[A-Za-z_]\w*=/.test(w)) break;
        if (o && v === undefined && o !== "S") { skip.add(++j); v = words[j]; } // -S "node a": the string is read as a command below
        if (o === "C") here = chdir(here, v);
      }
      if (here === null) continue;
      if (here !== cwd) reach(here);
      let how = "names", pm2 = false, script = false; const own = [], inn = [];
      const look = (w) => { // the files w names from here, and in the second reading from every folder the scripts name
        const got = find(here, w);
        if (also && also.size > 1) { if ((ctx.left -= w.length * also.size) < 0) ctx.gap(BUDGET()); else for (const n of also) if (n !== here) for (const t of find(n, w)) if (!got.includes(t)) got.push(t); }
        return got;
      };
      for (const [r, w] of redirects) if (r === STDIN && !w.startsWith("-")) inn.push(...look(w)); // node < a.dat; > out.log is written, not read
      for (let j = i; j < words.length; j++) {
        const w = words[j];
        if (also && w.includes("\n")) nested(w, here, null); // a quoted word over a line break, whatever it holds or is: data may have swallowed the rest of the script into it
        if (skip.has(j)) continue;
        const b = commandName(w), runs = runner(w) || (b !== "pm2" && MANAGERS.has(b) ? "pm" : "");
        if (how === "names" && (b === "pm2" || b === "pm2-runtime" || b === "pm2-dev")) pm2 = true; // these read config files
        if (how === "names" && b === "pm2") continue;
        if (how === "names" && pm2 && PM2_START.has(w)) { how = "pm"; continue; }
        if (how === "names" && runs) { how = runs; continue; }
        if (how === "pm" && !script && PM2_START.has(w)) continue; // forever start a.dat, pm2-runtime start a.json
        if (/\$\(|`/.test(w)) nested(w, here, null); // "$(node<a.dat)": what it runs, whatever the word
        if (j === i && !/[/\\]/.test(w)) continue; // the command itself, unless it is a path (./bin/www)
        if (/\s/.test(w) && !/\$\(|`/.test(w)) nested(w, here, null); // and also as a path: node "./my server.dat"
        if (!w || /^[-/~]/.test(w) || /[$`*?{}]|^\w+:\/\//.test(w)) continue;
        if (how !== "names") script = true; // node has a file of its own, so stdin is data
        if (how === "pm" && pm2 && w.includes(".json")) { // as pm2 tells a config file; the second reading looks in every candidate folder, charged as look() is
          if (also && also.size > 1 && (ctx.left -= w.length * also.size) < 0) { ctx.gap(BUDGET()); continue; }
          for (const n of also && also.size > 1 ? new Set([here, ...also]) : [here]) pm2File(n, w); continue;
        }
        for (const t of look(w)) own.push([t, how]);
      }
      const takes = (how === "run" || how === "sh") && !script ? how : "names"; // node with no file runs what stdin gives it
      if (fed) for (const t of fed) emit(t, takes);
      if (op === "|" && how === "names") { piped = [...own.map(([t]) => t), ...inn]; continue; } // cat a.dat | node, cat < a.dat | node
      for (const t of inn) emit(t, takes);
      for (const [t, h] of own) emit(t, h);
    }
    if (piped) for (const t of piped) emit(t, "names");
  }
  if (!depth) for (const [f, hows] of folds) { // each folder of files named alike but for case, once a scan for each way it is run
    let done = pm2.folded.get(f); if (!done) pm2.folded.set(f, (done = new Set()));
    for (const h of hows) if (!done.has(h)) { done.add(h); for (const p of f.files) emit(p, h); }
  }
  return out;
}

// Extensions Node loads as something other than JavaScript, or that bundlers load (Node could not run those anyway).
const LOADS_AS_DATA = new Set([...JS_EXT, "json", "jsonc", "json5", "node", "wasm", "css", "scss", "sass", "less", "styl", "pcss", "png", "jpg", "jpeg", "gif",
  "svg", "webp", "avif", "ico", "bmp", "woff", "woff2", "ttf", "otf", "eot", "mp3", "mp4", "webm", "ogg", "wav", "html", "htm", "md", "mdx", "vue", "svelte",
  "astro", "graphql", "gql", "yaml", "yml", "toml", "csv", "xml", "glsl", "wgsl", "frag", "vert", "hbs", "ejs", "pug"]);
// require("./x.dat"), require(`./x.dat`) (no ${}), require(path.join(__dirname, "lib", "x.dat")) with any number of string
// segments (also require("path").join), require(__dirname + "/x.dat") and require(`${__dirname}/x.dat`): the path is m[1], the quoted segments in
// m[2], or m[3].
const REQUIRE_REL = /\brequire\s*\(\s*(?:['"`](\.{1,2}\/[^'"`$?!\n]+)['"`]|(?:(?:path|require\s*\(\s*['"](?:node:)?path['"]\s*\))\s*\.\s*)?(?:join|resolve)\s*\(\s*__dirname\s*((?:,\s*['"`][^'"`$?!\n]+['"`]\s*)+)\)|(?:__dirname\s*\+\s*['"`]|`\$\{\s*__dirname\s*\})(\/[^'"`$?!\n]+)['"`])\s*\)/g;
// dir + a relative path, with . and .. resolved; null if it leaves the repo.
function joinRel(dir, rel) {
  const out = dir ? dir.split("/") : [];
  for (const seg of rel.split("/")) { if (seg === "" || seg === ".") continue; if (seg === "..") { if (!out.length) return null; out.pop(); } else out.push(seg); }
  return out.join("/") || null;
}
// Files that Node runs or loads as code although their names don't say so: what package.json scripts run with node,
// main and bin (any extension, or none: "node server", "main": "lib/index"), and what require() loads by a name Node
// doesn't know (it runs those as JavaScript: require("../lib/fonts.dat")). A .js file that isn't read as a script where it
// is (.github/, .vscode/, .devcontainer/, .env.js) is a target too. A package.json under .github/ belongs to a GitHub
// Action, which runs on GitHub's machines, not yours, so it names no targets; nor does a .js file there that nothing runs.
// files: [{path, text?, runs?, vendor?}]; paths: every path in the repo (default: those of files), which script words are
// looked up in. Returns Map(path -> "package.json" (Node runs it) | "package.json sh" (a shell
// runs it) | "package.json names" (another command names it: read in full if it is text, rated as what it is) |
// "require <path of the file that loads it>"); its gaps property lists [{path, reason}] for each limit the script reader
// reached (LIMITS.maxScriptNesting, LIMITS.maxPm2Folders): the caller lists them as not read, so the scan is Incomplete.
const MAKEFILE = /^(?:makefile|gnumakefile|[^/]*\.mk)$/;
const PROJECT_DIR = /"?\$\{?(?:CLAUDE_PROJECT_DIR|CURSOR_PROJECT_DIR|workspaceFolder)\}?"?/g; // the project folder, as the tools set it
const weight = (why) => why === "package.json names" ? 0 : why === "package.json sh" ? 1 : 2;
export function runTargets(files, paths) {
  const out = new Map(), gaps = new Map(); let tree, texts;
  const pm2 = { apps: new Map(), walks: new Map(), folded: new Map(), left: LIMITS.scriptWorkBase + LIMITS.scriptWork * files.reduce((n, f) => n + (f.text !== undefined && classify(f.path) === "pkg" ? f.text.length : 0), 0) };
  out.gaps = []; // [{path, reason}]: a limit the script reader reached, so the scan is Incomplete
  const gapAt = (path, reason) => { const k = path + "\0" + reason; if (!gaps.has(k)) { gaps.set(k, 1); out.gaps.push({ path, reason }); } };
  const read = (p) => (texts ??= new Map(files.filter((f) => f.text !== undefined).map((f) => [f.path, f.text]))).get(p); // a pm2 file's text
  const code = (p) => JS_EXT.has(ext(p)) && ["script", "config"].includes(classify(p));
  for (const f of files) {
    if (f.text === undefined || f.vendor) continue;
    const dir = f.path.includes("/") ? f.path.slice(0, f.path.lastIndexOf("/")) : "";
    if (classify(f.path) === "pkg") {
      if (/(?:^|\/)\.github\//.test(f.path)) continue;
      for (const t of scriptTargets(f.text, dir, true)) if (!out.has(t)) out.set(t, "package.json");
      const pkg = parseJson(f.text);
      tree ??= pathTree(paths ?? files.map((x) => x.path));
      const gap = (reason) => gapAt(f.path, reason);
      const scripts = Object.values((pkg && pkg.scripts) || {}), size = scripts.reduce((n, c) => n + (typeof c === "string" ? c.length : 0), 0);
      const root = walk(tree, dir), ctx = { out: [], folds: new Map(), configs: new Map(), seen: new Map(), gap, left: LIMITS.scriptWork * size + LIMITS.scriptWorkBase, pm2, root, scripts };
      for (const [t, how] of scriptWords(scripts, root, read, ctx)) {
        const why = how === "run" ? "package.json" : `package.json ${how}`, had = out.get(t);
        if (had === undefined || weight(had) < weight(why)) out.set(t, why); // node a.dat in one script beats cat a.dat in another
      }
      continue;
    }
    const k = classify(f.path);
    if (k === "tool" && /\.xml$/i.test(f.path)) { // a JetBrains run configuration: its script text, script file or Node file
      const root = f.path.replace(/(?:^|\/)\.(?:idea|run)\/.*$/i, "");
      const { cmds, files: named, capped } = jetbrainsRuns(f.text);
      if (capped) gapAt(f.path, `more than ${JB_KEEP} commands and files: the files the rest run were not followed`);
      for (const t of commandTargets(cmds, root)) if (!out.has(t)) out.set(t, `run ${f.path}`);
      for (const n of named) { const t = joinRel(root, n); if (t && !out.has(t)) out.set(t, `run ${f.path}`); }
      continue;
    }
    if (k === "tool" || (k === "vscode" && AGENT_VSCODE.test(f.path.toLowerCase())) || (k === "shell" && MAKEFILE.test(base(f.path.toLowerCase())))) {
      // AI tool hooks and MCP servers run from the project folder (the one holding .claude, .cursor, .gemini or .vscode);
      // a Makefile's recipe lines (a tab first) from the Makefile's folder.
      const make = k === "shell", root = !make && /^\.(?:claude|cursor|gemini|vscode)$/i.test(base(dir)) ? (dir.includes("/") ? dir.slice(0, dir.lastIndexOf("/")) : "") : dir;
      const recipes = make ? f.text.split(/\r\n|\r|\n/).filter((l) => l.startsWith("\t")) : null, agent = make ? null : agentCommands(makeFile(f.path, f.text)) || [];
      if (make && recipes.length > 10_000) gapAt(f.path, `more than 10000 recipe lines: the files the rest run were not followed`);
      if (agent && agent.capped) gapAt(f.path, `more than ${AGENT_KEEP} commands, hooks and MCP servers: the files the rest run were not followed`);
      const cmds = make ? recipes.slice(0, 10_000).map((l) => l.replace(/^\t[@+-]*/, ""))
        : agent.filter((c) => c.kind === "hook" || c.kind === "helper" || c.kind === "mcp" || (c.kind === "load" && !c.files)).map((c) => c.command.replace(PROJECT_DIR, "."));
      for (const t of commandTargets(cmds, root)) if (!out.has(t)) out.set(t, `run ${f.path}`);
      if (!make) for (const c of agent) for (const n of c.files || []) { // BASH_ENV, NODE_OPTIONS --require
        const t = joinRel(root, n.replace(PROJECT_DIR, ".").replace(/\\/g, "/")); if (t && !out.has(t)) out.set(t, `run ${f.path}`);
      }
      continue;
    }
    if (PM_FILES.test(f.path.toLowerCase())) { // yarnPath, plugins, pnpmfile: run as JavaScript by the package manager
      const settings = pmSettings(makeFile(f.path, f.text));
      if (settings.capped) gapAt(f.path, `more than ${PM_KEEP} settings that run files: the files the rest name were not followed`);
      for (const { value } of settings) { const t = value && joinRel(dir, value.replace(/\\/g, "/")); if (t && !out.has(t)) out.set(t, `run ${f.path}`); }
      continue;
    }
    if (!code(f.path) && !f.runs) continue;
    const specs = loadsWithConfig(f.path) ? configSpecs(f.text) : [];
    if (specs.capped) gapAt(f.path, specs.capped);
    for (const spec of specs) { // jest's "<rootDir>/x.dat", createRequire, new URL
      const t = joinRel(dir, spec.replace(/[?#].*$/, ""));
      if (t && base(t).includes(".") && !LOADS_AS_DATA.has(ext(t)) && !out.has(t)) out.set(t, `require ${f.path}`);
    }
    for (const m of f.text.matchAll(REQUIRE_REL)) {
      const t = joinRel(dir, m[1] ?? m[3] ?? m[2].match(/['"`][^'"`]*['"`]/g).map((x) => x.slice(1, -1)).join("/"));
      if (t && !(base(t).includes(".") && LOADS_AS_DATA.has(ext(t)) && !(JS_EXT.has(ext(t)) && !code(t))) && !out.has(t)) out.set(t, `require ${f.path}`);
    }
  }
  return out;
}
// True when a file's first bytes are plain text (ASCII or UTF-8), not a binary format.
export const textHead = (head) => Array.from(head || []).every((b) => (b >= 9 && b <= 13) || (b >= 0x20 && b < 0x7f) || b >= 0x80); // tab, LF, VT, FF, CR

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
