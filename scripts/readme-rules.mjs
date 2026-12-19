// Generates the rule tables from src/rules.mjs, so they cannot drift: a short one in the README and one with a real-world
// example per rule in docs/RULES.md. Run: npm run readme-rules. The test suite fails if a committed block differs.
import { readFileSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { RULES, SOURCES } from "../src/rules.mjs";

const SRC = Object.fromEntries(SOURCES.map((s) => [s.id, s.url]));
// One real-world example per rule, and where it was reported. "General hardening" marks rules with no campaign report yet.
export const EXAMPLES = {
  "vscode-folder-open": ["StoatWaffle: a task with `runOn: folderOpen` downloads from a Vercel app the moment the folder is opened", "NTT", SRC.ntt],
  "lifecycle-script": ["A `postinstall` script fetched code from a remote server and ran it with eval", "Socket", SRC.socket],
  "package-manager-hook": ["General hardening: `yarnPath` in `.yarnrc.yml` makes every yarn command run a file the repo chose, and pnpm runs `.pnpmfile.cjs` on install", "Yarn docs", "https://yarnpkg.com/configuration/yarnrc#yarnPath"],
  "agent-tool-command": ["A repository's `.claude/settings.json` ran a hook with no warning of its own, approved its own `.mcp.json` servers and sent the API key elsewhere (since fixed: the trust prompt now warns)", "Check Point", SRC.checkpoint],
  "config-import": ["Malware appended to config files such as `tailwind.config.js`; here the config imports a second file that holds it", "Trend research", SRC.trend],
  "download-write-run": ["BeaverTail downloads the first stage of InvisibleFerret, and Python to run it", "Unit 42", SRC["unit42-2024"]],
  "download-and-run": ["ClickFake Interview: candidates told to paste a `curl` command to \"fix\" their camera", "Sekoia", SRC.sekoia],
  "eval-dynamic": ["`new Function('require', data)` runs a payload fetched with axios", "OpenSourceMalware", SRC["osm-font"]],
  "base64-decode": ["General hardening: decoded text that is then run is the shape of a loader. This campaign now hand-rolls its decoder to avoid exactly this check", "Elastic", SRC.elastic],
  "child-process": ["A lead, not proof: common in build scripts, but config files have no reason to start programs, and malware was appended to otherwise normal config files", "Trend Micro", SRC.trend],
  "network-in-config": ["Config files that pull the next stage when the dev server starts", "Trend Micro", SRC.trend],
  "suspicious-host": ["Payloads hosted on JSON Keeper, JSONsilo and npoint.io", "NVISO", SRC.nviso],
  "obfuscated-js": ["Obfuscated loaders hidden in config files", "Trend Micro", SRC.trend],
  "packed-line": ["Code placed far past the edge of the screen on one long, padded line", "Trend Micro", SRC.trend],
  "whitespace-padding": ["Payload appended on one line behind a long comment, off-screen", "ESET", SRC.eset],
  "hidden-unicode": ["Trojan Source: bidi controls make code read differently from how it runs (CVE-2021-42574)", "Boucher & Anderson", "https://trojansource.codes/"],
  "remote-dependency": ["General hardening: git, URL and custom-registry dependencies skip registry checks", "npm docs", "https://docs.npmjs.com/cli/v10/configuring-npm/package-json#dependencies"],
  "typosquat-name": ["General hardening: near-miss names of popular packages, a known way to get malware installed from npm and PyPI", "SpellBound, Taylor et al.", "https://arxiv.org/abs/2003.03471"],
  "binary-file": ["Downloader shipped in both `__init__.py` and its compiled `.pyc`", "ReversingLabs", SRC.rl],
  "disguised-asset": ["`node public/fonts/fa-brands-regular.woff2`: the \"font\" was obfuscated JavaScript", "OpenSourceMalware", SRC["osm-font"]],
  "svg-comment-payload": ["Payload split across base64 comments in SVG files", "Elastic", SRC.elastic],
  "encoded-url": ["A base64 \"API key\" in `server/config/.config.env` decodes to the payload's URL", "NVISO", SRC.nviso],
  "ip-address-endpoint": ["BeaverTail talks to its server at a bare IP address on port 1224", "Unit 42", SRC["unit42-2024"]],
  "wallet-and-browser-data": ["BeaverTail searches nine wallet extensions, MetaMask among them, and browser password stores", "Unit 42", SRC["unit42-2023"]],
  "git-hooks": ["Loader hidden in `.githooks/pre-commit`, switched on with `git config core.hooksPath`", "OpenSourceMalware", SRC["osm-hooks"]],
  "oversized-setup-file": ["General hardening: a setup file padded past a scanner's size limit; npm and VS Code still read all of it", "VS Code docs", "https://code.visualstudio.com/docs/editor/tasks"],
  "symlink": ["General hardening: a link can hide `.vscode` or a config file from a scan", "git docs", "https://git-scm.com/docs/git-config#Documentation/git-config.txt-coresymlinks"],
  "archive-path-escape": ["Zip Slip: `../` entries overwrite files outside the folder you unpack into", "Snyk", "https://security.snyk.io/research/zip-slip-vulnerability"],
  "unparseable-json": ["General hardening: a parser that disagrees with VS Code must not hide a task", "VS Code docs", "https://code.visualstudio.com/docs/languages/json#_json-with-comments"],
  "committed-dependencies": ["General hardening: committed `node_modules` code runs like project code and is rarely read", "npm docs", "https://docs.npmjs.com/cli/v10/configuring-npm/folders"],
  "git-settings": ["General hardening: filters and submodules fetch or run code on checkout", "git docs", "https://git-scm.com/docs/gitattributes"],
  "devcontainer-command": ["General hardening: `initializeCommand` runs on your machine, outside the container", "Dev Containers spec", "https://containers.dev/implementors/json_reference/#lifecycle-scripts"],
  "vscode-terminal-override": ["General hardening: workspace settings can point the terminal at the repo's own program", "VS Code docs", "https://code.visualstudio.com/docs/editor/workspace-trust"],
};

const ORDER = { high: 0, medium: 1, low: 2 };
export function rulesTable() {
  const rows = [...RULES].sort((a, b) => ORDER[a.severity] - ORDER[b.severity]).map((r) => {
    const [text, who, url] = EXAMPLES[r.id] || ["", "", ""];
    if (!text) throw new Error(`no README example for ${r.id}`);
    return `| \`${r.id}\` | ${r.severity} | ${r.title} | ${text} ([${who}](${url})) |`;
  });
  return ["| Rule | Default severity | What it catches | Real-world example |", "| --- | --- | --- | --- |", ...rows, ""].join("\n");
}

// The README's table: id, severity and what it catches.
export function rulesList() {
  const rows = [...RULES].sort((a, b) => ORDER[a.severity] - ORDER[b.severity]).map((r) => `| \`${r.id}\` | ${r.severity} | ${r.title} |`);
  return ["| Rule | Severity | What it catches |", "| --- | --- | --- |", ...rows, ""].join("\n");
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  for (const [f, block] of [["../README.md", rulesList()], ["../docs/RULES.md", rulesTable()]]) {
    const file = new URL(f, import.meta.url);
    writeFileSync(file, readFileSync(file, "utf8").replace(/(<!-- rules:start -->\n)[\s\S]*?(<!-- rules:end -->)/, `$1${block}$2`));
  }
}
