// Command line. Exit codes: 0 nothing at or above --fail-on, 1 findings at or above it, 2 usage or scan error,
// 3 nothing at or above --fail-on but some files were not read (the result says which).
import { LIMITS, clean } from "./rules.mjs";
import { UsageError, VERSION, exitCode, scan } from "./index.mjs";
import { formatJson, formatRules, formatText } from "./format.mjs";
import { ArchiveError } from "./node/archive.mjs";
import { GithubError } from "./node/github.mjs";

const HELP = `take-home-check ${VERSION}: scan a take-home repo for fake-interview malware tricks before you run it.
Reads files as text. Runs nothing, installs nothing, uploads nothing.

Usage
  take-home-check <folder | archive.zip | archive.tar.gz | https://github.com/owner/repo[/tree/branch]> [options]

Options
  --json               machine-readable result on stdout
  --fail-on <level>    exit 1 when a finding is at least this severe: high (default), medium, low or never
  --explain            add each rule's explanation and links, and where to report a fake recruiter
  --exclude <path>     skip a folder or file (repeatable); listed as skipped on purpose, left out of the totals
  --allow-incomplete   exit 0 rather than 3 when some files could not be read
  --color / --no-color force colour on or off (default: on for a terminal, off when NO_COLOR is set)
  --max-download-mb N  largest GitHub download or archive file (default ${Math.round(LIMITS.maxDownloadBytes / 1e6)})
  --timeout <seconds>  GitHub download time limit (default ${Math.round(LIMITS.downloadTimeoutMs / 1000)})
  --list-rules         print the rules (with --json: ids, severities, explanations and sources)
  --version, --help

A github.com link is downloaded as one archive into memory (GITHUB_TOKEN or GH_TOKEN is used if set, only with
api.github.com); nothing is written to disk. That is the only network access.

Exit codes: 0 nothing at or above --fail-on, 1 a finding at or above --fail-on (by default a high one),
2 usage or scan error, 3 nothing at or above --fail-on but the scan was incomplete (the report lists what was
not fully read).
`;

export function parseArgs(argv) {
  const o = { exclude: [], failOn: "high", json: false, explain: false, color: undefined, target: undefined, allowIncomplete: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const val = () => { const v = argv[++i]; if (v === undefined) throw new UsageError(`${a} needs a value`); return v; };
    if (a === "--json") o.json = true;
    else if (a === "--explain") o.explain = true;
    else if (a === "--brief") o.explain = false; // the default since 0.2.0; still accepted
    else if (a === "--color") o.color = true;
    else if (a === "--no-color") o.color = false;
    else if (a === "--fail-on") { o.failOn = val(); if (!["high", "medium", "low", "never"].includes(o.failOn)) throw new UsageError("--fail-on takes high, medium, low or never"); }
    else if (a === "--exclude") o.exclude.push(val());
    else if (a === "--max-download-mb") { const n = Number(val()); if (!(n > 0)) throw new UsageError("--max-download-mb takes a positive number"); o.maxDownloadBytes = n * 1e6; }
    else if (a === "--timeout") { const n = Number(val()); if (!(n > 0)) throw new UsageError("--timeout takes a positive number of seconds"); o.timeoutMs = n * 1000; }
    else if (a === "--allow-incomplete") o.allowIncomplete = true;
    else if (a === "--list-rules") o.listRules = true;
    else if (a === "--version" || a === "-v") o.version = true;
    else if (a === "--help" || a === "-h") o.help = true;
    else if (a.startsWith("-") && a !== "-") throw new UsageError(`unknown option ${a}`);
    else if (o.target === undefined) o.target = a;
    else throw new UsageError("give one folder, archive or GitHub link");
  }
  return o;
}

export async function main(argv, { stdout = process.stdout, stderr = process.stderr, env = process.env } = {}) {
  let o;
  try { o = parseArgs(argv); } catch (e) { stderr.write(`take-home-check: ${clean(e.message)}\nTry --help.\n`); return 2; }
  if (o.help) { stdout.write(HELP); return 0; }
  if (o.version) { stdout.write(VERSION + "\n"); return 0; }
  if (o.listRules) { stdout.write(formatRules({ json: o.json })); return 0; }
  if (!o.target) { stderr.write(HELP); return 2; }
  const color = o.color ?? (Boolean(stdout.isTTY) && !env.NO_COLOR && env.TERM !== "dumb");
  const log = o.json || !stderr.isTTY ? () => {} : (m) => stderr.write(clean(m) + "\n");
  let result;
  try { result = await scan(o.target, { exclude: o.exclude, maxDownloadBytes: o.maxDownloadBytes, timeoutMs: o.timeoutMs, log }); }
  catch (e) {
    const known = e instanceof UsageError || e instanceof ArchiveError || e instanceof GithubError;
    stderr.write(`take-home-check: ${clean(known ? e.message : `scan failed: ${e && e.message ? e.message : e}`)}\n`);
    return 2;
  }
  stdout.write(o.json ? formatJson(result) : formatText(result, { color, explain: o.explain }));
  return exitCode(result, o);
}
