// Node API. scan() takes a folder, an archive file or a github.com link and returns the same result the CLI prints.
import { readFileSync, statSync } from "node:fs";
import { LIMITS, SEV_ORDER, clean, scanFiles, verdict, withRuleFailures } from "./rules.mjs";
import { collect } from "./collect.mjs";
import { readFolder } from "./node/folder.mjs";
import { archiveEntries } from "./node/archive.mjs";
import { fetchGithubArchive, isGithubUrl } from "./node/github.mjs";

export * from "./rules.mjs";
export { collect } from "./collect.mjs";
export { readFolder, walkFolder } from "./node/folder.mjs";
export { ArchiveError, archiveEntries, safeName } from "./node/archive.mjs";
export { GithubError, fetchGithubArchive, isGithubUrl } from "./node/github.mjs";
export const VERSION = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")).version;

export class UsageError extends Error {}

function finish(target, got) {
  const findings = scanFiles(got.files);
  const coverage = withRuleFailures(got.coverage, findings); // a rule that failed on a file makes the scan Incomplete
  const counts = { high: 0, medium: 0, low: 0 };
  for (const f of findings) counts[f.severity]++;
  return { tool: "take-home-check", version: VERSION, target, verdict: verdict(findings, coverage, { hint: " (--list-rules)" }), counts, findings, skipped: coverage.skipped, coverage };
}

/**
 * target: folder path, .zip/.tar/.tar.gz path, or https://github.com/owner/repo[/tree/ref].
 * opts: { exclude: [path prefix], maxFiles, fetch, token, maxDownloadBytes, timeoutMs, log }
 */
export async function scan(target, opts = {}) {
  const { exclude = [], maxFiles = LIMITS.maxFolderFiles, log = () => {} } = opts;
  if (isGithubUrl(target)) {
    const got = await fetchGithubArchive(target, { fetch: opts.fetch, token: opts.token, maxBytes: opts.maxDownloadBytes ?? LIMITS.maxDownloadBytes, timeoutMs: opts.timeoutMs ?? LIMITS.downloadTimeoutMs, log }); // undefined fetch/token fall back to the defaults
    const { entries, commit } = archiveEntries(got.buffer);
    const read = await collect(entries, { mode: "archive", committed: true, maxFiles, exclude });
    return finish({ kind: "github", label: `${got.owner}/${got.repo}`, owner: got.owner, repo: got.repo, ref: got.ref, subpath: got.subpath, commit }, read);
  }
  let st; try { st = statSync(target); } catch { throw new UsageError(`not found: ${clean(target)}`); }
  if (st.isDirectory()) return finish({ kind: "folder", label: String(target) }, await readFolder(target, { maxFiles, exclude }));
  if (!st.isFile()) throw new UsageError(`not a folder or archive file: ${clean(target)}`);
  if (st.size > (opts.maxDownloadBytes ?? LIMITS.maxDownloadBytes)) throw new UsageError(`archive is larger than ${Math.round(LIMITS.maxDownloadBytes / 1e6)} MB: ${clean(target)}`);
  const { entries, commit, format } = archiveEntries(readFileSync(target));
  return finish({ kind: "archive", label: String(target), format, commit }, await collect(entries, { mode: "archive", committed: true, maxFiles, exclude }));
}

// True when a result has a finding at or above `level` ("high", "medium", "low"; "never" is never).
export function failsAt(result, level) {
  if (level === "never") return false;
  return result.findings.some((f) => SEV_ORDER[f.severity] <= SEV_ORDER[level]);
}

// Exit code for the command line and the Action: 1 a finding at or above failOn; 3 none, but some files were not read
// (unless allowIncomplete); 0 otherwise. 2 (usage or scan error) is decided by the caller.
export function exitCode(result, { failOn = "high", allowIncomplete = false } = {}) {
  if (failsAt(result, failOn)) return 1;
  return result.coverage.incomplete && !allowIncomplete ? 3 : 0;
}
