// Downloads a public (or, with a token, private) GitHub repository as one tarball, into memory only. This is the only
// network access in take-home-check: api.github.com, then the codeload.github.com download it redirects to.
import { LIMITS, clean, parseGithubUrl, resolveRef } from "../rules.mjs";

export class GithubError extends Error {}
const API = "https://api.github.com";
const seg = (p) => p.split("/").map(encodeURIComponent).join("/");
const size = (n) => (n >= 1e6 ? `${Math.round(n / 1e6)} MB` : `${Math.ceil(n / 1e3)} KB`);

export const isGithubUrl = (s) => /^(?:https?:\/\/)?(?:www\.)?github\.com\//i.test(String(s).trim());

async function readCapped(res, max) {
  const declared = Number(res.headers.get("content-length"));
  if (declared > max) throw new GithubError(`the repository archive is ${size(declared)}, over the ${size(max)} limit; clone it and scan the folder instead`);
  const chunks = []; let total = 0;
  const reader = res.body.getReader();
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > max) { await reader.cancel().catch(() => {}); throw new GithubError(`the repository archive is over the ${size(max)} limit; clone it and scan the folder instead`); }
    chunks.push(value);
  }
  return Buffer.concat(chunks.map((c) => Buffer.from(c.buffer, c.byteOffset, c.byteLength)));
}

/**
 * input: a github.com/owner/repo link (optionally /tree/<branch-or-tag>). Returns { buffer, owner, repo, ref, subpath }.
 * opts.fetch is injectable for tests. The token (GITHUB_TOKEN or GH_TOKEN) is only ever sent to api.github.com.
 */
export async function fetchGithubArchive(input, { fetch: f = globalThis.fetch, token = process.env.GITHUB_TOKEN || process.env.GH_TOKEN || "", maxBytes = LIMITS.maxDownloadBytes, timeoutMs = LIMITS.downloadTimeoutMs, log = () => {} } = {}) {
  const gh = parseGithubUrl(input);
  if (gh.error) throw new GithubError(gh.error);
  const { owner, repo } = gh;
  const signal = AbortSignal.timeout(timeoutMs);
  const headers = { Accept: "application/vnd.github+json", "User-Agent": "take-home-check", "X-GitHub-Api-Version": "2022-11-28", ...(token ? { Authorization: `Bearer ${token}` } : {}) };
  const api = async (path, missing) => {
    let res;
    try { res = await f(API + path, { headers, redirect: "manual", signal }); }
    catch (e) { throw new GithubError(e && e.name === "TimeoutError" ? `GitHub did not answer within ${Math.round(timeoutMs / 1000)} s` : "could not reach GitHub (check your connection)"); }
    if (res.status === 401) throw new GithubError("GitHub rejected the token in GITHUB_TOKEN or GH_TOKEN");
    if (res.status === 403 || res.status === 429) {
      const reset = Number(res.headers.get("x-ratelimit-reset"));
      throw new GithubError(`GitHub's rate limit stopped the download${reset ? ` (it resets at ${new Date(reset * 1000).toISOString()})` : ""}. Set GITHUB_TOKEN, or clone the repo and scan the folder.`);
    }
    if (res.status === 404 || res.status === 422) throw new GithubError(missing || "GitHub says that repository does not exist or is private. For a private repo set GITHUB_TOKEN, or clone it and scan the folder.");
    return res;
  };
  let ref = null, subpath = "";
  if (gh.rest.length > 1) { // /tree/feat/x/sub: ask GitHub which prefix is a branch or tag
    log("Working out which branch your link names…");
    const known = [];
    for (const k of ["heads", "tags"]) {
      const res = await api(`/repos/${owner}/${repo}/git/matching-refs/${k}/${encodeURIComponent(gh.rest[0])}`);
      if (!res.ok) throw new GithubError(`GitHub answered ${res.status} while looking up the branch`);
      const list = await res.json();
      if (Array.isArray(list)) for (const r of list) known.push(String(r.ref).replace(/^refs\/(heads|tags)\//, ""));
    }
    ({ ref, subpath } = resolveRef(gh.rest, known));
  } else if (gh.rest.length === 1) ref = gh.rest[0];
  log(`Downloading ${owner}/${repo}${ref ? " at " + ref : ""} into memory…`);
  let res = await api(`/repos/${owner}/${repo}/tarball${ref ? "/" + seg(ref) : ""}`, ref ? `GitHub has no branch, tag or commit called ${clean(ref)} in ${owner}/${repo}, or the repository is private.` : undefined);
  if ([301, 302, 303, 307, 308].includes(res.status)) {
    let loc;
    try { loc = new URL(res.headers.get("location") || ""); } catch { throw new GithubError("GitHub sent an unexpected redirect"); }
    if (loc.protocol !== "https:" || loc.hostname !== "codeload.github.com") throw new GithubError(`GitHub redirected the download to ${clean(loc.hostname)}, which is not codeload.github.com; stopped`);
    try { res = await f(loc.href, { headers: { "User-Agent": "take-home-check" }, redirect: "error", signal }); }
    catch (e) { throw new GithubError(e && e.name === "TimeoutError" ? `the download did not finish within ${Math.round(timeoutMs / 1000)} s` : "the download from codeload.github.com failed"); }
  }
  if (!res.ok) throw new GithubError(`GitHub answered ${res.status}; try again later, or clone the repo and scan the folder`);
  let buffer;
  try { buffer = await readCapped(res, maxBytes); }
  catch (e) { if (e instanceof GithubError) throw e; throw new GithubError(e && e.name === "TimeoutError" ? `the download did not finish within ${Math.round(timeoutMs / 1000)} s` : "the download was interrupted"); }
  return { buffer, owner, repo, ref, subpath };
}
