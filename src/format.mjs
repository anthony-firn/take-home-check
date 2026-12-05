// Plain-text report for terminals and CI logs. Every repo-derived string is passed through clean() before it is printed,
// so file names and snippets cannot carry escape sequences, bidi controls or newlines. Colour codes are our own.
import { RULES, clean, report, safeJson } from "./rules.mjs";

const SGR = { high: "1;31", medium: "33", low: "2", bold: "1", dim: "2", none: "32", partial: "33" };
function wrap(text, width, indent, next = indent) {
  const words = text.split(" "); const lines = []; let cur = indent;
  for (const w of words) {
    if (cur.length + w.length + 1 > width && cur.trim()) { lines.push(cur.trimEnd()); cur = next; }
    cur += (cur.trim() ? " " : "") + w;
  }
  if (cur.trim()) lines.push(cur.trimEnd());
  return lines;
}

export function formatText(result, { color = false, brief = false, width = 100 } = {}) {
  const c = (k, s) => (color ? `\x1b[${SGR[k]}m${s}\x1b[0m` : s);
  const out = [];
  const t = result.target, cov = result.coverage, v = result.verdict;
  const where = clean(t.kind === "github" ? `${t.label}${t.ref ? " at " + t.ref : ""}${t.commit ? ` (commit ${t.commit.slice(0, 7)})` : ""}` : t.label);
  const how = t.kind === "github" ? "downloaded into memory; nothing was written to disk or run" : t.kind === "archive" ? "read in memory; nothing was unpacked or run" : "nothing was run";
  out.push(`${c("bold", "take-home-check " + result.version)}  ${where}`);
  const byHead = cov.byHead ? `${cov.byHead} only by their first bytes; ` : ""; // images, fonts and other binaries
  out.push(cov.incomplete ? c("partial", `Incomplete: read ${cov.read} of ${cov.total} files (${byHead}${how}).`) : c("dim", `Read ${cov.read} of ${cov.total} files (${byHead}${how}).`));
  if (t.subpath) out.push(c("dim", clean(`Your link points at the folder ${t.subpath}; the whole repository was scanned.`)));
  out.push("");
  for (const { rule, list, severity } of report(result.findings)) {
    out.push(`${c(severity, `[${severity.toUpperCase()}]`)} ${c("bold", rule.title)}  ${c("dim", `(${rule.id})`)}`);
    for (const f of list) out.push(`  - ${c(f.severity, f.severity)} ${f.path}${f.line ? ":" + f.line : ""}  ${f.snippet}${f.detail ? "  [" + f.detail + "]" : ""}`);
    if (!brief) {
      out.push(...wrap(`Why: ${rule.why}`, width, "  ", "       ").map((l) => c("dim", l)));
      out.push(c("dim", "  More: " + rule.docs.map((d) => d.url).join("  ")));
    }
    out.push("");
  }
  out.push(c(v.level, v.headline));
  out.push(...wrap(v.body, width, ""));
  const gaps = [...(cov.truncated || []).map((t) => `Cut short: ${t.path} (${t.reason})`), ...(result.skipped || []).map((s) => `Not read: ${s.path} (${s.reason})`)];
  if (gaps.length) {
    out.push("");
    for (const g of gaps.slice(0, 40)) out.push(clean(g));
    if (gaps.length > 40) out.push(`... and ${gaps.length - 40} more (use --json for the full list)`);
  }
  // A clean verdict already says this; with findings it is the one line that matters most.
  if (result.findings.length) out.push("", ...wrap("Whatever the result: run unknown code only in a disposable VM or container with no credentials, no SSH keys and no wallet.", width, "").map((l) => c("bold", l)));
  if (result.findings.length && !brief) out.push(...wrap("Report a fake recruiter to the platform where they contacted you, the repo at https://github.com/contact/report-abuse, and in the US https://reportfraud.ftc.gov/ or https://www.ic3.gov/.", width, ""));
  return out.join("\n") + "\n";
}

export const formatJson = (result) => safeJson(result, 2) + "\n";

export function formatRules({ json = false } = {}) {
  if (json) return safeJson(RULES.map(({ id, severity, title, why, docs }) => ({ id, severity, title, why, docs })), 2) + "\n";
  return RULES.map((r) => `${r.severity.padEnd(6)} ${r.id.padEnd(26)} ${r.title}`).join("\n") + "\n";
}
