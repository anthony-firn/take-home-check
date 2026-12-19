// GitHub Action entry. Scans a folder in the workspace, prints the report, annotates findings, writes a job summary
// and fails on findings at or above fail-on, or on an incomplete scan unless allow-incomplete is true. It posts no
// comments and needs no token or permissions.
import { appendFileSync, writeFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { clean } from "./rules.mjs";
import { exitCode, scan } from "./index.mjs";
import { formatJson, formatText } from "./format.mjs";

const input = (name, env) => (env[`INPUT_${name.toUpperCase()}`] ?? "").trim();
// Workflow command escaping (data and properties), applied on top of clean().
const escData = (s) => clean(s).replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
const escProp = (s) => escData(s).replace(/:/g, "%3A").replace(/,/g, "%2C");
// Markdown table cell: repo text goes inside <code> with every ASCII symbol as an HTML entity, so it cannot add links,
// images, emphasis, HTML or table columns (markdown is still parsed inside inline HTML, so escaping < and > is not enough).
const cell = (s) => `<code>${clean(s).replace(/[^A-Za-z0-9 \u{80}-\u{10ffff}]/gu, (c) => `&#${c.codePointAt(0)};`)}</code>`;

export async function run({ env = process.env, out = (s) => process.stdout.write(s) } = {}) {
  const failOn = input("fail-on", env) || "high";
  if (!["high", "medium", "low", "never"].includes(failOn)) { out(`::error::fail-on must be high, medium, low or never\n`); return 2; }
  const root = resolve(env.GITHUB_WORKSPACE || ".", input("path", env) || ".");
  const exclude = input("exclude", env).split("\n").map((s) => s.trim()).filter(Boolean);
  let result;
  try { result = await scan(root, { exclude }); }
  catch (e) { out(`::error::${escData(`take-home-check could not scan ${root}: ${e && e.message ? e.message : e}`)}\n`); return 2; }
  // The report quotes repo content. Stop workflow-command processing while it prints, so no line in it can act as one.
  const token = randomBytes(16).toString("hex");
  out(`::stop-commands::${token}\n`);
  out(formatText(result, { color: false }));
  out(`::${token}::\n`);
  const level = { high: "error", medium: "warning", low: "notice" };
  for (const f of result.findings.slice(0, 50)) {
    const props = [`file=${escProp(join(input("path", env) || ".", f.path).replace(/\\/g, "/"))}`, ...(f.line ? [`line=${f.line}`] : []), `title=${escProp(`${f.severity}: ${f.ruleId}`)}`].join(",");
    out(`::${level[f.severity]} ${props}::${escData(`${f.snippet}${f.detail ? "  [" + f.detail + "]" : ""}`)}\n`);
  }
  const dir = env.RUNNER_TEMP || ".";
  const reportPath = join(dir, "take-home-check.json");
  writeFileSync(reportPath, formatJson(result));
  if (env.GITHUB_OUTPUT) appendFileSync(env.GITHUB_OUTPUT, `findings=${result.findings.length}\nhigh=${result.counts.high}\nreport=${reportPath}\n`);
  if (env.GITHUB_STEP_SUMMARY && input("summary", env) !== "false") {
    const notRead = (result.coverage.skipped || []).filter((x) => !x.deliberate); // what "listed below" refers to
    const rows = result.findings.slice(0, 200).map((f) => `| ${f.severity} | ${f.ruleId} | ${cell(f.path + (f.line ? ":" + f.line : ""))} | ${cell(f.snippet)} | ${cell(f.detail)} |`);
    appendFileSync(env.GITHUB_STEP_SUMMARY, [
      "## take-home-check", "", `**${clean(result.verdict.headline)}**`, "", clean(result.verdict.body), "",
      ...(rows.length ? ["| Severity | Rule | Where | Snippet | Detail |", "| --- | --- | --- | --- | --- |", ...rows, ""] : []),
      ...(result.findings.length > 200 ? [`${result.findings.length - 200} more in the JSON report.`, ""] : []),
      `${result.coverage.incomplete ? "Incomplete: read" : "Read"} ${result.coverage.read} of ${result.coverage.total} files${result.coverage.byHead ? ` (${result.coverage.byHead} only by their first bytes)` : ""}. Nothing was run.`, "",
      ...(result.verdict.incomplete ? [clean(result.verdict.incomplete), ""] : []),
      ...(notRead.length ? ["| Not read | Why |", "| --- | --- |", ...notRead.slice(0, 200).map((x) => `| ${cell(x.path)} | ${cell(x.reason)} |`), ""] : []),
      ...(notRead.length > 200 ? [`${notRead.length - 200} more in the JSON report.`, ""] : []),
    ].join("\n"));
  }
  const code = exitCode(result, { failOn, allowIncomplete: input("allow-incomplete", env) === "true" });
  if (code === 1) out(`::error::${escData(`take-home-check found ${result.findings.length} finding(s) at or above ${failOn}`)}\n`);
  if (code === 3) out(`::error::${escData("take-home-check could not read every file, so the scan is incomplete (see the report); set allow-incomplete: true to accept that")}\n`);
  return code;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) run().then((code) => { process.exitCode = code; });
