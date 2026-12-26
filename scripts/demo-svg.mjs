// Renders real CLI output on the demo fixture to docs/demo.svg (a static terminal screenshot for the README) and, as plain
// text, to the README's demo block (the test suite checks that block is current). Run: npm run demo-svg. The fixture is inert
// text; the CLI only reads it.
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
const COMMAND = "npx github:anthony-firn/take-home-check#4608b97c2cc046ca58ddd5f453108bde718c31f7 ./crypto-dashboard"; // scripts/release-pin.mjs keeps it current; no version comment after it (zsh and cmd.exe would pass one on as words)
// The CLI's default output on a copy of the fixture named like a real take-home.
export function demoOutput(color) {
  const dir = mkdtempSync(join(tmpdir(), "thc-demo-"));
  try {
    cpSync(join(root, "test/fixtures/demo"), join(dir, "crypto-dashboard"), { recursive: true });
    return spawnSync(process.execPath, [join(root, "bin/take-home-check.mjs"), "./crypto-dashboard", color ? "--color" : "--no-color"], { cwd: dir, encoding: "utf8" }).stdout;
  } finally { rmSync(dir, { recursive: true, force: true }); }
}
export const demoBlock = () => ["```console", `$ ${COMMAND}`, ...demoOutput(false).trimEnd().split("\n"), "```", ""].join("\n");

function render() {
  const out = demoOutput(true);
  const COLORS = { "1;31": ["#ff6b5f", true], "33": ["#f0b94a", false], "2": ["#8b93a7", false], "1": ["#f2f4f8", true], "32": ["#5fd38a", false] };
  const MAX = 136, CH = 7.83, LH = 19, PAD = 22, TOP = 48;
  const esc = (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  const lines = [`\x1b[32m$\x1b[0m ${COMMAND}`, ...out.trimEnd().split("\n")];
  const rows = lines.map((line, i) => {
    let col = 0, spans = "", style = null;
    for (const part of line.split(/(\x1b\[[0-9;]*m)/)) {
      const m = /^\x1b\[([0-9;]*)m$/.exec(part);
      if (m) { style = COLORS[m[1]] || null; continue; }
      if (!part || col >= MAX) continue;
      let text = part.slice(0, MAX - col); if (col + part.length > MAX) text = text.slice(0, -1) + "…";
      col += text.length;
      spans += style ? `<tspan fill="${style[0]}"${style[1] ? ' font-weight="700"' : ""}>${esc(text)}</tspan>` : esc(text);
    }
    return `<text x="${PAD}" y="${TOP + i * LH}" xml:space="preserve">${spans}</text>`;
  });
  const w = Math.ceil(PAD * 2 + MAX * CH), h = TOP + lines.length * LH + 10;
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="${h}" viewBox="0 0 ${w} ${h}" role="img" aria-label="take-home-check output: a VS Code task that runs on folder open, a font file that is really obfuscated JavaScript, and a base64-hidden payload URL">
<rect width="${w}" height="${h}" rx="10" fill="#0f1218"/>
<circle cx="20" cy="18" r="6" fill="#ff5f57"/><circle cx="40" cy="18" r="6" fill="#febc2e"/><circle cx="60" cy="18" r="6" fill="#28c840"/>
<g font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="13" fill="#d6dae3">
${rows.join("\n")}
</g>
</svg>
`;
  writeFileSync(join(root, "docs/demo.svg"), svg);
  console.log(`docs/demo.svg: ${lines.length} lines, ${w}x${h}`);
  const readme = join(root, "README.md");
  writeFileSync(readme, readFileSync(readme, "utf8").replace(/(<!-- demo:start -->\n)[\s\S]*?(<!-- demo:end -->)/, (_, a, b) => a + demoBlock() + b));
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) render();
