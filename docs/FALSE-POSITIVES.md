# False positives on real projects

take-home-check is built for take-home-sized repos: a few hundred files you are about to run. Trimmed copies of the Vite, Next.js, Hardhat and Express starter templates, scanned in the test suite, give one finding between them: a medium `remote-dependency`, because Hardhat's template installs `forge-std` straight from GitHub. Big projects have test fixtures, bundled code and build scripts that use the same techniques for honest reasons, so expect findings there. Whole-repo scans of five popular projects (shallow clones on 5 Dec 2026, command-line defaults):

| Repo (commit) | Files read | High | Medium | Low | What the highs are |
| --- | --- | --- | --- | --- | --- |
| expressjs/express (`43fca52`) | 231 of 231 | 0 | 2 | 0 | None. The two mediums are `eval(` inside an XSS test string. |
| facebook/react (`1b7f0e2`) | 7,310 of 7,310 | 0 (0.1.0: 2) | 336 (0.1.3: 334) | 33 | None. |
| vitejs/vite (`c126c33`) | 3,021 of 3,041 | 1 | 65 (0.1.3: 62) | 1 | `obfuscated-js` on a test file full of hex-escaped strings. |
| microsoft/vscode (`b2edd04d`) | 17,497 of 22,347 | 39 (0.1.0: 113) | 1,042 (0.1.3: 1,034) | 74 | 11 `base64-decode` in files that also start processes; 11 `whitespace-padding` on long runs of spaces inside strings (grammar and test data); 6 `download-and-run` (`curl … \| bash` in CI, docs, setup scripts and a string that describes it); 6 `binary-file` (committed `.exe` and `.dll` build helpers, `.bin` test data); 2 `git-hooks` (code that names `core.hooksPath`); 2 `obfuscated-js` (tests); 1 `vscode-folder-open` (a real `runOn: folderOpen` build task). |
| vercel/next.js (`57aa387f`) | 20,022 of 35,885 | 104 (0.1.0: 114) | 1,138 (0.1.3: 1,132) | 10 | 46 `whitespace-padding`, 43 of them generated test outputs that put an `import` after a long comment, the exact shape of the trick; 20 `obfuscated-js` and 14 `base64-decode` in bundled third-party code; 18 `suspicious-host` (`*.vercel.app` in tests); 2 `child-process` and 1 `disguised-asset` (a deliberately broken `favicon.ico`) in tests; 2 `git-hooks`; 1 `download-and-run` in CI. |

0.2.0 and 0.2.1 give the same counts on all five. With its default of `--fail-on high`, express and react exit 0 and the other three exit 1; vite, vscode and next.js are also Incomplete, and in each the files read, the files not fully read and the links skipped on purpose add up to the total (vite: 3,021 + 14 + 6 = 3,041). Per-version changes to these counts are in the [CHANGELOG](../CHANGELOG.md).

## A known false positive: aligned text inside a template string

Column-aligned SQL or a text table in a JavaScript template string, with 60 or more spaces between columns, is rated high `whitespace-padding`:

```js
const query = `
  SELECT
    generateUUIDv4()                                                              AS trace_id,
`;
```

It stays high on purpose. A template string is not inert: the same file can pass it to `Function`, `eval`, `vm` or `execSync`, or tag it with a function that runs it, and then the text past the edge of the screen is code that runs. Whether a file does that can't be told reliably from its text (the call can be hidden behind an alias or a computed name such as `globalThis[atob(…)]`). 0.2.0 rated this case low, and the seventeenth review showed hidden code running with exit 0 (gate samples R17T1, R17T2, R17T3, R17T6, R17T7, R17T8, R17T10, R17T12 and R17T13). When the gap is inside a template string and the rest of the line is plain words, the finding says so: "inside a template string: if this is aligned text such as SQL, check whether the string is ever executed (Function, eval, vm, exec) before trusting it".

None of these findings is malware. Every high is either an honest use of a technique the rules look for (a `curl | sh` installer, a folder-open task, a committed `.exe`) or text that only looks like one (padding inside a string, bundled code). Mediums are mostly `packed-line`, `child-process` and `eval-dynamic` in build scripts, tests and bundles. VS Code and Next.js also pass the 20,000-file limit, so their scans are incomplete. Two harmless shapes are rated lower: padding followed only by comment text (`// ###    ###` banners, aligned comments, lines inside a JSDoc-style `/* */` comment) is low, and a "long comment" that starts inside a string or a regular expression (bundled code) is medium. A regular expression's `.exec(` doesn't count as running code, unless the file sets that name to something that isn't a regular expression. Versions 0.1.1 to 0.1.5 lowered more than that, including some real hidden code (0.1.4 and 0.1.5 only code after a `//` that ends a regular expression). 0.1.6 rates all of it high again, except the shapes listed under [What it doesn't do](#what-it-doesnt-do) (see the [changelog](CHANGELOG.md)). Every attack sample from fourteen adversarial reviews is committed under [`test/attacks`](test/attacks), with the rule that must catch it and the lowest rating that rule may give, and CI fails if any is rated lower, a harmless control higher, or a scan that must say Incomplete doesn't.

## Placeholder hosts

Setup tools and their tests often name a free app host as a placeholder: `--site https://your-inbox.netlify.app` in a usage line, `MAIL_SITE_URL=https://your-inbox.netlify.app` in `.env.example`, `https://example.netlify.app` in a test. `suspicious-host` rates these like any other name on those hosts, in every file it reads ([LIMITS.md](LIMITS.md) lists them): medium, and high only where it recognises a call that contacts the host on that line of a JavaScript or TypeScript file (config files such as `vite.config.js` included, but not other scripts in a `.github`, `.vscode` or `.devcontainer` folder) or of a shell, batch, PowerShell, Python or Ruby script or a Makefile: `fetch(`, `axios`, `http.get(`, `curl`, `wget`, `Invoke-WebRequest` and the like. This rule stays medium for an inline `<script>` in an `.html` file, for Python's `requests` and `urllib` and other calls it doesn't recognise (a call through an alias of `fetch` too), and in `package.json` scripts, VS Code tasks, dev container commands, AI tool hooks and CI workflows; there a command that downloads and runs (`curl ... | sh`) is rated high by `download-and-run` instead. Anyone can register such a name, so a hostile repository can serve its payload from `your-app.netlify.app`, and where the name sits (usage text, a comment, a test file, an example `.env` file) doesn't show whether code reaches it. Two outside reviews of earlier drafts that rated placeholders low in those places got payload hosts rated low each time (samples M116 to M121 and the unit tests).

A placeholder here is a name on vercel.app, workers.dev, pages.dev, netlify.app, ngrok or trycloudflare whose every label before the host is `your` or `example`, alone, followed by `-` and more, or followed by `site`, `app`, `domain`, `project` or `name` (`your-worker.your-subdomain.workers.dev`, `yoursite.vercel.app`). A URL with user info or an `@` before the host, or with user info, a backslash, a tab or another suspect host after the placeholder, or one longer than the rule reads, is not taken for one. A placeholder adds a note to the finding, not a rating of its own:

- The detail adds "(the name looks like a placeholder, but anyone can register it: check that nothing contacts it)", or, where the line contacts the host, "... and this line looks like it contacts it".
- In `--json` output the finding has `"placeholder": true`. Nothing else in the JSON changes, and `counts` and `--fail-on` count the finding like any other.
- Every report lists each placeholder finding like any other finding of its severity. The text report (the command line, and the Action's log) shows its file, line and the text of that line, so a name shaped like a placeholder can't hide the line that uses it.
- A placeholder first on a line doesn't hide another suspect host after it, and placeholders have their own limit of 4 listed findings per file, so a file full of them still lists the other hosts in it.

So a repository with placeholders in its example `.env` file, its tests and its usage text exits 1 under `--fail-on medium`; under the default `--fail-on high` they count only where the rule rates them high (above). Check each place, and whether anything reads that URL.

## Ordinary setups and the rules for other tools' files

What `package-manager-hook`, `agent-tool-command`, `config-import` and `download-write-run` give on common setups. Each line is a test: a rule fixture's good twin, a control under `test/attacks` (K-) or a unit test.

| Setup | Result |
| --- | --- |
| `.yarnrc.yml` with `nodeLinker`, `enableTelemetry` and similar settings; `pnpm-workspace.yaml` with `packages`; an `.npmrc` with a registry | nothing |
| A Yarn 2 to 4 project that commits Yarn as `yarnPath: .yarn/releases/yarn-4.5.3.cjs`, and its plugins under `.yarn/plugins` | low (K-yarn3) |
| The same `yarnPath` written in quotes by hand (`yarnPath: ".yarn/releases/yarn-berry.cjs"`) | high, on purpose: Yarn writes the path without quotes, and only that plain form is low; plain plugins beside it stay low (a unit test) |
| The names only as text: `description: "the plugins: none"`, `keywords: [ yarnPath, plugins ]`, `initScope: plugins`, a pnpm catalog entry `pnpmfile-helper`, lines of a block scalar (`description: >-` followed by `the plugins: none`); anchors and aliases in a file that names no setting (shared pnpm catalogs) | nothing (K-yarn-text, K-yarn-block, unit tests) |
| A `.yarnrc.yml` or `pnpm-workspace.yaml` that names one of these settings and also uses an anchor, alias or tag, a `? ` key, a quoted key over several lines, tabs to indent, a `#` with no space before it after a comma, bracket, key colon or closing quote in a flow collection, a node on the line of a `---` or `...` marker, or a `%YAML` directive (`npmScopes` sharing an `&auth` value beside `yarnPath`, say) | high, on purpose: the check doesn't follow those forms, and a setting could hide in them (M101 to M108, M114, M115). Yarn never writes them itself. A `#` in a quoted value, after other text (`https://example.com/docs#install`) or after a space is not one of them (unit tests) |
| A `.pnpmfile.cjs` that rewrites dependencies | medium |
| `.mcp.json` with a remote (`url`) server; VS Code settings without MCP servers | nothing (K-mcp) |
| `.mcp.json` with a server started by `npx` | medium (K-mcp-npx) |
| `.claude/settings.json` with ordinary permissions (`Bash(npm test)`), an `env` and a model | nothing (K-claude-settings) |
| `.claude/settings.json` or `.cursor/hooks.json` with a hook that only runs a formatter with plain flags and file names (`npx prettier --write "$CLAUDE_FILE_PATHS"`, `pnpm exec eslint --fix .`, `uvx ruff format`, `gofmt -w .`), also in a workspace project that takes prettier and eslint from the registry | medium, "formatters here are common: read the command" (K-fmt, K-fmt2) |
| Any other hook, including a formatter that also runs a repo file, loads a plugin or config named on its command line, has a second line, runs through `pnpm <name>`, or that the repo supplies itself (`"prettier": "file:./tools/prettier"` or an `npm:` alias), and a package only named like one | high, on purpose: it runs without asking once the folder is trusted (M71, M72, M74 to M78b) |
| Allowing every shell command (`Bash(*)`); an `HTTPS_PROXY` without a certificate; enabled plugins without an added marketplace | medium |
| A remote MCP server whose headers take a token from your environment (`Bearer ${GITHUB_TOKEN}`) | medium (K-mcp-remote): check where the token goes |
| A `Makefile` that only builds and tests (`curl -o` included) | nothing (K-make) |
| A `Makefile` target that pipes an installer into `sh` | high, as in a `package.json` script |
| `next.config.js` importing the env schema (create-t3-app); a Vite config importing aliases; a Tailwind config requiring its colors | nothing (K-t3, and the `config-import` fixture) |
| A server that downloads JSON, caches it and requires the JSON; a script that downloads a zip and unzips it; a script that downloads JSON, formats it with execa and adds it with shelljs | nothing (K-dl, K-dl2, and a unit test) |
| A jest config with `<rootDir>/` setup files; a Vite config that reads `package.json` through `createRequire` | nothing (K-jest) |
| JetBrains run configurations for `npm run dev` and `npm test`; Yarn settings after a byte order mark, indented, or as a flow mapping on one line or several | nothing (K-run), low for Yarn's own plugin (K-yarn-forms) |
| A script that downloads a program and runs it (a tool binary, an installer) | high: read where it comes from |

Reading a result:

- **Read every high** in a plain text viewer (not VS Code) at the line given. Highs in files that npm, VS Code or git act on by themselves (`package.json` scripts, `.vscode`, config files, git hooks) matter most.
- **A low or medium is a pointer**, not a verdict: `whitespace-padding` at low, for example, means the gap is followed only by what reads as comment text. Read it anyway.
- **On a big repo**, the default output is a short list (`--explain` adds each rule's reasons), and `--exclude` skips folders you have read or won't run (`--exclude test/fixtures --exclude vendor`). Excluded paths are still listed in the report, so nothing is hidden without saying so.
- **If a normal project trips a rule**, please [open a false-positive issue](https://github.com/anthony-firn/take-home-check/issues/new?template=false-positive.yml) with the smallest text that triggers it.
