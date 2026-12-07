# take-home-check

**Check a recruiter's coding take-home for malware before you run it.** It reads the repo as text and flags the tricks fake-interview campaigns use: VS Code tasks that run when you open the folder, install scripts, "fonts" that are really JavaScript, payload URLs hidden in `.env`. It never runs anything.

```sh
npx github:anthony-firn/take-home-check#v0.1.17 ./the-take-home
```

The `#v0.1.17` pins a release tag, so you run a reviewed release rather than whatever is on `main` today. The npm package is not published yet.

![take-home-check flagging a VS Code task that runs on folder open, a font file that is really obfuscated JavaScript, and a base64-hidden payload URL](docs/demo.svg)

<details>
<summary>The same output as text</summary>

<!-- demo:start -->
```console
$ npx github:anthony-firn/take-home-check#v0.1.17 ./crypto-dashboard
take-home-check 0.1.17  ./crypto-dashboard
Read 7 of 7 files (nothing was run).

[HIGH] VS Code task that runs when you open the folder  (vscode-folder-open)
  - high .vscode/tasks.json:7  "command": "node public/fonts/fa-brands-regular.woff2",  [what that task runs]
  - high .vscode/tasks.json:12  "runOn": "folderOpen"

[HIGH] Image or font file that is really text or code  (disguised-asset)
  - high .vscode/tasks.json:7  "command": "node public/fonts/fa-brands-regular.woff2",  [runs an image, font or stylesheet as a program]
  - high public/fonts/fa-brands-regular.woff2  public/fonts/fa-brands-regular.woff2: starts with "const _0x2f1a=['log','de"  [named .woff2 but the contents are text]

[HIGH] Obfuscated JavaScript  (obfuscated-js)
  - high public/fonts/fa-brands-regular.woff2:1  const _0x2f1a=['log','demo'],_0x3b2c=function(_0x1d4e){return _0x2f1a[_0x1d4e];};
  - high public/fonts/fa-brands-regular.woff2:2  module.exports=_0x3b2c; // inert demo fixture: text where a font should be

[HIGH] Web address hidden as base64 or hex  (encoded-url)
  - high server/config/.config.env:2  API_KEY="aHR0cHM6Ly9hLmludmFsaWQubnBvaW50LmlvL3A="  [decodes to https://a.invalid.npoint.io/p]

[MEDIUM] Install-time script  (lifecycle-script)
  - medium package.json:6  "postinstall": "node server/setup.js"  [postinstall runs when you install]

Found 8 things to look at, 7 of them high priority.
A finding is a reason to read that code, not proof of malware. Do not run npm install, npm run or
open the folder in an editor until you have read the listed files.

Whatever the result: run unknown code only in a disposable VM or container with no credentials, no
SSH keys and no wallet.
```
<!-- demo:end -->

</details>

Since 2023, attackers linked to North Korea have posed as recruiters and sent developers "take-home assignments" that steal passwords, SSH keys and crypto wallets. Security teams call the campaign Contagious Interview or DeceptiveDevelopment. Nothing in the repo looks wrong at first glance. The malware starts when you run `npm install`, or as soon as you open the folder in VS Code and click Trust ([Microsoft](https://www.microsoft.com/en-us/security/blog/2026/03/11/contagious-interview-malware-delivered-through-fake-developer-job-interviews/), [Unit 42](https://unit42.paloaltonetworks.com/north-korean-threat-actors-lure-tech-job-seekers-as-fake-recruiters/), [ESET](https://www.welivesecurity.com/en/eset-research/deceptivedevelopment-targets-freelance-developers/)). take-home-check looks before you do either.

## 60-second quickstart

```sh
# 1. Get the code without running it. A plain clone runs nothing from the repo: use an up-to-date git
#    and no --recursive (submodule clones have had code-execution bugs, such as CVE-2024-32002).
git clone https://github.com/<owner>/<assignment> the-take-home

# 2. Check it. Don't open it in an editor or run npm install first.
npx github:anthony-firn/take-home-check#v0.1.17 ./the-take-home
```

Or skip the clone:

```sh
npx github:anthony-firn/take-home-check#v0.1.17 https://github.com/<owner>/<assignment>   # into memory; nothing written to disk
npx github:anthony-firn/take-home-check#v0.1.17 ./assignment.zip                           # .zip, .tar or .tar.gz, read without unpacking
```

Without npx, clone the tool at the release tag and run it with Node 20 or later:

```sh
git clone --branch v0.1.17 https://github.com/anthony-firn/take-home-check
node take-home-check/bin/take-home-check.mjs ./the-take-home
```

Also: a [GitHub Action](#use-it-in-ci-github-action) for CI, and a [web page](#in-the-browser) that needs no install.

Each finding names the file, the line, the reason it matters and a public report of the technique. Exit code 0 means nothing matched, 1 means it found something, 2 means a usage or scan error, and 3 means nothing was found but some files could not be read (the report lists them).

> `npx github:…` downloads this repository at that tag and runs it, so the tool follows its own rules. It has **zero dependencies and no install scripts** (`package.json` lists only the `test` and docs scripts, and a test keeps it that way), so installing it from git runs nothing of its own. The scanner makes no network calls except the GitHub download you ask for. npm package: not published yet.

A clean result is not a guarantee. **Run any stranger's code only in a disposable VM or container** with no saved logins, SSH keys, browser profile or wallet. [Why, and what it can't see](#what-it-doesnt-do).

## What it catches

Each rule has a malicious test fixture that triggers it and a harmless "twin" that must not ([`test/fixtures/rules`](test/fixtures/rules)). Trimmed copies of the Vite, Next.js, Hardhat and Express starter templates are scanned in the test suite as well, so false positives show up there: the four give exactly one finding, a medium `remote-dependency`, because Hardhat's template installs `forge-std` straight from GitHub. Severity can go up with context. For example, `eval` inside a config file is high.

<!-- rules:start -->
| Rule | Default severity | What it catches | Real-world example |
| --- | --- | --- | --- |
| `vscode-folder-open` | high | VS Code task that runs when you open the folder | StoatWaffle: a task with `runOn: folderOpen` downloads from a Vercel app the moment the folder is opened ([NTT](https://jp.security.ntt/insights_resources/tech_blog/stoatwaffle_malware_en/)) |
| `download-and-run` | high | Downloads something and runs it | ClickFake Interview: candidates told to paste a `curl` command to "fix" their camera ([Sekoia](https://www.sekoia.com/blog/clickfake-interview-campaign-by-lazarus)) |
| `network-in-config` | high | Network calls in a config file | Config files that pull the next stage when the dev server starts ([Trend Micro](https://www.trendmicro.com/en/research/26/d/void-dokkaebi-uses-fake-job-interview-lure-to-spread-malware-via-code-repositories.html)) |
| `obfuscated-js` | high | Obfuscated JavaScript | Obfuscated loaders hidden in config files ([Trend Micro](https://www.trendmicro.com/en/research/26/d/void-dokkaebi-uses-fake-job-interview-lure-to-spread-malware-via-code-repositories.html)) |
| `whitespace-padding` | high | Code pushed off-screen | Payload appended on one line behind a long comment, off-screen ([ESET](https://www.welivesecurity.com/en/eset-research/deceptivedevelopment-targets-freelance-developers/)) |
| `hidden-unicode` | high | Hidden or direction-changing characters | Trojan Source: bidi controls make code read differently from how it runs (CVE-2021-42574) ([Boucher & Anderson](https://trojansource.codes/)) |
| `binary-file` | high | Executable or disguised binary committed | Downloader shipped in both `__init__.py` and its compiled `.pyc` ([ReversingLabs](https://www.reversinglabs.com/blog/fake-recruiter-coding-tests-target-devs-with-malicious-python-packages)) |
| `disguised-asset` | high | Image or font file that is really text or code | `node public/fonts/fa-brands-regular.woff2`: the "font" was obfuscated JavaScript ([OpenSourceMalware](https://opensourcemalware.com/blog/dprk-contagious-interview-campaign-fake-font-uses-malicious-vs-code-fonts)) |
| `wallet-and-browser-data` | high | Reads crypto wallets or saved browser passwords | BeaverTail searches nine wallet extensions, MetaMask among them, and browser password stores ([Unit 42](https://unit42.paloaltonetworks.com/two-campaigns-by-north-korea-bad-actors-target-job-hunters/)) |
| `git-hooks` | high | Git hooks and git settings that run commands | Loader hidden in `.githooks/pre-commit`, switched on with `git config core.hooksPath` ([OpenSourceMalware](https://opensourcemalware.com/blog/lazarus-group-uses-git-hooks-to-hide-malware)) |
| `archive-path-escape` | high | Archive entry that writes outside the folder | Zip Slip: `../` entries overwrite files outside the folder you unpack into ([Snyk](https://security.snyk.io/research/zip-slip-vulnerability)) |
| `oversized-setup-file` | high | Setup file too large to check | General hardening: a setup file padded past a scanner's size limit; npm and VS Code still read all of it ([VS Code docs](https://code.visualstudio.com/docs/editor/tasks)) |
| `committed-dependencies` | high | node_modules present (dependency code) | General hardening: committed `node_modules` code runs like project code and is rarely read ([npm docs](https://docs.npmjs.com/cli/v10/configuring-npm/folders)) |
| `lifecycle-script` | medium | Install-time script | A `postinstall` script fetched code from a remote server and ran it with eval ([Socket](https://socket.dev/blog/north-korea-contagious-interview-npm-attacks)) |
| `vscode-terminal-override` | medium | VS Code settings that change the terminal or shell | General hardening: workspace settings can point the terminal at the repo's own program ([VS Code docs](https://code.visualstudio.com/docs/editor/workspace-trust)) |
| `devcontainer-command` | medium | Dev container commands | General hardening: `initializeCommand` runs on your machine, outside the container ([Dev Containers spec](https://containers.dev/implementors/json_reference/#lifecycle-scripts)) |
| `eval-dynamic` | medium | Runs text as code | `new Function('require', data)` runs a payload fetched with axios ([OpenSourceMalware](https://opensourcemalware.com/blog/dprk-contagious-interview-campaign-fake-font-uses-malicious-vs-code-fonts)) |
| `base64-decode` | medium | Decodes hidden text | General hardening: decoded text that is then run is the shape of a loader. This campaign now hand-rolls its decoder to avoid exactly this check ([Elastic](https://www.elastic.co/security-labs/contagious-interview-malware-svg-steganography)) |
| `child-process` | medium | Starts other programs | A lead, not proof: common in build scripts, but config files have no reason to start programs, and malware was appended to otherwise normal config files ([Trend Micro](https://www.trendmicro.com/en/research/26/d/void-dokkaebi-uses-fake-job-interview-lure-to-spread-malware-via-code-repositories.html)) |
| `suspicious-host` | medium | Code talks to a throwaway or hidden-storage host | Payloads hosted on JSON Keeper, JSONsilo and npoint.io ([NVISO](https://blog.nviso.eu/2025/11/13/contagious-interview-actors-now-utilize-json-storage-services-for-malware-delivery/)) |
| `packed-line` | medium | Very long line or large encoded blob | Code placed far past the edge of the screen on one long, padded line ([Trend Micro](https://www.trendmicro.com/en/research/26/d/void-dokkaebi-uses-fake-job-interview-lure-to-spread-malware-via-code-repositories.html)) |
| `remote-dependency` | medium | Dependency from a URL, git repo or unusual registry | General hardening: git, URL and custom-registry dependencies skip registry checks ([npm docs](https://docs.npmjs.com/cli/v10/configuring-npm/package-json#dependencies)) |
| `typosquat-name` | medium | Dependency name close to a popular package | General hardening: near-miss names of popular packages, a known way to get malware installed from npm and PyPI ([SpellBound, Taylor et al.](https://arxiv.org/abs/2003.03471)) |
| `svg-comment-payload` | medium | Large encoded comment inside an image file | Payload split across base64 comments in SVG files ([Elastic](https://www.elastic.co/security-labs/contagious-interview-malware-svg-steganography)) |
| `encoded-url` | medium | Web address hidden as base64 or hex | A base64 "API key" in `server/config/.config.env` decodes to the payload's URL ([NVISO](https://blog.nviso.eu/2025/11/13/contagious-interview-actors-now-utilize-json-storage-services-for-malware-delivery/)) |
| `ip-address-endpoint` | medium | Code contacts a bare public IP address | BeaverTail talks to its server at a bare IP address on port 1224 ([Unit 42](https://unit42.paloaltonetworks.com/north-korean-threat-actors-lure-tech-job-seekers-as-fake-recruiters/)) |
| `symlink` | medium | Symbolic or hard link | General hardening: a link can hide `.vscode` or a config file from a scan ([git docs](https://git-scm.com/docs/git-config#Documentation/git-config.txt-coresymlinks)) |
| `unparseable-json` | medium | Setup file that cannot be read as JSON | General hardening: a parser that disagrees with VS Code must not hide a task ([VS Code docs](https://code.visualstudio.com/docs/languages/json#_json-with-comments)) |
| `git-settings` | low | Git settings that can change what you receive | General hardening: filters and submodules fetch or run code on checkout ([git docs](https://git-scm.com/docs/gitattributes)) |
<!-- rules:end -->

`--list-rules` prints the same list. Add `--json` to get each rule's full explanation and sources.

## What it doesn't do

**No finding does not mean safe.** take-home-check is a heuristic aid for the person reviewing the code: it points at known tricks so you know where to read first. It cannot prove a repo is safe, and fifteen rounds of adversarial review found new ways past it each time. Run unknown code only in a disposable VM or container, whatever the result.

- **It is a heuristic, not a sandbox or an antivirus.** It matches known tricks in the text of the files it reads. A new trick, or a known one written differently, can get past it. A clean result means "nothing from this list", not "safe".
- **It doesn't install or inspect dependencies.** A malicious package named in `package.json` but not committed is invisible to it. Use a dependency scanner such as `npm audit`, [OSV-Scanner](https://github.com/google/osv-scanner) or [Socket](https://socket.dev/) for that. Lookalike package names are checked against a short built-in list only.
- **It is best at JavaScript and TypeScript projects.** Python, Go and other languages get the general checks: downloads piped to a shell, hidden URLs, IP addresses, wallet paths, compiled files, hidden Unicode.
- **It can't tell your own `npm install` from a committed `node_modules`** in a folder scan, so it rates that one lower. Archive and GitHub scans know the folder was committed.
- **It reads, it doesn't execute.** Payloads that are downloaded later, or assembled at run time from values it can't see, only show up through their loaders (eval, child processes, encoded URLs and so on).
- **It doesn't parse JavaScript.** Its ratings rest on patterns, so an author who studies the rules can get some findings rated lower. Read medium findings in files you are about to run, too. Known shapes:
  - A decode stays medium when the code that runs it is written as `cp/* x */.exec(…)`, `const { exec: run } = …` or `globalThis["ev" + "al"]`, or reaches `.exec(` through a loop variable or a parameter (`for (const re of [cp]) re.exec(…)`).
  - A long comment can look like text in a string, and be rated medium, when it comes after a regular expression containing a quote where it reads as division (after `return`, `typeof`, `)` or at the start of a line).
  - In `.jsx` and `.tsx` files nothing in this check is rated lower except padding inside a line that starts with `//`, followed by comment text with no brackets, quotes, slashes or words such as `require` (a `// ####    ####` banner). Padding before a `//` that follows code on the same line is never rated lower there. The same goes for a `.js`, `.mjs` or `.cjs` file once it holds a JSX element that opens where an expression can start (after `=`, `(`, `,`, `:`, `?`, `&`, `|`, `!`, `{`, `}`, `[`, `;`, `)`, `/`, `+`, `-`, `*`, `%`, `~`, `^`, `=>` or `...`, after a keyword such as `return` or `default`, or at the start of a line) and is closed somewhere in the file; a fragment (`<>`) counts when an element, `{` or a word follows it. JSX that only opens elsewhere, such as right after another tag, or a fragment followed by an apostrophe (`<>'tis`), isn't recognised. The file is then read like any other `.js` file, so a fake `/**` comment in its JSX text can be rated low.
  - Padding broken up by other characters (`;` or an empty `/**/` every 59 spaces) isn't seen as one gap.
  - `.vue`, `.svelte` and `.astro` files, and inline `<script>` in HTML, are not read as scripts, so the JavaScript checks don't see that code.
  - `eval-dynamic` finds `eval(…)`, `new Function(…)`, `Function(…)` called on the spot, `.constructor.constructor(…)` and Node's `vm` functions by name. Other spellings that run a string are not found: `globalThis.Function(…)`, `Function` under another name (`const Fn = Function`), a comment or a line break between `Function` and `(`, `(0, Function)(…)`, `Reflect.apply(Function, …)`, `globalThis["Function"](…)`, `Function.call(…)`, `[]["constructor"]["constructor"](…)`, an arrow function's `.constructor(…)`, a name written with a unicode escape (`\u0065val(…)`), `require("vm")["runInThisContext"](…)`, `Module.prototype._compile`, `import()` of a `data:` URL and a `Worker` with `eval: true`. The text they run is still a finding when it is decoded with `atob` or `Buffer.from(…, "base64")`, or built from eight or more numbers written in one `String.fromCharCode` or `fromCodePoint` call (also over several lines, as prettier wraps a long call, and through `String["fromCharCode"]`, `.apply`, `.call` or a spread array literal). It isn't found when the codes are split over several calls of fewer than eight, spread from a variable (`fromCharCode(...codes)`), mapped one at a time (`.map((c) => String.fromCharCode(c))`) or written as sums (`98+1`), nor with other encodings such as byte arrays (`Buffer.from([99, …])`) or hex escapes (`"\x63\x6f…"`), nor when the text is written out in plain sight.
  - Some ways of loading a file aren't followed, so a payload in a file with a non-code name goes unread with no finding: `require` under another name (`const load = require; load("./x.dat")`), `node -e "require('./x.dat')"`, a module name built from character codes, a path built any other way (`require(dir + "/x.dat")`, `require(__dirname + "/lib/" + "boot.dat")`, `require("./lib/" + "boot.dat")`, `path.resolve(__dirname + "/x.dat")`, `path.join(process.cwd(), …)`), and `npm --prefix .github start` (a `package.json` under `.github/` is taken for a GitHub Action's and names nothing). A word of a script that names a file only through a variable, a glob or an absolute path (`node $DIR/x.dat`) isn't followed either, nor is a file that a `Procfile` or a `Makefile` target runs, nor an app in a pm2 config file written as JavaScript or YAML (`ecosystem.config.js`, `process.yml`: read, but never run to find their apps), in a pm2 `.json` file that isn't JSON even with comments and trailing commas allowed (unquoted keys or single quotes, say; pm2 runs it as JavaScript, so the file itself is read as a script), or in a forever JSON file. Such a file is read only by its first bytes. Nor is a file a script feeds to Node in other ways: on stdin when a flag with a value comes first (`node --title x < x.dat`), from a process substitution (`node <(cat x.dat)`), through a pipe from any command but the one right before `node` (`cat x.dat | tr -d x | node`), or by a process manager it doesn't know (`supervisor x.dat`). Such a file is still read if it is text, but rated by its name. In general, the script reader understands only plain words, quotes and backslashes, `NAME=value` before a command, `&&`, `||`, `;` and line breaks, `&`, `|` and `|&`, redirects (`<`, `<>`, `>`, `>>`, `>|`, `&>`, `<<<` and descriptor copies such as `2>&1`), heredocs (`<<EOF`, `<<-EOF`, `<<'EOF'`: the body runs to its delimiter line, or to the end of the script if none comes; under a quoted delimiter it is data, and under an unquoted one, as in the shells, only what each `$( … )` and `` ` … ` `` in it holds runs, read as a script from the folder where the heredoc's command starts, with `'` and `"` plain characters and `\` keeping `$` and `` ` `` from meaning anything, a `)` in a `#` comment not ending a `$( … )`, and a `$( … )` that holds a `case` or a `<<` also read to the end of the body (a `case` pattern ends in `)`, and so may a line of a heredoc in it); `<<` inside `${ }`, `$[ ]`, `$(( ))` and bash's `(( ))` is not a heredoc, where `((` counts as arithmetic at a command's start or right after `if`, `elif`, `while`, `until`, `for`, `then`, `do`, `else`, `!`, `{` or `time` and its options (`time -p`), with or without a space (`if((`), and not after anything else (a bare `{` inside `${ }` isn't counted, so `${x:-{}<<EOF}` is misread as starting a heredoc, a form neither dash nor bash runs); a script that holds `<<` is also read a second time with every body read as commands, and once more like that, with each `'`, `"` or `` ` `` that this reading's own word splitter leaves open at a line break taken as a plain character, while what closes on its line keeps its meaning and what it nests is read too; in these two readings, a quoted word that spans a line break is also read as a script, whatever it holds (so data such as `Here's how`, ``x '` `` or `"${x:-'"'}"` in a body can't hide the rest of the script in one word, even after a form the first reading gets wrong: `a[1<<2]=x` sets an array element in bash, while dash and the first reading take `<<2` for a heredoc, so only this reading finds a file bash runs on the next line); those readings look each word up in every folder its `package.json`'s scripts name or reach, not only where it thinks it is: the package's folder, each folder a reading reaches, and each folder named after `cd`, `pushd` or `chdir`, or with `-C`, `--chdir`, `--prefix`, `--cwd` or `--dir`, anywhere in the scripts, data included, inside the repo; so data can't steer that reading away from a file, and what either reading finds counts), `` ` … ` `` and `$( … )` in a word, quoted or not (`echo "$(node<boot.dat)"`: what they hold is read as a script), `#` comments (skipped as sh skips them, and also read as commands on their own, from the same folder, as cmd.exe, npm's shell on Windows, runs that text), `cd`, `pushd` and `popd` (as bash runs them: dash, the `sh` of Debian and Ubuntu, has no `pushd`), `env -C` and pm2's JSON files. Any other shell syntax may hide a file (`node $(echo x.dat)`, `eval`, a shell function, `cd -`, `pushd +1`, cmd.exe's `cd /d`): so may a heredoc fed to `node` (`node <<EOF` with `require('./x.dat')` in its body), and a `cd` inside `$( … )` (outside a heredoc body) or a `( … )` subshell, on one line or several (the reader takes the folder change to last after it). The reader's own limits never pass silently: reaching one lists what wasn't read and makes the scan **Incomplete** (exit 3). They are a command nested more than 16 deep in quoted words, `$( … )` in heredoc bodies, backticks or comments (`sh -c "sh -c …"`; Linux can't pass a single argument that long), a work budget for all the readings of one `package.json` together of 8 times the length of its scripts plus 64 KB (so nested commands can't make a scan take hours: a `cd` in each of 16 nested heredoc bodies would otherwise double the work at every level), more than 64 folders named or reached by one `package.json`'s scripts that hold `<<` (the second reading looks words up in the first 64), a line that leaves a quote or `` ` … `` open at its end more than 9 times in the line-by-line reading (that reading is then not done; a real line needs at most 3), pm2 apps past a budget shared by the whole scan (each app followed from each folder costs 128 plus 8 for each character of its `cwd`, and each name looked up for it, its `script` and each of its `node_args`, 16 plus its length, out of 8 times the length of all the scan's `package.json` and pm2 files plus 64 KB; each pm2 file is parsed once a scan, however many `package.json` files start it), one pm2 file started from more than 8 folders, a file more than 3 steps from `package.json` (a pm2 file's app, a chain of `require()` calls of names Node doesn't know), and committed `node_modules` code more than 3 levels deep. A file preloaded through `node-options` in `.npmrc` isn't read either, but that `.npmrc` line is a high finding of its own. A `.js` file that only a CI workflow runs is not read as a script either: it runs on GitHub's machines, not yours.
  - The reader's word splitter doesn't nest quotes inside `"${ … }"` or `"$( … )"` as bash does. So in `"${x:-'"'}" ; node boot.dat ; echo "'"`, which runs `node boot.dat` in bash (dash rejects the line), it takes everything from the second `'` to the third for one word, and `boot.dat` isn't followed. Every version since 0.1.7 rates it none.
- **Anything it did not read is listed**: files over 1.5 MB, encrypted archive entries, archives inside the repo, and files past the file-count or memory limits. Any of those makes the verdict **Incomplete** and the exit code 3 (`--allow-incomplete` accepts it). A setup file over 1.5 MB (`package.json`, `.vscode`, git config) is a high finding of its own, and its start is still checked. Links and unsafe archive entries are reported as findings (a link inside a `.git` folder, or a git folder stored under another name, is high: git follows it to config or hooks), and paths you `--exclude` and git's object store (`.git/objects` and the like, which runs nothing) are listed; none of these counts as a gap.

## False positives on real projects

take-home-check is built for take-home-sized repos: a few hundred files you are about to run. The four starter templates above give one finding between them. Big projects have test fixtures, bundled code and build scripts that use the same techniques for honest reasons, so expect findings there. Whole-repo scans of five popular projects (shallow clones on 5 Dec 2026, command-line defaults):

| Repo (commit) | Files read | High | Medium | Low | What the highs are |
| --- | --- | --- | --- | --- | --- |
| expressjs/express (`43fca52`) | 231 of 231 | 0 | 2 | 0 | None. The two mediums are `eval(` inside an XSS test string. |
| facebook/react (`1b7f0e2`) | 7,310 of 7,310 | 0 (0.1.0: 2) | 336 (0.1.3: 334) | 33 | None. |
| vitejs/vite (`c126c33`) | 3,021 of 3,041 | 1 | 65 (0.1.3: 62) | 1 | `obfuscated-js` on a test file full of hex-escaped strings. |
| microsoft/vscode (`b2edd04d`) | 17,497 of 22,347 | 39 (0.1.0: 113) | 1,042 (0.1.3: 1,034) | 74 | 11 `base64-decode` in files that also start processes; 11 `whitespace-padding` on long runs of spaces inside strings (grammar and test data); 6 `download-and-run` (`curl … \| bash` in CI, docs, setup scripts and a string that describes it); 6 `binary-file` (committed `.exe` and `.dll` build helpers, `.bin` test data); 2 `git-hooks` (code that names `core.hooksPath`); 2 `obfuscated-js` (tests); 1 `vscode-folder-open` (a real `runOn: folderOpen` build task). |
| vercel/next.js (`57aa387f`) | 20,022 of 35,885 | 104 (0.1.0: 114) | 1,138 (0.1.3: 1,132) | 10 | 46 `whitespace-padding`, 43 of them generated test outputs that put an `import` after a long comment, the exact shape of the trick; 20 `obfuscated-js` and 14 `base64-decode` in bundled third-party code; 18 `suspicious-host` (`*.vercel.app` in tests); 2 `child-process` and 1 `disguised-asset` (a deliberately broken `favicon.ico`) in tests; 2 `git-hooks`; 1 `download-and-run` in CI. |

0.1.4 adds 19 mediums and no highs or lows. 13 are code that really turns text into code, which `eval-dynamic` now also finds without `new` or `vm.`: react's form test runs `Function(action.slice(11))()`, vite's SSR runtime tests call `runInThisContext` 3 times, vscode calls `runInNewContext`, `compileFunction` and `runInThisContext` 4 times, and next.js 5 times (in its compiled `crypto-browserify`, its manifest loader and three tests). One is react's type declaration of `runInNewContext`, split over several lines. vscode's 4 `child-process` mediums are in `.github/skills/…/workbench-css-performance.mts`, which `npm run perf:css` runs on your machine, so it is now read as a script; it starts `git`. next.js's one `whitespace-padding` medium is a glob string in a compiled file, which 0.1.3 passed over and 0.1.4 rates like any other long "comment" that starts inside a string.

0.1.5 changes nothing on these five repos. On 48,671 third-party JavaScript and TypeScript files from six `node_modules` folders on our machine, its only change is 4 fewer mediums: shiki grammar files where `Function(Abstract)?` inside a regular expression string looked like a call. Other corpora can differ: a reviewer's 22,150 files had 11 new mediums in 0.1.4, where ours had 5.

0.1.6 changes nothing on these five repos either, nor on those 48,671 files. The vscode lows in the table are aligned comments in `.ts` files, where the `//` is a comment however the line is read; none is in a `.tsx` file. Splitting `package.json` scripts into words finds 21 more files that scripts name across the five repos and the 2,136 `package.json` files in the six `node_modules` folders (`cd test/smoke && node test/index.js` in vscode, `tsx scripts/bootstrap.ts` in a next.js example, `sh run.sh`). Each was already read under its own name (`.js`, `.ts`, `.sh`), so the read counts and findings on the five repos are the same as 0.1.5; the one such file in `node_modules` is protobufjs's `index.d.ts`.

0.1.7 changes nothing on these five repos either: across them and the six `node_modules` folders, 2,138 `package.json` files make the reader follow exactly the same files as 0.1.6.

0.1.8 to 0.1.17 change nothing on them either: the same 2,138 `package.json` files make the reader follow exactly the same files as 0.1.7.

None of these findings is malware. Every high is either an honest use of a technique the rules look for (a `curl | sh` installer, a folder-open task, a committed `.exe`) or text that only looks like one (padding inside a string, bundled code). Mediums are mostly `packed-line`, `child-process` and `eval-dynamic` in build scripts, tests and bundles. VS Code and Next.js also pass the 20,000-file limit, so their scans are incomplete. Two harmless shapes are rated lower: padding followed only by comment text (`// ###    ###` banners, aligned comments, lines inside a JSDoc-style `/* */` comment) is low, and a "long comment" that starts inside a string or a regular expression (bundled code) is medium. A regular expression's `.exec(` doesn't count as running code, unless the file sets that name to something that isn't a regular expression. Versions 0.1.1 to 0.1.5 lowered more than that, including some real hidden code (0.1.4 and 0.1.5 only code after a `//` that ends a regular expression). 0.1.6 rates all of it high again, except the shapes listed under [What it doesn't do](#what-it-doesnt-do) (see the [changelog](CHANGELOG.md)). Every attack sample from fourteen adversarial reviews is committed under [`test/attacks`](test/attacks), with the rule that must catch it and the lowest rating that rule may give, and CI fails if any is rated lower, a harmless control higher, or a scan that must say Incomplete doesn't.

Reading a result:

- **Read every high** in a plain text viewer (not VS Code) at the line given. Highs in files that npm, VS Code or git act on by themselves (`package.json` scripts, `.vscode`, config files, git hooks) matter most.
- **A low or medium is a pointer**, not a verdict: `whitespace-padding` at low, for example, means the gap is followed only by what reads as comment text. Read it anyway.
- **On a big repo**, `--fail-on high --brief` gives a short list, and `--exclude` skips folders you have read or won't run (`--exclude test/fixtures --exclude vendor`). Excluded paths are still listed in the report, so nothing is hidden without saying so.
- **If a normal project trips a rule**, please [open a false-positive issue](https://github.com/anthony-firn/take-home-check/issues/new?template=false-positive.yml) with the smallest text that triggers it.

## If you already ran it

Disconnect the machine. From another device, change your passwords and sign out of every session. Move any crypto funds to a new wallet. Replace your SSH keys, API tokens and cloud credentials. Reinstalling the system is the safe route. Report the recruiter to the platform where they contacted you, report the repo through [GitHub's abuse form](https://github.com/contact/report-abuse), and in the US file with the [FTC](https://reportfraud.ftc.gov/) and the [FBI's IC3](https://www.ic3.gov/).

## How it works

1. **Read, never run.** Files are opened as data: regular files only, without following links, and nothing is ever imported, evaluated or executed. Repo text is matched against patterns and parsed with a JSONC parser that does not recurse, so it has no depth limit and nesting cannot hide a task.
2. **Folders, archives and GitHub take one path.** Each source becomes a list of entries, and one shared reader (`src/collect.mjs`) decides what to read and records what it skipped. Setup files (`package.json`, `.vscode`, dev container, `binding.gyp`, git config and hooks) are read first, so no flood of other files can crowd them out. Inside a `.git` folder only the config and hooks are read (git's object store is listed, not read). A git folder stored under another name, such as a bare repository committed as `tools/vcs/{HEAD,config,objects,refs}`, gets the same reading, and a `.git` file's `gitdir:` is resolved (`lib/.git/../../x` is `x`) before it is checked. Paths are compared without case, as macOS and Windows open them. Archives are parsed in memory, so an entry named `../../.bashrc` can't be written anywhere: it is reported and not read. A GitHub link is fetched as one tarball from `api.github.com` (redirected only to `codeload.github.com`) into memory. If `GITHUB_TOKEN` or `GH_TOKEN` is set, it is sent to `api.github.com` only.
3. **It follows what would run.** `npm run` chains are resolved to the real command. The files below are read as scripts, wherever they are, along with any committed `node_modules` code they load, up to three levels deep (deeper code is listed as not read, and the scan is Incomplete); Node doesn't need a `.js` name, so neither does the reader: a file that a `package.json` script runs with `node`, `nodemon`, `ts-node`, `tsx`, `bun`, `deno` and the like, or as a path (`./bin/www`). Each script is split into words, quotes respected, so any word after the command that names a file in the repo counts (a file it writes to with `>` aside), whatever its length, the flags or redirects around it (`2>&1`, also next to `cd`, `pushd` or `env`: `cd 2>/dev/null tools`) or the characters it holds (`node --title "my app" "./my server.dat"`, `node .github/scripts/dev.js`), also after `cd tools &&` (also `cd -P`, `cd --`, or a folder the script makes first: `mkdir -p dist && cd dist && node ../x.dat`), `pushd tools &&`, `env -C tools` (also `env -iC tools`), `cross-env`, `npx` (also `npx node@20`) or `dotenv --`. So does a word that names a file only without regard to case (`node Server.dat` for `server.dat`, as macOS and Windows open it) or with `\` as a folder separator (`node lib\boot.dat`, as cmd.exe, npm's shell on Windows, reads it). A file fed to `node`, `sh` or `bash` on stdin counts as run when that command has no file of its own (`node < x.dat`, `node <> x.dat`, `cat x.dat | node`, `cat < x.dat | node`), and so does a file named after `pm2 start` or `forever` (`pm2 start ./x.dat`), unless its name says another interpreter (`.py`, `.rb`, `.sh` and so on). pm2 runs a file whose name holds `.json` (`pm2 start pm2.json`) as JavaScript, so that file counts as run, and when it is JSON (comments and trailing commas allowed), so does each app's `script` in it, from the app's `cwd`, and a file in its `node_args`, unless the app's `interpreter` or the script's name says another interpreter; `main` and `bin` (`"main": "lib/index"`); a file preloaded with `-r`, `--require` or `--import` (also in `NODE_OPTIONS`); a file starting with a `#!… node` line (read up to 256 bytes, as Linux reads it); and a file loaded with `require()` from a string in quotes, or in backticks without `${}`, from `path.join(__dirname, …)` or `path.resolve(__dirname, …)` with string parts (also as `require("path").join`), whatever the length of the name or the number of parts, or from `__dirname + "/x"` or `` `${__dirname}/x` ``. A file a script runs with `sh` or `bash` is read as a shell script, and a file that any other command in a script names (`docker build -f Dockerfile`) is read in full if it is text, and rated as what it is. [What it doesn't do](#what-it-doesnt-do) lists the forms that aren't followed. A `require()` of a name Node doesn't know as code (`require("../lib/fonts.dat")`) is also a finding. A file Node runs that can't be read (over 1.5 MB, or not text) is listed, and the scan is Incomplete. Other files without a text extension (images, fonts, binaries) are checked by their first bytes only, and the summary counts them apart: `Read 120 of 120 files (8 only by their first bytes; nothing was run).`
4. **Limits are explicit.** 1.5 MB per text file, 20,000 project files (setup files don't count), 200 MB of text in all, 100 MB per download or archive, 300 MB unpacked, 100,000 archive entries, 4,096-character archive names and a 2-minute download timeout. The test suite runs every rule on hostile inputs of 375 KB and 1.5 MB and fails any rule whose time grows faster than the input (more than 10 times for 4 times the text; linear code takes about 4 times as long, quadratic code 16) or that takes over a second on one file, so a crafted file cannot stall the scan. It also runs the script reader on four `package.json` shapes that would double a naive reader's work at every nesting level, at up to 1.4 MB, and fails if one takes 3 s or grows faster than its size, and on 1 to 100 `package.json` files that start one large pm2 file (70,000 apps, or one app with 200,000 `node_args`), which must take the same time whatever their number; across all these runs, the time must stay under 4 ms per KB of input, plus 50 ms. The slowest rule takes about 0.2 s on 1.5 MB on a 2023 laptop, and about 0.7 s on a 1.5 MB file of two-character lines.
5. **Output is safe to print.** File names and snippets are cleaned before printing. Terminal escape codes, bidi controls, zero-width characters and newlines are shown as `<U+XXXX>`, so a file name can't clear your screen or fake a clean result. `--json` output is escaped the same way. In the GitHub Action, workflow commands are switched off while the report prints.

## Use it in CI (GitHub Action)

The Action scans the checked-out workspace. It posts no comments and needs no token or permissions. It writes annotations and a job summary, and fails the step on high-severity findings, or when it could not read every file, by default. Use it to check take-homes you've forked into a throwaway repo, or to guard an assignment template your team sends out.

```yaml
name: take-home-check
on: [push, pull_request]
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1; checkout runs no repo code
        with:
          persist-credentials: false
      - uses: anthony-firn/take-home-check@v0   # v0 moves to each 0.x release; for a fixed version, pin a full commit SHA
        with:
          fail-on: high        # high (default), medium, low or never
          # allow-incomplete: true   # pass when nothing was found but some files could not be read
          # exclude: |         # paths to skip, one per line; they are listed as not read
          #   test/fixtures
```

Outputs: `findings` (count), `high` (count) and `report` (path to the full JSON report). Any other CI can run the CLI directly: `npx --yes github:anthony-firn/take-home-check#v0.1.17 . --fail-on high` (add `--json` for machine-readable output).

## Command line

```
take-home-check <folder | archive.zip | archive.tar.gz | https://github.com/owner/repo[/tree/branch]> [options]

  --json               machine-readable result on stdout
  --fail-on <level>    exit 1 when a finding is at least this severe: high, medium, low (default) or never
  --brief              findings only, without the explanation and links for each rule
  --exclude <path>     skip a folder or file (repeatable); excluded paths are listed as not read
  --allow-incomplete   exit 0 rather than 3 when nothing was found but some files could not be read
  --color / --no-color force colour on or off (default: on for a terminal, off when NO_COLOR is set)
  --max-download-mb N  largest GitHub download or archive file (default 100)
  --timeout <seconds>  GitHub download time limit (default 120)
  --list-rules         print the rules (with --json: ids, severities, explanations and sources)
```

Exit codes: 0 nothing at or above `--fail-on`, 1 found something, 2 usage or scan error, 3 nothing found but the scan was incomplete.

Node 20 or later. As a library (from git until the npm package is published: `npm install github:anthony-firn/take-home-check#v0.1.17`):

```js
import { scan } from "take-home-check";
const result = await scan("./the-take-home");   // { verdict, counts, findings, skipped, coverage, target }
```

`take-home-check/rules` and `take-home-check/collect` are browser-safe and have no Node imports. The web page uses them directly.

## In the browser

[`web/`](web/) is a static page that runs the same rule code in the browser, but it doesn't always read as much as the command line. Files are read on your device and nothing is uploaded.

- **A public GitHub link reads a sample, not the whole repo.** The page fetches up to 40 setup, config and entry files (git folders, `.vscode`, `.devcontainer`, `package.json`, `binding.gyp`, `.npmrc`, `.env`, git hook folders, `*.config.js` and similar, CI workflows, top-level scripts and lockfiles, the top-level README and up to 5 SVGs), then up to 15 files that `package.json` scripts, `main` or `bin` name (with any extension or none), that a pm2 file they start names, or that `require()` loads under a name Node doesn't know, in up to three rounds (a file still named after that is listed as not read), then up to 20 committed `node_modules` files those load. Each file can be up to 400 KB (top-level lockfiles 1.5 MB). Every other file is known only by its name and size. So the checks that look inside code cover only that sample, and two checks can't run because they need a file's first bytes: `disguised-asset` for an image or font file that is really code (the half that spots `node font.woff2` in a script still runs) and `binary-file` for an executable under another name (executables are still flagged by extension). GitHub allows 60 anonymous API requests an hour per network.
- **A GitHub link doesn't fetch a file just because it starts with a `#!` line**: it would have to download every file to know. Files that `package.json` runs are fetched whatever their names.
- **A cloned folder** is read by the same reader as the command line, with the same limits (1.5 MB per file, 20,000 project files, 200 MB of text), except that the browser doesn't say which files are links, so the `symlink` check can't run.

For a full scan of a GitHub repo, use the command line: it downloads the whole repo as one archive, within the limits in [How it works](#how-it-works). Serve the repository root with any static server and open `/web/`. A hosted copy is at [evolvetech.dev/play/take-home-check](https://www.evolvetech.dev/play/take-home-check/). The site sends it with a CSP that allows only its own scripts, and connections only to the site itself, `api.github.com` and `raw.githubusercontent.com`.

## Contributing

New techniques are the most useful contribution. Every new rule needs a public source (a vendor report, an advisory, or a write-up of a real repo) and two fixtures: a malicious one that triggers the rule and a harmless twin that must stay clean. See [CONTRIBUTING.md](CONTRIBUTING.md). Never add live malware or working payloads to this repo. Fixtures are inert text, and the attack samples in `test/attacks` are real hiding shapes with harmless bodies (they print `1` or run `echo hi`). A new way past a rule goes there too, with the lowest rating it may get in `expectations.json`.

## Security

Found a way to make take-home-check miss a technique it claims to catch, or to attack the person running it? Please report it privately. See [SECURITY.md](SECURITY.md).

## Sources

The rules follow techniques described in these public reports. Rules with no campaign report are marked "general hardening" in the table above.

- Microsoft Defender Experts, [Contagious Interview: malware delivered through fake developer job interviews](https://www.microsoft.com/en-us/security/blog/2026/03/11/contagious-interview-malware-delivered-through-fake-developer-job-interviews/) (Mar 2026)
- NTT Security Japan, [StoatWaffle, malware used by WaterPlum](https://jp.security.ntt/insights_resources/tech_blog/stoatwaffle_malware_en/) (Mar 2026)
- Trend Micro, [Void Dokkaebi uses fake job interview lure to spread malware via code repositories](https://www.trendmicro.com/en/research/26/d/void-dokkaebi-uses-fake-job-interview-lure-to-spread-malware-via-code-repositories.html) (Apr 2026)
- Elastic Security Labs, [New North Korean campaign uses fake coding interviews to steal developer credentials](https://www.elastic.co/security-labs/contagious-interview-malware-svg-steganography) (Jul 2026)
- Security Alliance (SEAL), [VS Code tasks abuse by Contagious Interview](https://radar.securityalliance.org/vs-code-tasks-abuse-by-contagious-interview-dprk/) (Jan 2026)
- OpenSourceMalware, [DPRK Contagious Interview "Fake Font" abuses VS Code tasks](https://opensourcemalware.com/blog/dprk-contagious-interview-campaign-fake-font-uses-malicious-vs-code-fonts) (Jan 2026)
- OpenSourceMalware, [Lazarus Group using git hooks to hide malware](https://opensourcemalware.com/blog/lazarus-group-uses-git-hooks-to-hide-malware) (May 2026)
- NVISO Labs, [Contagious Interview actors now utilize JSON storage services for malware delivery](https://blog.nviso.eu/2025/11/13/contagious-interview-actors-now-utilize-json-storage-services-for-malware-delivery/) (Nov 2025)
- Google Threat Intelligence Group, [DPRK adopts EtherHiding](https://cloud.google.com/blog/topics/threat-intelligence/dprk-adopts-etherhiding) (Oct 2025)
- Sekoia, [From Contagious to ClickFake Interview](https://www.sekoia.com/blog/clickfake-interview-campaign-by-lazarus) (Mar 2025)
- ESET Research, [DeceptiveDevelopment targets freelance developers](https://www.welivesecurity.com/en/eset-research/deceptivedevelopment-targets-freelance-developers/) (Feb 2025)
- Socket, [Inside the GitHub infrastructure powering North Korea's Contagious Interview npm attacks](https://socket.dev/blog/north-korea-contagious-interview-npm-attacks)
- Socket, [North Korean APT Lazarus targets developers with malicious npm package](https://socket.dev/blog/north-korean-apt-lazarus-targets-developers-with-malicious-npm-package) (Jan 2025)
- Palo Alto Networks Unit 42, [Hacking employers and seeking employment](https://unit42.paloaltonetworks.com/two-campaigns-by-north-korea-bad-actors-target-job-hunters/) (Nov 2023) and [Contagious Interview: new variants of BeaverTail and InvisibleFerret](https://unit42.paloaltonetworks.com/north-korean-threat-actors-lure-tech-job-seekers-as-fake-recruiters/) (Oct 2024)
- ReversingLabs, [Fake recruiter coding tests target devs with malicious Python packages](https://www.reversinglabs.com/blog/fake-recruiter-coding-tests-target-devs-with-malicious-python-packages) (Sep 2024)

## License

[Apache-2.0](LICENSE)
