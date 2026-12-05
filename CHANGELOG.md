# Changelog

## 0.1.1 (2026-12-05)

Fewer false positives on large projects, docs that state exactly what each mode reads, and a timing test that a busy machine does not fail.

- `whitespace-padding`: padding followed only by comment text (`// ###    ###` banners, aligned comments, JSDoc tables) is low, and a "long comment" that starts right after a quote, `*` or slash (text in a string, bundled code) is medium. These lines no longer use up the per-file limit before a real hit. Padding followed by anything that could close a string, template, regex or comment, or run something, stays high.
- `base64-decode` and `encoded-url`: a regular expression's `.exec(` (`/x/.exec`, `re.exec`, `urlRegex.exec`) no longer counts as running code; `child_process`, `eval` and the rest still do.
- `hidden-unicode` also flags U+2028 and U+2029 (medium): they end a line, and a `//` comment, for JavaScript.
- On five popular repos the high findings fall from 2 to 0 (React), 113 to 39 (VS Code) and 114 to 104 (Next.js); Express and Vite are unchanged. The README has a new "False positives on real projects" section with the numbers and how to read a result. The malicious fixtures give exactly the findings they gave in 0.1.0.
- The web page and README no longer say the command line "reads every file" or that the page "runs the same rules" without limits. A GitHub link on the page reads a sample (up to 40 setup, config and entry files, 15 script targets and 20 node_modules files, 400 KB each) and cannot run the checks that need a file's first bytes; a chosen folder uses the command line's reader and limits. The page's GitHub sample now also reads git hook folders (`.githooks`, `.husky`).
- The timing test checks how each rule's time grows from 375 KB to 1.5 MB (it fails above 10 times for 4 times the input) and fails anything over a second on one file, in CPU time, instead of a fixed 200 ms. The old bound failed at 201 ms on a loaded machine.
- `typosquat-name` cites a study of package typosquatting (SpellBound, Taylor et al.) instead of the npm homepage. The `child-process` example says it is a lead, not proof.
- The README shows the demo output as text, and says that the Action's `@v0` moves to each 0.x release.
- Issue templates (bug, false positive, new technique) and a pull request template. CI also runs on macOS and Windows.

## 0.1.0 (2026-12-05)

First standalone release. The rules started as the Take-home check page on evolvetech.dev.

- Command line: `take-home-check <folder | .zip | .tar.gz | GitHub link>`, with `--json`, `--fail-on`, `--brief`, `--exclude` and `--list-rules`. Exit codes 0, 1 and 2. Run it with `npx github:anthony-firn/take-home-check#v0.1.0` or from a clone of the tag; the npm package is not published yet.
- GitHub links are downloaded as a single tarball into memory. Nothing is written to disk, and a token is sent only to `api.github.com`.
- Archives (.zip, .tar, .tar.gz) are read in memory. Unsafe entry names are reported and never read. Unpacked size, entry count and download size are capped.
- GitHub Action (`node24`): annotations, a job summary, no comments, fails on high findings by default.
- New rules: `disguised-asset`, `encoded-url`, `ip-address-endpoint`, `wallet-and-browser-data`, `git-hooks` and `archive-path-escape`. `whitespace-padding` also catches code after a long comment. `binary-file` also flags compiled Python, and `suspicious-host` covers JSON storage and blockchain explorer APIs. Every rule cites a primary source or is marked general hardening.
- Every rule has a malicious fixture and a benign twin. Trimmed Vite, Next.js, Hardhat and Express starter templates check for false positives.
- One shared reader (`src/collect.mjs`) serves the command line, the Action and the browser page.
- Fails closed: setup files are read first and regardless of the file cap, a setup file over the size limit is a high finding (`oversized-setup-file`), counting continues past every cap, and an incomplete scan exits with code 3 (the Action fails unless `allow-incomplete` is set).
- Paths are matched without case, as macOS and Windows open them. `.code-workspace` files are read like `.vscode`.
- `.git` folders in an archive or folder: config keys that run programs (`core.fsmonitor`, `core.sshCommand`, filters and more) and hooks other than the samples are flagged. `binding.gyp` counts as an install script.
- Every rule finishes within 200 ms on hostile 1.5 MB inputs; the test suite enforces it.
- Git folders outside `.git` are read like `.git`: a bare repository committed as ordinary files (HEAD, config, objects, refs), and the folder a `.git` or `commondir` file points to, whose `gitdir:` is resolved before it is checked. A link named `.git`, or any link inside a git folder (git follows it to config or hooks), is high and listed first.
- Zip names without the UTF-8 flag are decoded as code page 437, and an Info-ZIP Unicode name that differs only in how accented or CJK characters are encoded (code page 437 or 850, Shift-JIS) is accepted (the file is read under it). Empty git config values, which reset a setting, are not flagged, and keys people often set themselves say so.
