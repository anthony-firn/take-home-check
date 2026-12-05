# Changelog

## 0.1.0 (unreleased)

First standalone release. The rules started as the Take-home check page on evolvetech.dev.

- Command line: `npx take-home-check <folder | .zip | .tar.gz | GitHub link>`, with `--json`, `--fail-on`, `--brief`, `--exclude` and `--list-rules`. Exit codes 0, 1 and 2.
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
