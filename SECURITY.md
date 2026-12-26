# Security policy

take-home-check is a safety tool, so two kinds of bug count as security issues:

- **Missed detection.** A file that uses a technique the README says is caught, but that take-home-check does not flag (for example a `runOn: folderOpen` task hidden by an encoding or a parser difference).
- **Harm to the person running it.** Anything in a scanned repo, archive or GitHub response that makes take-home-check run code, write outside memory, reach a host other than `api.github.com` / `codeload.github.com`, leak a token, hang for a long time, or print terminal escape sequences or workflow commands.

New techniques that the rules have never claimed to cover are welcome as ordinary issues or pull requests (see [CONTRIBUTING.md](CONTRIBUTING.md)).

## Reporting

Please use GitHub's private vulnerability reporting: the **Security** tab of this repository, then **Report a vulnerability**. Include a minimal, inert reproduction: the file names and the smallest text that shows the problem. Never send live malware or working payloads; describe them and link the public report instead.

You should get a first answer within a week. Fixes ship in a patch release with a test fixture, and the CHANGELOG credits the reporter unless you ask otherwise.

## Supported versions

Only the latest release receives fixes.

## Scope notes

- take-home-check is a heuristic. "It did not flag X" is in scope only when X falls under a rule's stated purpose. The README's [What it can't do](README.md#what-it-cant-do) and [docs/LIMITS.md](docs/LIMITS.md) list what is out of scope by design and the known bypasses.
- Folder scans open each file without following a link at its last path component (`O_NOFOLLOW`). A parent folder swapped for a link between listing and reading would still be followed; that needs another program changing the folder while the scan runs, which is out of scope.
- The web page in `web/` reads GitHub through the browser. Its Content-Security-Policy allows only its own scripts and connections to `api.github.com` and `raw.githubusercontent.com`, and requires Trusted Types with no policy, so no string can become HTML or script; a bypass of that is in scope.
