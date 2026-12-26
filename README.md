# take-home-check

[![ci](https://github.com/anthony-firn/take-home-check/actions/workflows/ci.yml/badge.svg)](https://github.com/anthony-firn/take-home-check/actions/workflows/ci.yml)

**Check a recruiter's coding take-home for malware before you run it.** It reads the repo as text and flags the tricks fake-interview campaigns use: VS Code tasks that run when you open the folder, install scripts, "fonts" that are really JavaScript, payload URLs hidden in `.env`. It never runs anything.

```sh
npx github:anthony-firn/take-home-check#4608b97c2cc046ca58ddd5f453108bde718c31f7 ./the-take-home
```

Zero dependencies, no install scripts, reads files only. To read it first: clone it, check out that commit and run `node bin/take-home-check.mjs`.

The commands here run release v0.2.1, which is commit `4608b97c2cc046ca58ddd5f453108bde718c31f7`. They name the commit rather than the tag because anyone who got push access to this repository could move a tag to other code; a commit SHA always names the same code. The npm package is not published yet.

![take-home-check flagging a VS Code task that runs on folder open, a font file that is really obfuscated JavaScript, and a base64-hidden payload URL](docs/demo.svg)

<details>
<summary>The same output as text</summary>

<!-- demo:start -->
```console
$ npx github:anthony-firn/take-home-check#4608b97c2cc046ca58ddd5f453108bde718c31f7 ./crypto-dashboard
take-home-check 0.2.1  ./crypto-dashboard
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

**No finding does not mean safe.** take-home-check points at known tricks so you know where to read first. It cannot prove a repo is safe. Whatever the result, run a stranger's code only in a disposable VM or container with no saved logins, SSH keys, browser profile or wallet. See [what it can't do](#what-it-cant-do).

Since 2023, attackers linked to North Korea have posed as recruiters and sent developers "take-home assignments" that steal passwords, SSH keys and crypto wallets. Security teams call the campaign Contagious Interview or DeceptiveDevelopment. Nothing in the repo looks wrong at first glance. The malware starts when you run `npm install`, or as soon as you open the folder in VS Code and click Trust ([Microsoft](https://www.microsoft.com/en-us/security/blog/2026/03/11/contagious-interview-malware-delivered-through-fake-developer-job-interviews/), [Unit 42](https://unit42.paloaltonetworks.com/north-korean-threat-actors-lure-tech-job-seekers-as-fake-recruiters/), [ESET](https://www.welivesecurity.com/en/eset-research/deceptivedevelopment-targets-freelance-developers/)). take-home-check looks before you do either.

## How to run it

Clone the assignment with an up-to-date git and without `--recursive`: a plain clone runs nothing from the repo. Then check it before you open it in an editor or run `npm install`:

```sh
git clone https://github.com/<owner>/<assignment> the-take-home
npx github:anthony-firn/take-home-check#4608b97c2cc046ca58ddd5f453108bde718c31f7 ./the-take-home
```

It also checks a GitHub link in memory, or a `.zip`, `.tar` or `.tar.gz` without unpacking it:

```sh
npx github:anthony-firn/take-home-check#4608b97c2cc046ca58ddd5f453108bde718c31f7 https://github.com/<owner>/<assignment>
```

Without npx (Node 20 or later), clone this repository, check out the release commit and run it. The `&&` stops the line if the checkout fails, so it never runs other code:

```sh
git clone https://github.com/anthony-firn/take-home-check && git -C take-home-check checkout 4608b97c2cc046ca58ddd5f453108bde718c31f7 && node take-home-check/bin/take-home-check.mjs ./the-take-home
```

PowerShell 7 and cmd.exe run that line as it is. Windows PowerShell 5.1 has no `&&`; there, each `if ($LASTEXITCODE -eq 0)` runs the next command only if the one before it exited with 0 (`$?` would stop the line in PowerShell ISE, where git's progress messages on stderr count as errors):

```powershell
git clone https://github.com/anthony-firn/take-home-check ; if ($LASTEXITCODE -eq 0) { git -C take-home-check checkout 4608b97c2cc046ca58ddd5f453108bde718c31f7 ; if ($LASTEXITCODE -eq 0) { node take-home-check/bin/take-home-check.mjs ./the-take-home } }
```

The output is brief by default; `--explain` adds each rule's reasons and links. Exit code 1 means a high finding (`--fail-on medium`, `low` or `never` changes the level), 0 means none, 2 a usage or scan error, and 3 an **Incomplete** scan: nothing high was found, but some files or scripts were not fully read, and the report ends with the list. Other options: `--exclude <path>`, `--json`, `--list-rules`, `--allow-incomplete`; `--help` lists them all.

What each `--fail-on` level makes exit code 1 for (the table below gives each rule's usual severity; context can raise it, so an install script that downloads is high):

- `high`, the default: tricks that run code without asking or hide it, such as a VS Code task that runs when you open the folder, a download piped into a shell, obfuscated code, or a font file that is really code.
- `medium`: those, and code a take-home may have for honest reasons but that you should read before running it: install scripts, `eval`, starting other programs, decoding base64, and addresses on free app hosts, URL shorteners and paste sites, names that look like placeholders included.
- `low`: every finding, including notes such as Yarn's own committed release file and git settings.
- `never`: no finding. The exit code is then 0, 2 or 3.

## Why trust it

- **Nothing runs on install.** `package.json` has no dependencies and no install scripts, and a test keeps it that way. The only network call is the GitHub download you ask for.
- **It reads, never runs.** Nothing in the repo is imported, evaluated or executed, and links are not followed. Output is cleaned, so a file name can't clear your screen or fake a clean result.
- **It is tested both ways.** Every rule has a malicious fixture that must trigger it and a harmless twin that must not. The Vite, Next.js, Hardhat and Express starter templates give one finding between them, and [false positives on five big repos](docs/FALSE-POSITIVES.md) are measured.
- **How it was built.** Built with AI coding agents. Each release from 0.1.1 to 0.1.16, and 0.2.0, was attacked by a separate AI reviewer agent, seventeen rounds in all; every bypass it found is a committed test in [`test/attacks`](test/attacks). The [changelog](CHANGELOG.md) records each round, and the bypasses still open are in [docs/LIMITS.md](docs/LIMITS.md).

## What it checks

<!-- rules:start -->
| Rule | Severity | What it catches |
| --- | --- | --- |
| `package-manager-hook` | high | Package manager setting that runs a file from the repo |
| `agent-tool-command` | high | AI coding tool settings that run commands |
| `vscode-folder-open` | high | VS Code task that runs when you open the folder |
| `download-and-run` | high | Downloads something and runs it |
| `network-in-config` | high | Network calls in a config file |
| `config-import` | high | Config file loads a local file that downloads or starts programs |
| `download-write-run` | high | Downloads, saves a file and runs it |
| `obfuscated-js` | high | Obfuscated JavaScript |
| `whitespace-padding` | high | Code pushed off-screen |
| `hidden-unicode` | high | Hidden or direction-changing characters |
| `binary-file` | high | Executable or disguised binary committed |
| `disguised-asset` | high | Image or font file that is really text or code |
| `wallet-and-browser-data` | high | Reads crypto wallets or saved browser passwords |
| `git-hooks` | high | Git hooks and git settings that run commands |
| `archive-path-escape` | high | Archive entry that writes outside the folder |
| `oversized-setup-file` | high | Setup file too large to check |
| `committed-dependencies` | high | node_modules present (dependency code) |
| `lifecycle-script` | medium | Install-time script |
| `vscode-terminal-override` | medium | VS Code settings that change the terminal or shell |
| `devcontainer-command` | medium | Dev container commands |
| `eval-dynamic` | medium | Runs text as code |
| `base64-decode` | medium | Decodes hidden text |
| `child-process` | medium | Starts other programs |
| `suspicious-host` | medium | Code talks to a throwaway or hidden-storage host |
| `packed-line` | medium | Very long line or large encoded blob |
| `remote-dependency` | medium | Dependency from a URL, git repo or unusual registry |
| `typosquat-name` | medium | Dependency name close to a popular package |
| `svg-comment-payload` | medium | Large encoded comment inside an image file |
| `encoded-url` | medium | Web address hidden as base64 or hex |
| `ip-address-endpoint` | medium | Code contacts a bare public IP address |
| `symlink` | medium | Symbolic or hard link |
| `unparseable-json` | medium | Setup file that cannot be read as JSON |
| `git-settings` | low | Git settings that can change what you receive |
<!-- rules:end -->

What grep can't do: it follows `npm run` chains to the file that actually runs, whatever its name; it spots a `.woff2` that is really text; it decodes base64 "API keys" and reports the URL inside; and it lists every file it didn't read. A real-world example and source for each rule is in [docs/RULES.md](docs/RULES.md); `--list-rules` prints the list.

## Why both a VM and this check

A VM or container protects your machine, but it won't tell you the repo is hostile, and a dev container is not a full sandbox: its `initializeCommand` runs on your machine, outside the container. Use this to find what to read, then run the code only in a throwaway VM.

## What it can't do

- **It is a heuristic, not a sandbox or an antivirus.** It matches known tricks in the text of the files it reads. A new trick, or a known one written differently, can get past it: [known bypasses, each with a committed test](docs/LIMITS.md).
- **It doesn't install or inspect dependencies.** A malicious package that `package.json` names but the repo doesn't hold is invisible to it; use a dependency scanner for that.
- **It reads the commands only of tools it knows.** `package.json`, Makefiles, VS Code and JetBrains run settings, dev containers, git hooks, package manager settings and the settings of some AI coding tools are read for what they run; other task runners (`justfile`, `Taskfile.yml`, `deno.json`, `.envrc`, `Procfile`) are not. [Which files, and what in them](docs/LIMITS.md#files-other-tools-run-commands-from).
- **It is best at JavaScript and TypeScript.** Other languages get the general checks (downloads piped to a shell, hidden URLs, compiled files, hidden Unicode).
- **It reads, it doesn't execute.** Payloads downloaded later, or assembled at run time, only show up through their loaders (eval, child processes, encoded URLs and so on).
- **What it doesn't read, it lists.** Files over 1.5 MB, encrypted or nested archives and files past its limits make the scan Incomplete (exit 3).

## If you already ran it

Disconnect the machine. From another device, change your passwords and sign out of every session. Move any crypto funds to a new wallet. Replace your SSH keys, API tokens and cloud credentials. Reinstalling the system is the surest route. Report the recruiter to the platform where they contacted you, report the repo through [GitHub's abuse form](https://github.com/contact/report-abuse), and in the US file with the [FTC](https://reportfraud.ftc.gov/) and the [FBI's IC3](https://www.ic3.gov/).

## GitHub Action

The Action needs no token or permissions and posts no comments. It writes annotations and a job summary, and fails on a high finding or an Incomplete scan.

```yaml
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1; checkout runs no repo code
        with:
          persist-credentials: false
      - uses: anthony-firn/take-home-check@4608b97c2cc046ca58ddd5f453108bde718c31f7 # v0.2.1
        with:
          fail-on: high        # high (default), medium, low or never
```

Pin the Action by its full commit SHA, as above, not by a tag such as `v0`, which moves to each release. Dependabot updates a SHA pin and the version comment beside it.

Inputs: `fail-on`, `allow-incomplete`, `exclude`, `path`, `summary`. Outputs: `findings`, `high`, `report` (JSON).

## In the browser

[`web/`](web/) is a static page that runs the same rules in your browser; nothing is uploaded. A cloned folder is read like the command line reads it. A public GitHub link reads only a sample (setup, config and entry files, and what they run), and the result says **Sample only** and **Incomplete**, with how many files it read. A hosted copy is at [evolvetech.dev/play/take-home-check](https://www.evolvetech.dev/play/take-home-check/).

## Contributing and security

New techniques are the most useful contribution: a public source and two inert fixtures, one malicious and one harmless ([CONTRIBUTING.md](CONTRIBUTING.md)). Report a way past a rule privately ([SECURITY.md](SECURITY.md)).

## Sources

The rules follow techniques in these public reports (titles in [docs/RULES.md](docs/RULES.md)): [Microsoft Defender Experts](https://www.microsoft.com/en-us/security/blog/2026/03/11/contagious-interview-malware-delivered-through-fake-developer-job-interviews/) (Mar 2026), [NTT Security Japan](https://jp.security.ntt/insights_resources/tech_blog/stoatwaffle_malware_en/) (Mar 2026), [Trend Micro](https://www.trendmicro.com/en/research/26/d/void-dokkaebi-uses-fake-job-interview-lure-to-spread-malware-via-code-repositories.html) (Apr 2026), [Elastic Security Labs](https://www.elastic.co/security-labs/contagious-interview-malware-svg-steganography) (Jul 2026), [Security Alliance (SEAL)](https://radar.securityalliance.org/vs-code-tasks-abuse-by-contagious-interview-dprk/) (Jan 2026), [OpenSourceMalware](https://opensourcemalware.com/blog/dprk-contagious-interview-campaign-fake-font-uses-malicious-vs-code-fonts) (Jan 2026), [OpenSourceMalware](https://opensourcemalware.com/blog/lazarus-group-uses-git-hooks-to-hide-malware) (May 2026), [NVISO Labs](https://blog.nviso.eu/2025/11/13/contagious-interview-actors-now-utilize-json-storage-services-for-malware-delivery/) (Nov 2025), [Google Threat Intelligence Group](https://cloud.google.com/blog/topics/threat-intelligence/dprk-adopts-etherhiding) (Oct 2025), [Sekoia](https://www.sekoia.com/blog/clickfake-interview-campaign-by-lazarus) (Mar 2025), [ESET Research](https://www.welivesecurity.com/en/eset-research/deceptivedevelopment-targets-freelance-developers/) (Feb 2025), [Socket](https://socket.dev/blog/north-korea-contagious-interview-npm-attacks), [Socket](https://socket.dev/blog/north-korean-apt-lazarus-targets-developers-with-malicious-npm-package) (Jan 2025), [Unit 42](https://unit42.paloaltonetworks.com/two-campaigns-by-north-korea-bad-actors-target-job-hunters/) (Nov 2023), [Unit 42](https://unit42.paloaltonetworks.com/north-korean-threat-actors-lure-tech-job-seekers-as-fake-recruiters/) (Oct 2024), [ReversingLabs](https://www.reversinglabs.com/blog/fake-recruiter-coding-tests-target-devs-with-malicious-python-packages) (Sep 2024), [Check Point Research](https://research.checkpoint.com/2026/rce-and-api-token-exfiltration-through-claude-code-project-files-cve-2025-59536/) (Feb 2026).

## License

[Apache-2.0](LICENSE)
