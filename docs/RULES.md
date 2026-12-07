# What each rule catches

Each rule has a malicious test fixture that triggers it and a harmless twin that must not ([`test/fixtures/rules`](../test/fixtures/rules)). Severity can go up with context: `eval` inside a config file, for example, is high. Rules with no campaign report are marked "general hardening". `take-home-check --list-rules --json` prints each rule's full explanation and sources.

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

## Sources

- Microsoft Defender Experts: [Contagious Interview: malware delivered through fake developer job interviews](https://www.microsoft.com/en-us/security/blog/2026/03/11/contagious-interview-malware-delivered-through-fake-developer-job-interviews/) (Mar 2026)
- NTT Security Japan: [StoatWaffle, malware used by WaterPlum](https://jp.security.ntt/insights_resources/tech_blog/stoatwaffle_malware_en/) (Mar 2026)
- Trend Micro: [Void Dokkaebi uses fake job interview lure to spread malware via code repositories](https://www.trendmicro.com/en/research/26/d/void-dokkaebi-uses-fake-job-interview-lure-to-spread-malware-via-code-repositories.html) (Apr 2026)
- Elastic Security Labs: [New North Korean campaign uses fake coding interviews to steal developer credentials](https://www.elastic.co/security-labs/contagious-interview-malware-svg-steganography) (Jul 2026)
- Security Alliance (SEAL): [VS Code tasks abuse by Contagious Interview](https://radar.securityalliance.org/vs-code-tasks-abuse-by-contagious-interview-dprk/) (Jan 2026)
- OpenSourceMalware: [DPRK Contagious Interview "Fake Font" abuses VS Code tasks](https://opensourcemalware.com/blog/dprk-contagious-interview-campaign-fake-font-uses-malicious-vs-code-fonts) (Jan 2026)
- OpenSourceMalware: [Lazarus Group using git hooks to hide malware](https://opensourcemalware.com/blog/lazarus-group-uses-git-hooks-to-hide-malware) (May 2026)
- NVISO Labs: [Contagious Interview actors now utilize JSON storage services for malware delivery](https://blog.nviso.eu/2025/11/13/contagious-interview-actors-now-utilize-json-storage-services-for-malware-delivery/) (Nov 2025)
- Google Threat Intelligence Group: [DPRK adopts EtherHiding](https://cloud.google.com/blog/topics/threat-intelligence/dprk-adopts-etherhiding) (Oct 2025)
- Sekoia: [From Contagious to ClickFake Interview](https://www.sekoia.com/blog/clickfake-interview-campaign-by-lazarus) (Mar 2025)
- ESET Research: [DeceptiveDevelopment targets freelance developers](https://www.welivesecurity.com/en/eset-research/deceptivedevelopment-targets-freelance-developers/) (Feb 2025)
- Socket: [Inside the GitHub infrastructure powering North Korea's Contagious Interview npm attacks](https://socket.dev/blog/north-korea-contagious-interview-npm-attacks)
- Socket: [North Korean APT Lazarus targets developers with malicious npm package](https://socket.dev/blog/north-korean-apt-lazarus-targets-developers-with-malicious-npm-package) (Jan 2025)
- Palo Alto Networks Unit 42: [Hacking employers and seeking employment](https://unit42.paloaltonetworks.com/two-campaigns-by-north-korea-bad-actors-target-job-hunters/) (Nov 2023), [Contagious Interview: new variants of BeaverTail and InvisibleFerret](https://unit42.paloaltonetworks.com/north-korean-threat-actors-lure-tech-job-seekers-as-fake-recruiters/) (Oct 2024)
- ReversingLabs: [Fake recruiter coding tests target devs with malicious Python packages](https://www.reversinglabs.com/blog/fake-recruiter-coding-tests-target-devs-with-malicious-python-packages) (Sep 2024)
