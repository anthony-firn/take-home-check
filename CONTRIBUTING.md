# Contributing

Thanks for helping developers check take-homes before they run them.

## Ground rules

- **No live malware, ever.** Fixtures are inert text: commands are `echo`, URLs use `example.invalid` or documentation addresses, and "payloads" are meaningless. Describe a real sample and link its public write-up instead of pasting it.
- **Ways past a rule go into the regression gate.** `test/attacks/<name>/` holds the shape with a harmless body (it prints `1` or runs `echo hi`; no host is contacted), and `test/attacks/expectations.json` names the rule that must catch it (`rule`) and the lowest severity that rule may give (`min`; another rule reaching it doesn't count), or the highest severity any rule may give a harmless control (`max`), and, where it matters, whether the scan must say it is incomplete (`incomplete`). `npm test` fails if a change rates a sample lower, a control higher, or gets `incomplete` wrong. A known miss gets the rating it has today, "(documented)" in its description, and a row in [docs/LIMITS.md](docs/LIMITS.md). When you change a rule, revert each of its fixes once and check that the gate fails.
- **Every rule needs a source and twins.** A new rule, or a new trigger for an existing one, needs:
  1. a public source (a security vendor report, an advisory or a write-up of a real repo), added to `SOURCES` in `src/rules.mjs` and cited in the rule's `docs`, or "general hardening" if there is no report yet;
  2. a folder `test/fixtures/rules/<rule-id>/bad/` that trips the rule, and `good/` with the closest harmless code, which must produce no findings at all;
  3. a row in the rule tables (README and docs/RULES.md): add an example to `scripts/readme-rules.mjs` and run `npm run readme-rules`.
- **No dependencies.** The package has none, and it should stay that way: people run it with `npx github:…` or straight from a clone on machines they are trying to protect. Installing it from git must run nothing: no `prepare` or other install scripts and no `binding.gyp` (a test checks).
- **Linear time.** Patterns run on hostile input. Avoid nested quantifiers, unbounded lazy gaps and rescanning the rest of a line in a loop; the test suite runs every rule on hostile inputs of 375 KB and 1.5 MB, and fails any rule that takes over 1 s of the process's CPU time on one file (4 s on macOS and Windows, whose CI runners are slower), or whose main thread's CPU time grows more than 10 times for 4 times the input and more than 3.2 times at each doubling through 750 KB (quadratic code grows 4 times at each). Add your rule's worst input to that test. Keep memory per byte of input small too: a reader that makes an object for each character of a hostile file slows down faster than its input once the garbage collector has millions of them to keep.

## Running the tests

```sh
npm test            # node --test, no install step
npm run readme-rules  # regenerate the rule tables (README, docs/RULES.md) after changing a rule
npm run demo-svg      # regenerate docs/demo.svg from real CLI output
```

The tests never execute fixture content: `npm test` names its test files explicitly, so the fixture `.js` files are never loaded.

## Releasing

The README, the web page and the demo run the latest release by its full commit SHA. The README names the release in one sentence ("The commands here run release v1.2.3, which is commit ..."), and the Action example keeps its `# v1.2.3` comment, which YAML allows; shell command lines carry no comment, because zsh and cmd.exe pass a trailing `# v1.2.3` to the command as words. A release commit can't hold its own SHA, so the pins move after the tag is pushed:

1. Commit the release (the version in `package.json`, the CHANGELOG heading, `npm run demo-svg`), then tag it and push the tag: `git tag v1.2.3 && git push origin v1.2.3`.
2. `node scripts/release-pin.mjs v1.2.3` points every pin, and the release sentence, at that tag and the commit it names. It refuses a tag whose `package.json` has another version, or one that is not in the history of `HEAD`.
3. Run `npm test`, then commit the pins and push.
4. `node scripts/release-pin.mjs --check` confirms that the tag here and on GitHub points at the pinned commit, and that no newer release tag is merged. CI runs it on every push and once a week, so a tag moved on GitHub is noticed without a push; `npm test` makes the same checks against the tags the clone has, and fails on any commit after a release whose pins were not moved. GitHub disables a public repository's scheduled workflows after 60 days without activity in the repository, and then the weekly check stops without a word: after a quiet spell, check on the Actions tab that the CI workflow is still enabled, or run `node scripts/release-pin.mjs --check` by hand.

## False positives

If take-home-check flags a normal project, open an issue with the smallest text that triggers it. The fix usually comes with a new `good/` twin, or an addition to the trimmed starter templates in `test/fixtures/starters`, so the false positive stays fixed.
