# Changelog

## 0.1.15 (2026-12-07)

A fourteenth review found **one regression against 0.1.7 and 0.1.10**, in the line-by-line reading that 0.1.14 added.

- **W2, rated none with exit 0 (0.1.7 and 0.1.10: high).** A quoted heredoc body holds ``x '` `` and then `y'`, then `Here's how`; after the body come `a[1<<2]=x` and `node boot.dat`, which bash runs. The first reading takes `<<2` for a heredoc, as dash does; in the second, `Here's` opens a quote that takes the rest; and in the line-by-line reading, the `'` left alone on its line became a plain character, which let the `` ` `` out, and that took the rest of the script. So 0.1.14's "A quote can't blind the second reading" was not true.

Changes:

- **An opener left unpaired on a line can't blind the line-by-line reading.** In that reading, each `'`, `"`, `` ` ``, `$(`, `$((`, `${` and `$[` that has no partner on its own line is a plain character, and reading goes on after it as normal text; what opens and closes on one line keeps its meaning. Each line is checked at most 9 times over (past 8 unpaired openers on one line, every opener left on it is plain), so the check stays linear. Constructs that span lines are still read by the other two readings.
- That reading now reads what a line's `` ` … `` and `$( … )` hold, as the other readings do, charged to the same work budget.
- README: the syntax list says which openers that reading takes as plain characters.
- **Timing gate:** the bound on time per KB of input is now 4 ms plus 50 ms, not 2: the line-by-line reading now also reads a script whose lines leave a `$(` open, and one shape (32,000 `$(cat <<B` in a body) took 2.4 ms per KB on CI's slowest runner. 0.1.13's slow shapes took 7 to 23 ms per KB.
- **Regression gate:** W2 (S1: high), the same with `$(`, `${`, `$((` and `$[` in place of the `` ` `` (S2 to S5: high; 0.1.14 finds these too, so they guard the class), and a control with each opener unpaired in usage text, followed by commands that only read data files (K-openers: none). A unit test checks which openers the reading takes as plain characters.
- **Reverting each part:** dropping the line-by-line reading, or never taking an opener as a plain character, fails the gate (S1 to S5, T6, T7). Taking `` ` ``, `"`, or `$(`, `${`, `$((` and `$[` out of the openers, not counting `(` and `[` inside `$(` and `$[`, or dropping the rule for more than 8 openers on a line, fails the unit test; a `` ` `` alone does not fail the gate, because what it lets out is a word holding a `` ` ``, which that reading now nests. Not nesting in that reading fails no test: in every shape tried, the second reading also nests each `$( … )` and `` ` … `` (a word that holds one is read as a script, quoted or not).
- Against 0.1.14: across the five repos in the README's false-positive table and the six `node_modules` folders on our machine, 2,138 `package.json` files make the reader follow exactly the same files, for the same reasons, and none reaches a cap or a budget; none holds `<<`, so the line-by-line reading never applies to them. Full scans of the five repos give the same findings and list the same files as not read. The round-13 and round-14 reviews' realistic scripts (F1 to F16: a Dockerfile, a `.env`, usage text, SQL with quoted values, `node -` and `node -e` across lines, JSON written with a heredoc, a multi-line commit message with `It's`, Markdown with backticks and `Don't`) are rated as by 0.1.14: none, but for F10 and F11, a fixture with an 80-space gap that a script runs with `node`, high on every version since 0.1.7. The malicious fixtures still give 69 findings, 43 of them high. A fuzz of 92,000 random scripts found no crash and no file outside the repo; the slowest took 12 ms.

## 0.1.14 (2026-12-07)

A thirteenth review found **four more regressions against 0.1.7 or 0.1.10**, and pm2 work that still grew with the number of `package.json` files.

- **Four forms that bash or dash run, rated none with exit 0.** Each pairs a form the first reading misread with an apostrophe in usage text in an earlier heredoc body (`Here's how`). In the second reading, where bodies are read as commands, that apostrophe opened a quote that took the rest of the script:
  - `for ((i=0; i<<2; i++))` (V1), `time -p (( x = 1<<2 ))` (V2) and `if((x = 1<<2))` with no space (V3): `((` after `for`, after `time` and its options, or right after a word, was taken for the start of a heredoc (0.1.7 and 0.1.10: high);
  - a heredoc inside a body's `$( … )` whose own body holds a `)` and `it's` (V5): the `)` ended the `$( … )` early (0.1.10: high).
  - A fifth form of the class turned up while fixing these: `a[1<<2]=x` after the same usage text. Bash sets an array element and runs the next line; dash takes `<<2` for a heredoc (0.1.7 and 0.1.10: high; 0.1.13: none). The first reading still reads it as dash does; the new line-by-line reading finds the file bash runs (T6).
- **pm2 work still grew with K.** A walk of an app from a folder was charged a flat 128, whatever the app held, and each `package.json` could add 8 walks from folders of its own: 99 s at K = 100 on the reviewer's machine (21.9 s at K = 25 here), never Incomplete.

Changes, made for each class:

- **A quote can't blind the second reading.** (Corrected in 0.1.15: a quote it took as a plain character could let out a `` ` `` that then took the rest of the script, and what a line nested wasn't read in that reading.) A script that holds `<<` is read once more like the second reading, with each `'` or `"` that has no closing one on its own line taken as a plain character, so reading goes on from the next line as fresh commands. That reading follows each command's own words (what they nest is read by the other two readings), only adds files, and is charged to the work budget. The first reading keeps the shells' rules, where a quote may span lines.
- **The first reading:** `((` is arithmetic after `for` and after `time` and its options too, and right after one of those words with no space (`if((`); a body's `$( … )` that holds a `<<` is also read to the end of the body, as one that holds a `case` already was. The README now names exactly where `((` counts.
- **Every loop over what the input names is now charged to a budget or made linear:**
  - pm2: each app followed from each folder is charged 128 plus 8 for each character of its `cwd` (a folder that isn't in the repo is built a level at a time), and each name looked up for it (its `script`, each of its `node_args` and `interpreter_args`) 16 plus its length, from the scan's one pm2 budget;
  - in the second reading, a pm2 file looked up in every candidate folder is charged as every other lookup there is (its length times the number of folders);
  - what a pm2 walk finds, and files named alike but for case that a script names, are given once a scan, not again for each `package.json` that starts or names them (0.1.13: 2.8 s and 1.3 s for 1,000 `package.json` files);
  - a body's `$( … )` that holds a `case` or `<<` adds the rest of the body once, not once for each such `$( … )`;
  - `time`'s options are tracked with a flag, not by searching the command's words again for each one;
  - an import of a `node_modules` file is looked up in an index of its package built once, not by going through every file of the package for each import.
- Known misread, not fixed: a bare `{` inside `${ }` isn't counted, so `${x:-{}<<EOF}` is taken for the start of a heredoc. Neither dash nor bash runs that form.
- **Trade-off:** the line-by-line reading makes the round-11 review's shape (16 nested `sh -c "…"` with heredocs) with 20 KB of padding reach the work budget (Incomplete, exit 3, in 0.1 s); with 2 KB it is still read in full.
- README: the syntax list names exactly where `((` is arithmetic and describes the line-by-line reading; the caps list gives the pm2 charges; the 0.1.13 entry below corrects two claims.
- **Timing gate:** the review's `node_args` shape (one 1 MB app with 200,000 `node_args`, started by 1, 25, 50 and 100 `package.json` files from 8 folders each) must take under 3 s each and no longer at K = 100 than about K = 1; so must a pm2 file of 10,000 apps and 4,095 files named alike but for case, each named by 1 and 1,000 `package.json` files; 8,000 imports into one 8,000-file package must take under 3 s (0.1.13: 9 s), as must a body with 32,000 `$( … )` that each hold a `case` or a `<<`, and a pm2 app whose `cwd` is 500 KB; and across every shape in the gate, the reader must take under 2 ms per KB of input, plus 50 ms. 0.1.13 fails each of them.
- **Regression gate:** the review's V1, V2, V3 and V5 (T1, T2, T3, T5: high), `a[1<<2]=x` (T6: high, which only the line-by-line reading catches) and T6 with a data `cd ../tools` in the usage text (T7: high, from the folders that reading looks in), and a control with `Here's` in usage text followed by commands that only read a data file (K-apostrophe: none).
- **Reverting each part:** the line-by-line reading, or taking a quote open at a line's end as a plain character, fails the gate (T6, T7), and so does that reading looking only where it thinks it is (T7). Each first-reading fix (`((` after `for`, after `time -p`, `if((`, `<<` in a body's `$( … )`) fails the unit tests but not the gate, since the line-by-line reading also finds T1 to T5. Each charge and each once-a-scan or one-pass change fails the timing tests (pm2 lookups and `cwd`, a pm2 walk and files named alike but for case given once, the rest of a body read once, one index per package) or the unit tests (a pm2 file looked up in every candidate folder). The older fixes whose code changed fail the same tests as before; 0.1.13's de-duplication of the files one pm2 walk finds is gone, since a walk is now given once a scan.
- Against 0.1.13: across the five repos in the README's false-positive table and the six `node_modules` folders on our machine, 2,138 `package.json` files make the reader follow exactly the same files, for the same reasons, and none reaches a cap or a budget; none holds `<<`, so the new reading never applies to them. Full scans of the five repos give the same findings and list the same files as not read. The review's nine realistic heredoc scripts (F1 to F9: a Dockerfile, a `.env`, usage text, a config file, SQL with quoted values, `node -`, a fixed-width table, usage after `cd`, release notes with `$(date)`), several with apostrophes, are rated none, as by 0.1.13. The malicious fixtures still give 69 findings, 43 of them high. A fuzz of 150,000 random scripts built from heredocs, `$( )`, backticks, quotes, comments, `cd` and `sh -c` found no crash and no file outside the repo; the slowest took 7 ms.

## 0.1.13 (2026-12-07)

A twelfth review found **regressions in 0.1.12 against 0.1.7**, and a slowdown outside the work budget.

- **Seven forms that dash or bash run, rated high by 0.1.7 and none by 0.1.12 (exit 0).** Each combines a misreading in the shells' (first) reading with a data `cd ../tools` in an earlier heredoc body, which steered the second reading to the wrong folder:
  - `((` after `if`, `while` or `!` was taken for the start of a heredoc (`if (( x = 1<<2 ))`; B1, B2, B2b);
  - a `]`, or a `}` inside `$( … )`, closed a `${`, so `<<` inside it became a heredoc (B3, B3b);
  - a `)` in a `#` comment or in a `case` pattern ended a body's `$( … )` early (B4, B5).
- **pm2 files were outside the work budget** (since 0.1.8). Each `package.json` parsed a shared pm2 file again and followed every app from up to 8 folders, so K small `package.json` files that start one 1.4 MB pm2 file took K times as long: 4 s at K = 1 and 55 s at K = 80 on the reviewer's machine (0.4 s and 28 s here).

Changes, made for the class rather than each form:

- **Data can't steer the second reading away from a file.** (Corrected in 0.1.14: a data `cd` can't, but an apostrophe in a heredoc body, as in `Here's how`, still made that reading take the rest of the script for one quoted word.) For each `package.json`, the reader collects every folder its scripts name or reach: the package's folder, each folder a reading reaches, and each folder named after `cd`, `pushd` or `chdir`, or given to `-C`, `--chdir`, `--prefix`, `--cwd` or `--dir`, anywhere in the scripts, data included, resolved inside the repo from each such folder. The second reading looks each word up in all of them, not only in the folder it thinks it is in. That reading only adds files, so a misread first reading plus a data `cd` no longer hides one. More than 64 such folders (`maxCandidateFolders`) makes the scan Incomplete (exit 3) with a line naming the cap; the lookups are charged to the work budget.
- **The first reading fixes the three forms anyway:** `((` is arithmetic after `if`, `elif`, `while`, `until`, `then`, `do`, `else`, `!`, `time` and `{`, as well as at a command's start; `${ }` and `$[ ]` are tracked apart (a `}` closes only a `${`, a `]` only a `$[`), skipping `$( … )` and `[ ]` inside them; a `#` comment inside a body's `$( … )` runs to the end of its line; and a body's `$( … )` that holds a `case` is also read to the end of the body.
- **`$( … )` inside a quoted word runs:** `echo "$(node<boot.dat)"` (the review's B19, which no earlier version caught).
- **pm2 files cost the same however many `package.json` files start them.** (Corrected in 0.1.14: not when an app holds many `node_args`. Each walk was charged a flat 128 whatever the app held, so one 1 MB app with 200,000 `node_args`, started from 8 new folders by each of K `package.json` files, took 1 s at K = 1 and 99 s at K = 100, never Incomplete.) Each pm2 file is parsed once a scan, and its apps are followed once from each folder, out of one budget for the scan: 128 per app followed (`pm2AppWork`), out of 8 times the length of all its `package.json` and pm2 files plus 64 KB. Past it, the scan is Incomplete with a line naming the budget. The review's shape now takes about 50 ms at K = 1, 20, 40 and 80, and ends Incomplete: following its 70,000 apps from 8 folders is past the budget.
- **Trade-off:** in a script that holds `<<`, the second reading now also finds a file named in a folder where the shells wouldn't look for it. Four 0.1.12 controls checked where that reading looked (`<<'EOF'` with a line ending in `\`, `$((1<<2))`, `$( )` in a quoted body, `\$(` in a body): they are rated high now, so they moved to unit tests of the first reading, which still reads them right. None of the 2,138 `package.json` files below holds `<<`, so on them nothing changes.
- README: the syntax list describes the folders the second reading looks in, `((` after keywords, `#` and `case` in a body's `$( … )`, and `$( … )` in a quoted word; the caps list adds the candidate-folder cap and the pm2 budget.
- The 0.1.12 entry below corrects two claims that weren't true.
- **Timing gate:** the review's pm2 shape (K = 1, 20, 40, 80 `package.json` files that start one 1.4 MB pm2 file with 70,000 apps) must take under 3 s each and no longer at K = 80 than about K = 1. 0.1.12 fails it.
- **Regression gate:** the review's forms, all high (G1 to G5, G2b, G3b and G4b are its B1 to B5, B2b, B3b and B4b; G19 is B19), a script that names 65 folders (G6, Incomplete) and a control that names 12 folders but reads only data files there (K-folders: none), now 278 samples and 27 controls.
- **Reverting each part:** the candidate-folder rule fails the gate (G6) and the unit tests; the cap fails G6; `$( … )` in a quoted word fails G19. Each first-reading fix, each source of candidate folders (named, reached, resolved from each folder), the charge for lookups and each pm2 change fails the unit or timing tests but not the gate, because the other layer still catches the seven forms there: with either one reverted, G1 to G5 stay high. Of the 116 older fixes, 93 still fail the gate and 10 fail only the unit tests, as in 0.1.12. 12 that failed the gate in 0.1.12 (where a heredoc body ends, quoted bodies, `\$(`, `$((`, `${ }`, `$[ ]` and `((` in the first reading, the cmd.exe reading of comments) now fail only the unit tests, which check the first reading on its own, since the second reading also finds those samples' files. One fails no test: a body's `$( … )` read from the folder where its command starts, because the second reading now finds the same file from every folder.
- Against 0.1.12: across the five repos in the README's false-positive table and the six `node_modules` folders on our machine, 2,138 `package.json` files make the reader follow exactly the same files, for the same reasons, and none reaches a cap or a budget; the most work any of them takes is still 1.9 times the length of its scripts (median 1.0). None of them holds `<<` (nor do any of the 11,521 `package.json` files on our machine), so the candidate-folder rule never applies to them; with a harmless heredoc added to every script of the 46 that name a folder, it makes them follow no extra file. Full scans of the five repos give the same findings and list the same files as not read. The malicious fixtures still give 69 findings, 43 of them high. A fuzz of 265,000 random scripts built from heredocs, `$( )`, backticks, quotes, comments, `cd` and `sh -c` found no crash and no file outside the repo; the slowest took 4 ms.

## 0.1.12 (2026-12-07)

An eleventh review found two problems that 0.1.11's two readings brought in.

- **A hang.** Each script holding `<<` was read twice, and a `cd` into a folder that isn't in the repo gave a new folder each time, so nothing was read only once. Sixteen nested levels of `cd q && : <<A`, `A`, `sh -c "…"` doubled the work at every level: a 276 KB `package.json` took 40 s here and over 150 s on the reviewer's machine (0.1.7: under 0.1 s), and the page would have frozen the same way.
- **Regressions against 0.1.7.** The shells' reading skipped every heredoc body, so a `$( … )` in a body was seen only by the second reading, which reads body text as commands. Data in an earlier body steered that reading: a `cd ../tools` or `pushd` line, a delimiter named `cd`, or an apostrophe (`Here's how`) that opened a quote to the end of the script. Ten forms that dash and bash run, rated high on 0.1.7, were none with exit 0 on 0.1.11, eight of them new in 0.1.11.

Changes:

- **The reader reads a heredoc as the shells do.** Under an unquoted delimiter, what each `$( … )` and `` ` … ` `` in the body holds is read as a script from the folder where the heredoc's command starts (`cat <<A && cd ../tools`: from before the `cd`); `'` and `"` are plain characters there, and `\` keeps `$` and `` ` `` from meaning anything. A body under a quoted delimiter is data. `<<` inside `${ }`, `$[ ]` and bash's `(( ))` is not a heredoc (as in `$(( ))` before). The second reading, with every body read as commands, stays as an extra. (Corrected in 0.1.13: this entry said no form the shells run depended on that reading. That was wrong: forms the first reading misread, such as `((` after `if` or a `)` in a comment inside a body's `$( … )`, still did, and data could steer it.)
- Backticks in a command are read too: `` echo `node boot.dat` ``.
- **A work budget.** All the readings of one `package.json` together may read 8 times the length of its scripts plus 64 KB. Past that, the scan is Incomplete (exit 3) with a line that names the budget, in the command line and on the page. (Corrected in 0.1.13: this entry said that no script could then make the reader's work grow faster than its size. pm2 apps were outside the budget: K `package.json` files that start one large pm2 file took K times as long.) A folder the script makes up (`cd q` where there is no `q`) is now one folder however often the script reaches it, so the review's script is read in 0.1 s without reaching the budget; a data `cd` that sends the second reading to a new folder at every level reaches it.
- **No silent length limits on what the reader follows.** `require("./…")`, `path.join(__dirname, …)` and `__dirname + "/…"` took names of at most 200 characters, `path.join` at most 8 parts, and an import of a `node_modules` file at most 200 characters; a longer one wasn't followed, without notice. They now take any length. A `#!` line is read up to 256 bytes, as Linux reads it, not 64.
- README: the syntax list says how heredoc bodies and backticks are read; the work budget is listed among the caps that make a scan Incomplete; `path.join` has no part limit.
- **Timing gate in CI** (`test/timing.test.mjs`): the review's script and three other shapes that double a naive reader's work at each level, at 64 KB, 256 KB and 1.4 MB, must each finish in under 3 s with the payload found or the scan Incomplete, and grow no faster than their size. 0.1.11 fails it (6 s at 64 KB).
- **Regression gate:** the review's ten forms (D1, D3, D4, D5, D7, D10, D11, DM2, D12, D13), backticks in a body (D8) and in a command (D9), a 210-character `require()` path (D14; a long file name of its own can't be checked out on Windows, so the unit tests hold a 240-character name), a long `#!` line (D15), `$( )` before a `cd` on the same line (D17), `$[1<<2]` after data (D18) and a 9-part `path.join` (D19) as samples; a script past the work budget that must be Incomplete with exit 3 (D16); and two controls, a quoted body holding `$( )` and `\$(` in an unquoted one. Now 266 samples and 32 controls. Reverting each part of the 0.1.12 change fails the gate, except two that only the unit tests catch: one folder per name the script makes up (without it the review's script is Incomplete at the budget instead of read in full), and `node_modules` import names over 200 characters. With the new first reading, reverting 0.1.11's second reading is now caught only by D16: no sample depends on it any more.
- Against 0.1.11: across the five repos in the README's false-positive table and the six `node_modules` folders on our machine, 2,138 `package.json` files make the reader follow exactly the same files, for the same reasons, and none reaches a cap; the most work any of them takes is 1.9 times the length of its scripts (median 1.0), well inside the budget of 8. Full scans of the five repos give the same findings and list the same files as not read. The malicious fixtures still give 69 findings, 43 of them high. A fuzz of 325,000 random scripts built from heredocs, `$( )`, backticks, quotes, comments, `cd` and `sh -c` found no crash and no file outside the repo; the slowest took 10 ms.

## 0.1.11 (2026-12-07)

A tenth review found a **regression** in 0.1.10: a heredoc body that holds `$( … )` was read as commands on its own only two levels deep, sharing a cap of 2 with quoted words. With three heredocs nested in `$( … )` under unquoted delimiters, the innermost `$(node boot.dat)` was dropped without notice, though dash and bash run it (0.1.7 to 0.1.9: high; 0.1.10: none, exit 0). The same cap hid `cd ../tools && node boot.dat` after three `(( x = 1<<2 ))` lines (bash). The review also found that `echo ${x:-<<EOF}` made the reader see a heredoc the shells don't, so it skipped the lines after it.

Changes, made for the whole class rather than the one form:

- A script that holds `<<` is read twice: once with heredoc bodies as data, as the shells read them, and once with every body read as commands, as 0.1.9 read them, in case the shell doesn't take `<<` for a heredoc or runs the `$( … )` in a body. What either reading finds counts, so heredocs no longer nest reads, and a misread `<<` only adds files to follow.
- A comment's text is read once more as cmd.exe runs it, where `#` starts nothing, so comments don't nest reads either.
- **No cap on the reader passes silently.** Reaching one lists what wasn't read and makes the scan Incomplete (exit 3) with a line naming the cap:
  - a command nested in quoted words more than 16 deep (`sh -c "sh -c …"`; it was 2, and silent);
  - one pm2 file started from more than 8 folders (it was silent);
  - a file more than 3 steps from `package.json`, such as a pm2 file's app or a chain of `require()` calls of names Node doesn't know (it was silent), in the command line and on the page;
  - committed `node_modules` code more than 3 levels deep. The `node_modules` line also names its limits.
- An install hook's `npm run` chain is followed to its end (a script already on the chain ends it). It stopped after two steps, so `postinstall: npm run a`, with `curl … | sh` three steps down, was rated medium instead of high.
- **Trade-off:** a word after `node` in a heredoc body (`cat <<EOF`, `node x.dat`, `EOF`) is now followed, as on 0.1.7 to 0.1.9, because the reader can't always tell whether the shell takes `<<` for a heredoc. The K-heredoc control now holds heredocs as scripts use them (a `.env` and usage text written out, text piped into a script, a data file named with `cat`), all rated none.
- README: the syntax list says a script with `<<` is read both ways; the limit on `<<` in `$[ ]` or `(( ))` is gone; and "What it doesn't do" lists the reader's caps and says reaching one makes the scan Incomplete.
- **Regression gate:** 5 samples (H1 to H4, and H8: `sh -c` nested 3 deep, which the old cap of 2 dropped), 3 that must be Incomplete with exit 3 (H5 to H7, one per cap) and 2 controls (`<<'EOF'` with a line ending in `\`; `$((1<<2))`), now 248 samples and 30 controls. Reverting each part of the 0.1.11 change fails the gate (the two readings: H1 to H3, V6, V11; the caps and their reports: H5 to H8), except reading a comment's text as cmd.exe does rather than as sh does, which only the unit tests catch. The two 0.1.10 details whose misses the second reading now covers (a quoted delimiter, `$((1<<2))`) are held by the new controls.
- Against 0.1.10: across the five repos in the README's false-positive table and the six `node_modules` folders on our machine, 2,138 `package.json` files make the reader follow exactly the same files, for the same reasons, and none reaches a cap (none of them holds `<<`); full scans of the five repos give the same findings and list the same files as not read. The malicious fixtures still give 69 findings, 43 of them high.

## 0.1.10 (2026-12-07)

A ninth review found a **regression** in 0.1.9: its new rule that a line break ends a command also split a heredoc's body into commands. A `cd` or `pushd` line in the body then moved the reader to another folder, though the shell reads those lines as data, so the file the script really runs was read only by its first bytes, with exit 0 (0.1.7 and 0.1.8: high):

- `cd lib && cat >/dev/null <<EOF`, then `cd ../tools`, `EOF` and `node boot.dat` on lines of their own;
- the same with `<<'EOF'` and `pushd ../tools`, and with `<<-EOF` and a tab-indented body and delimiter.

Changes:

- After `<<` or `<<-`, the lines that follow the next line break are data, up to the line that is the delimiter (its quotes removed; `<<-` strips leading tabs first). Several heredocs on one line are read in order. Under an unquoted delimiter, a body line ending in `\` joins the next, as the shells read it. A delimiter followed by a carriage return is ended only by a line with the same carriage return, as in the shells. With no delimiter line, the body runs to the end of the script. `<<<` here-strings and a `<<` inside `$(( ))` are not heredocs.
- A body under an unquoted delimiter that holds `$( … )` is also read as commands on its own, since the shell runs what `$( )` holds there (0.1.7 to 0.1.9 followed `$(node boot.dat)` in a body); so is a body with no delimiter line, in case the shell didn't take `<<` for a heredoc.
- `#` at the start of a word starts a comment that runs to the end of the line, as in sh (`a#b` is one word), so `cd tools # ; cd ../lib` stays in `tools`. cmd.exe, npm's shell on Windows, runs that text, so it is also read as commands on its own, from the same folder: `cd lib && echo # && node boot.dat` still finds `lib/boot.dat`.
- README: "What it doesn't do" adds heredocs and `#` comments to the syntax the script reader understands, and names what stays a limit: a heredoc fed to `node` (`node <<EOF`), a `cd` inside `$( … )` or a `( … )` subshell, and `<<` in bash's `$[ ]` or `(( ))` arithmetic.
- **Regression gate:** 11 samples (V1 to V11) and 2 controls (`node x.dat` in a heredoc body that the shell never runs, and `$(node z.dat)` under a quoted delimiter; a `#` comment holding `cd`), now 240 samples and 28 controls. Reverting any one of the eleven parts of the 0.1.10 change fails the gate, and so does reverting 0.1.9's line-break rule (U4, V4, V9).
- Against 0.1.9: across the five repos in the README's false-positive table and the six `node_modules` folders on our machine, 2,138 `package.json` files make the reader follow exactly the same files, for the same reasons. The rules' checks are unchanged, and the malicious fixtures still give 69 findings, 43 of them high.

## 0.1.9 (2026-12-07)

An eighth review found three forms inside the README's list of understood shell syntax that left the file a script runs unread, with exit 0 (0.1.7 missed them too), and one limit stated wider than the code:

- `cd 2>/dev/null tools && node boot.dat`, `pushd >/dev/null tools && …` and `pushd 2>/dev/null -n tools && popd && …`: the redirect was read as the folder, so the rest of the script was skipped.
- `2>/dev/null cd tools && node boot.dat`: only `NAME=value` was skipped before the command, so the `cd` wasn't seen.
- `env -i 2>/dev/null -C tools node boot.dat`: the `env` options stopped at the redirect.
- README and the 0.1.8 changelog: an app in a pm2 `.json` file was said to be followed only "when JSON can read it". The reader also accepts comments and trailing commas, so such a file's apps are followed too; the limit is now stated that way (unquoted keys or single quotes are not read).

Changes:

- Each redirect and its word are set aside before the command word, the `cd`, `pushd` and `popd` arguments and the `env` options are read, wherever they stand; files fed on stdin are taken from them as before.
- A line break between commands ends a command, as `;` does (`"cd tools\nnode boot.dat"`). A backslash before the line break still continues the line.
- README: "What it doesn't do" adds line breaks to the syntax the script reader understands, and How it works says a redirect next to `cd`, `pushd` or `env` is read.
- **Regression gate:** 6 samples (U1, U1b, U1c, U2, U3, U4) and 1 control (redirects next to `cd` and `env` with data files read, written or named, and a text file `node` runs), now 229 samples and 26 controls. Reverting each of the two 0.1.9 fixes fails the gate (U1 to U3 and U4).
- Against 0.1.8: across the five repos in the README's false-positive table and the six `node_modules` folders on our machine, 2,138 `package.json` files make the reader follow exactly the same files, for the same reasons. The rules' checks are unchanged, and the malicious fixtures still give 69 findings, 43 of them high.

## 0.1.8 (2026-12-06)

A seventh review found six ways a `package.json` script can run a file that 0.1.7 read only by its first bytes, or as data, with exit 0. Two of them are regressions from 0.1.6, two made README claims false, and one sentence in "What it doesn't do" was false on its own:

- `node 2>&1 server.dat`, `node 2>&1 < server.dat`, `cat server.dat 2>&1 | node` and `node >&2 ./server.dat`: the `&` of `>&` ended the command.
- `node <> server.dat` (**regression**; 0.1.6: high): the file was taken as written to.
- `pm2 start pm2.json` and `pm2 start ecosystem.json`, whose apps run `./server.dat`.
- `cd -P tools && node boot.dat`, `cd -- tools && …` and `env -iC tools node boot.dat`: an option before the folder.
- `node Server.dat` for a file named `server.dat` (macOS and Windows ignore case), and `node lib\boot.dat` (cmd.exe, npm's shell on Windows).
- `npx node@20 server.dat` and `cat < server.dat | node`.
- `cd tools && popd; node boot.dat` (**regression**; 0.1.6: high): `popd` on an empty stack lost the folder.
- README: the `Procfile` and `Makefile` forms in "What it doesn't do" were said to be "read if text"; the file they run is read only by its first bytes.

Changes:

- `>&2`, `<&0`, `>&-` and `2>&1` copy or close a descriptor and are one redirect, not the `&` operator. `<>` feeds the file on stdin. `&>`, `>&file` and `>|` write to the file.
- `cd` skips `-P`, `-L`, `-e`, `-@` and `--`, and a folder that isn't in the repo (one the script makes first: `mkdir -p dist && cd dist && node ../server.dat`) is taken as an empty one, so `..` from it still finds files; before, every later command in the script was skipped. Past the repo's root nothing is followed, as before; `pushd -n` and `popd -n` change only the stack; `pushd` alone swaps; `popd` on an empty stack stays where it is, as bash does. `env` reads `-C` inside combined options (`-iC tools`, `-iCtools`), and skips the values of `-u`, `-a` and `-P`.
- A script word that names no file exactly is looked up without regard to case (and Unicode normalization), as macOS and Windows open files; only files that exist come out, and a name matching several such files counts for each. Outside single quotes a backslash before an ordinary character is kept, and tried both as sh reads it (an escape) and as cmd.exe does (a folder separator).
- A runner's name counts with a version or in another case (`node@20`, `tsx@4`, `Node`, `node.exe`). A file fed by `<` to the command before a pipe into `node` (`cat < x | node`) is run like `cat x | node`.
- pm2 runs a file whose name holds `.json` as JavaScript (it evaluates it in parentheses), so `pm2 start x.json` (also `restart`, `reload`, `startOrRestart` and the like, `pm2-runtime` and `pm2-dev`) reads that file as a script. When it is JSON (comments and trailing commas allowed), each app's `script` (from its `cwd`) and the files in its `node_args` are run by Node unless the app's `interpreter` or the script's name says otherwise. pm2 config files written as JavaScript (`ecosystem.config.js`) or YAML are read but never run to find their apps; that, forever's JSON files and the other limits are listed in "What it doesn't do".
- The web page now fetches script targets in up to three rounds within its 15-file budget, so it also reads the files a pm2 file or a fetched target names.
- README: "What it doesn't do" corrects the Procfile and Makefile sentence, adds the forms above that still aren't followed, and says which shell syntax the script reader understands: plain words, quotes and backslashes, `NAME=value`, `&&`, `||`, `;`, `&`, `|`, `|&`, redirects including descriptor copies, `cd`, `pushd`, `popd`, `env -C` and pm2's JSON files. Any other shell syntax may hide a file.
- **Regression gate:** 28 samples (Y1 to Y9b: each form above, plus `&>`, `>|`, `Node`, `node.exe`, a pm2 app's `node_args`, `pm2 startOrRestart`, `pushd -n` and `pushd` alone, a folder the script makes, and the documented Y3d, `pm2 start ecosystem.config.cjs`) and 3 controls (descriptor copies next to files that a `node` with a file of its own reads or writes, names that match no file even without regard to case, and a plain `pm2.json` with Python apps), now 223 samples and 25 controls. Reverting each fix from 0.1.4 to 0.1.8 one at a time, 82 reverts in all, fails the gate 74 times, including 24 of the 25 reverts of what 0.1.8 adds; the other 8 each fail a unit test (the 0.1.5 script-path forms, the 0.1.4 forms for a path starting with `.` and for `./bin/www`, skipping `NODE_ENV=x` before a command, pm2 running `.py` files with Python, and names that differ only in Unicode normalization).
- Against 0.1.7 on the five repos in the README's false-positive table: no finding and no read count changes. Across those repos and the six `node_modules` folders on our machine, 2,138 `package.json` files make the reader follow exactly the same files, for the same reasons, as in 0.1.7. The rules' checks themselves are unchanged. The malicious fixtures still give 69 findings, 43 of them high. A 1.5 MB hostile script (backslashes, names in the wrong case, descriptor copies, `env` options, a pm2 file with 20,000 apps) takes at most about a quarter of a second in `runTargets`.

## 0.1.7 (2026-12-06)

A sixth review found seven ways a `package.json` script can run a file that 0.1.6 read only by its first bytes, or as data, with exit 0. None was in "What it doesn't do", and one made a README claim false:

- README: "any word after the command that names a file in the repo counts". A word over 200 characters didn't (`node <a 213-character path>`).
- Not followed and not documented: `pushd tools && node boot.dat`, `env -C tools node boot.dat`, `node<server.dat` and `node <server.dat`, `cat server.dat | node`, `pm2 start ./server.dat` and `forever start server.dat`.

While fixing these we found that 0.1.6 also took a file redirected into or out of a `node` that runs a file of its own (`node render.js < data/input`, `node render.js > logs/out`) for a file Node runs, and rated its text as JavaScript. That false positive is now a control.

Changes:

- Script words are looked up in the repo's file list one folder at a time, so a word of any length counts, a lookup costs the same however deep the folder is, and only files that exist come out. A 1.5 MB hostile script takes under half a second.
- `pushd X` moves like `cd X` and `popd` moves back; `env -C X` (`--chdir`) sets the folder for its command.
- `<` and `>` end a word. A file fed to `node`, `sh` or `bash` on stdin (`node < x`, `cat x | node`) is read as what that command runs when it has no file of its own, and as data otherwise. A file after `>` is written, not read, so it isn't followed.
- `pm2 start`, `pm2-runtime`, `pm2-dev` and `forever` run a file with Node unless its name says another interpreter (`.py`, `.rb`, `.sh` and so on).
- When one script runs a file and another only names it, the file is read as code whichever comes first.
- README: "What it doesn't do" adds the stdin, pipe and process-manager forms that still aren't followed (a flag with a value before `<`, process substitution, a pipe through another command, `supervisor`, a `Procfile`, a `Makefile` target). Such a file is read if it is text, but rated by its name.
- **Regression gate:** 11 samples (W1, W2, W2b, W3, W4, W6, W7, W10, W12, W16, W17) and 1 control (files redirected into or out of a `node` that has a file of its own, piped into one, or named by `pm2 logs`, and a Python file that `pm2 start` runs), now 195 samples and 22 controls. Reverting each fix from 0.1.4 to 0.1.7 one at a time, 57 reverts in all, fails the gate 50 times, including 11 of the 12 reverts of what 0.1.7 adds; the other 7 each fail a unit test (the 0.1.5 script-path forms, the 0.1.4 forms for a path starting with `.` and for `./bin/www`, skipping `NODE_ENV=x` before a command, and pm2 running `.py` files with Python).
- Against 0.1.6 on the five repos in the README's false-positive table: no finding and no read count changes. Across those repos and the six `node_modules` folders on our machine, 2,138 `package.json` files make the reader follow exactly the same files, for the same reasons, as in 0.1.6. The rules' checks themselves are unchanged. The malicious fixtures still give 69 findings, 43 of them high.

## 0.1.6 (2026-12-06)

A fifth adversarial review found code rated low because a `//` after a gap was taken for a comment when it wasn't one, files a `package.json` script runs left unread with a clean exit, and a char-code claim wider than what is found. These claims in the 0.1.5 notes and README were false:

- README: in `.jsx` and `.tsx` files "nothing in this check is rated lower except padding before `//` comment text". In `const scale = /x<gap>// 1 || Function` the regular expression ends at the first `/`, so `/ 1 || Function` is code, and it was rated low in any file (0.1.0 said high). This has been wrong since 0.1.1.
- README: a file that a `package.json` script runs with `node` is read "in quotes or not and after flags such as `--env-file=.env`". Not after a flag whose value follows a space and isn't one of the few the reader knew (`--watch-path ./lib`, `--title "my app"`, `--unhandled-rejections strict`), not after more than 8 flags, not a quoted name with a space, and not a name with `~`, `,`, `=` or a non-ASCII letter. Each of those was read only by its first bytes, with exit 0.
- README: text "built from eight or more character codes" is a finding. Only eight or more numbers in one `String.fromCharCode` call on one line were found; codes on the lines after `fromCharCode(` (how prettier wraps a long call) and `String["fromCharCode"]` weren't, nor were codes split over calls, spread from a variable, mapped one at a time or written as sums.
- "155 samples and 17 controls": there were 18 controls.

Changes:

- `whitespace-padding`: padding before `//` is rated lower only if every reading of the line has that `//` start a comment; after a regular expression such as `/x<gap>//` it is rated high again. In `.jsx` and `.tsx` files padding before a `//` after code is never rated lower. A JSX element after `...` (`{...<pre>`) also counts.
- The reader splits each `package.json` script into words, quotes respected, and splits on `&&`, `||`, `;`, `|` and `&`. Any word that names a file in the repo, from the package folder or from the folder an earlier `cd X` in the same script moved to, is followed: read in full and rated as JavaScript after `node`, `tsx`, `bun` and other runners; read as a shell script after `sh` or `bash`; read in full if it is text, and rated as what it is, after any other command (`docker build -f Dockerfile`). Only files Node or a shell runs are listed when they can't be read. This covers Q1–Q9, `cd tools && node boot.dat` (P11) and `sh scripts/setup` (P12, now high for the `curl | sh` inside).
- `require(require("path").join(__dirname, …))` is followed like `path.join`.
- `base64-decode` finds eight or more numbers in one `String.fromCharCode` or `fromCodePoint` call also when the call spans lines and through `String["fromCharCode"]`. The README now says exactly what is and isn't found.
- **Regression gate:** 29 samples from the fifth review (Z1–Z3, Q1–Q11, R1–R4, CH1–CH9 for the review's C1–C9, J7, J8) and 3 controls (an aligned comment after a closed regular expression; images, a binary, a Dockerfile, a folder and a usage text that other commands in scripts name; a shell script that `sh` runs, with an aligned `#` comment) are added, now 184 samples and 21 controls. Reverting each fix from 0.1.4 to 0.1.6 one at a time, 45 reverts in all, fails the gate 39 times, including all 13 reverts of what 0.1.6 adds to find things. Four more fail a unit test: the 0.1.5 script-path forms (`--flag=value`, quotes, `+`), which the word split now also finds, and skipping `NODE_ENV=x` before a command. The last two, the 0.1.4 forms for a script path starting with `.` and for `./bin/www`, now change nothing when reverted: the word split finds those files by itself.
- README: "What it doesn't do" lists the `require()` paths built by concatenation (R1, R3, R4), the char-code and other encodings that aren't found (CH1, CH2, CH4, CH5, byte arrays, hex escapes) and fragments followed by an apostrophe (J8); P11 and P12 are no longer listed.
- Against 0.1.5 on the five repos in the README's false-positive table: no finding and no read count changes (vscode's aligned comments are all in `.ts` files). On 48,671 third-party files from six `node_modules` folders on our machine: no change. Across those repos and the 2,136 `package.json` files in the `node_modules` folders, splitting scripts into words finds 21 more named files, all of them already read under their own names. The malicious fixtures still give 69 findings, 43 of them high.

## 0.1.5 (2026-12-06)

A fourth adversarial review found that the JSX test added in 0.1.4 could be dodged, so a fake JSDoc block in a Next.js page was rated low again, and that some ordinary ways of naming a file in `package.json` or `require()` still left it unread with a clean exit. These claims in the 0.1.4 notes and README were false:

- "A `.js`, `.mjs` or `.cjs` file with JSX closing or self-closing tags is read as JSX." Only an element opening after `=`, `(`, `return` and similar counted; after `export default`, `~` or `+` it didn't, and the file was read as plain JavaScript (rated low, where 0.1.0 said high).
- README: "Files named by `package.json` scripts … are read", and `require()` "through `path.join(__dirname, …)`". Not a quoted path (`node "./server.dat"`), not a path after a flag with a value (`node --env-file=.env .github/scripts/dev.js`, which brought back a 0.1.3 hole with exit 0), and not `path.join` with more than one part after `__dirname`.
- "On 35,581 third-party files from `node_modules` folders, 5 mediums are new." That count is for our corpus only. On the reviewer's 22,150 files 0.1.4 added 11, four of them in shiki grammar files where `Function(Abstract)?` inside a regular expression string looked like a call. 0.1.5 no longer matches that.

The regression gate also had a blind spot: it checked each sample's top severity, so another rule could meet a minimum meant for `whitespace-padding`. Bringing back the 0.1.3 exception the review asked to drop still passed.

Changes:

- `whitespace-padding`: a JSX element in a `.js` file also counts when it opens after `default` or after `+`, `-`, `*`, `%`, `~` or `^`. The README now says exactly which elements count.
- The reader follows a script path in quotes, after flags with a value (`--env-file=.env`) and with a `+` in its name; `path.join` and `path.resolve` from `__dirname` with up to 8 string parts; and `__dirname + "/x"` and `` `${__dirname}/x` ``.
- `eval-dynamic` also finds `Function` right after a comment (`/**/Function(…)`) and `Function (…)(…)` with a space when the argument holds a call. It no longer matches `Function(Abstract)?` inside a regular expression string.
- `base64-decode` ("Decodes hidden text") also finds text built from eight or more character codes (`String.fromCharCode(99, 111, …)`, also with `.apply`, `.call` or a spread array, and `fromCodePoint`). Before adding it, the pattern matched none of 99,345 JavaScript and TypeScript files in the five repos and six `node_modules` folders.
- **Regression gate:** each sample now names the rule that must catch it, and its minimum is that rule's severity; controls keep a maximum over all rules, and samples that must make the scan Incomplete (exit 3) say so. Minimums that sat below what 0.1.4 already gave are raised (C5, N11, N11b). 39 samples from the fourth review (J1–J5, L1–L16, P1–P12, P15, P16, X1–X4) and 8 controls (tags in strings, comparisons, `--env-file=.env.local`, `path.join` outside `require()`, methods named `Function`, a grammar's regular expression string, short char-code strings, and babel's `<>` in a regular expression) are added, now 155 samples and 18 controls (0.1.5 first said 17). Reverting each fix from 0.1.4 and 0.1.5 one at a time, 31 reverts in all and bringing back the dropped 0.1.3 exception among them, fails the gate 30 times; the 31st, no longer following `./bin/www`, changes nothing in a folder scan (a file with a `#!… node` line is read anyway) and fails a unit test instead.
- README: "What it doesn't do" lists the spellings of `Function` and `eval` that `eval-dynamic` doesn't find, and the ways of loading a file that aren't followed (`cd tools && node x`, `npm --prefix .github start`, a shell script without a `.sh` name, paths built from variables).
- Against 0.1.4 on the five repos in the README's false-positive table: no finding changes. On 48,671 third-party files from six `node_modules` folders on our machine, the only change is 4 fewer `eval-dynamic` mediums, in shiki grammar files. The malicious fixtures still give 69 findings, 43 of them high.

## 0.1.4 (2026-12-05)

A third adversarial review found that three of the exceptions added in 0.1.3 let hidden code through, two of them rated low where 0.1.0 said high, and that some files Node runs still gave no finding and a clean exit. These claims in the 0.1.3 notes and README were false:

- "Comment text after a gap may contain brackets and words like `require` when every reading has the `//` start a real comment." All the readings can be wrong at once: an earlier `a / 2` misleads one, a regular expression after `void` or `)` the other. `void /x<gap>// console.log(1)` was rated low, and the code after `//` runs.
- "In `.jsx` and `.tsx` files nothing is rated lower." A `*` line still counted as comment text there, so a fake JSDoc block in JSX text was rated low. The same worked through a template substitution in any file.
- "The reader follows what Node runs whatever the file is called." Not for a `.js` file under `.github/`, `.vscode/` or `.devcontainer/`, or `.env.js`, when a script runs it or code requires it; not for a file whose first byte is a form feed or vertical tab; and not for ``require(`…`)`` in backticks.
- README: "Anything it did not read is listed." A file Node runs that was over 1.5 MB, or whose first bytes looked binary, was left unread without a word, and the exit code was 0.
- README: a long comment after a misread regular expression is "rated medium". With a `/*` in a string first on the line it gave no finding.

Changes:

- `whitespace-padding`:
  - The relaxed check of a `//` comment after a gap applies only when nothing before the gap is a `/`, `\` or backtick.
  - The reader follows `${ }` substitutions in templates as code, also across lines.
  - A `.js`, `.mjs` or `.cjs` file with JSX closing or self-closing tags is read as JSX, and in JSX nothing is rated lower, `*` lines included.
  - A long comment that seems to start inside a string is medium wherever it is on the line (0.1.3 passed over some of them). This adds one medium in next.js (below).
- The reader:
  - reads a `.js` file in a dot-folder, and `.env.js`, as a script when a script runs it or code requires it;
  - follows ``require(`./x`)`` without `${}`, `require(path.join(__dirname, "x"))`, `-r`, `--require` and `--import` (also in `NODE_OPTIONS`), and a script that starts with a path (`"start": "./bin/www"`);
  - accepts a form feed or vertical tab in a file's first bytes as text;
  - lists a file Node runs that it can't read (over 1.5 MB, not text, or past the text budget), so the scan is Incomplete (exit 3);
  - ignores a `package.json` under `.github/`: it belongs to a GitHub Action, which runs on GitHub's machines.
- `eval-dynamic` (medium) also finds `Function(x)` without `new`, `[].constructor.constructor(…)`, and `runInThisContext`, `runInNewContext` and `compileFunction` called without `vm.`.
- The page's GitHub mode fetches the same run targets, including `./bin/www`.
- **Regression gate:** every attack sample from the three reviews, 116 of them, and 10 harmless controls are committed under `test/attacks`, with the lowest top severity each may get (or the highest, for controls). The test fails if any is rated lower, or a control higher. Reverting the first fix above makes it fail on three samples.
- README: "What it doesn't do" opens with "No finding does not mean safe", and lists the ways of loading a file that are still not followed.
- Against 0.1.3 on the five repos in the README's false-positive table: express is unchanged, and react, vite, vscode and next.js gain 19 mediums between them, each listed under the table (13 real calls that run text as code, a type declaration, a `.github` script that `npm run perf:css` runs, and one compiled glob string). No highs or lows change. On 35,581 third-party files from `node_modules` folders, 5 mediums are new (protobufjs code generation running `Function(source)()`) and nothing else changes. The malicious fixtures still give 69 findings, 43 of them high.

## 0.1.3 (2026-12-05)

A second adversarial review of 0.1.2 found hidden code that 0.1.2 rated lower than 0.1.0 did, and code that no version read. Two claims in the 0.1.2 notes were false:

- "A small reader decides this: it follows strings, comments and regular expressions, so a `/*` inside `"src/**/*.js"` opens nothing" was true for that string only. The reader could still see a `/*` that JavaScript doesn't: in a regular expression after `typeof`, in a template substitution, in JSX text. Then a code line starting with `*` (` * 1<gap>&& Function`) counted as comment text and was rated low. With Windows line ends it happened more often.
- "A long comment is rated medium only when it starts inside a string or a regular expression" was not true. Each line was read on its own, so the comment counted as starting inside a string after the end of a multi-line template or a string continued with `\`, and after an apostrophe in a block comment closed earlier on the line. A regular expression closing right before the comment (`/^\d+$//* … */`) and a `/*` inside a string earlier on the line (`"/*"; /* … */ code`) also gave medium.

Changes:

- `whitespace-padding`:
  - The reader keeps its state from line to line (templates, strings continued with `\`, block comments). A long comment is rated medium only when the line read on its own and the line read on from the previous one agree that it starts inside a string. Every `/*` on the line is looked at, so one in a string no longer hides a real one after it. A `/` right before the comment no longer makes it text by itself: the reader has to place it inside a string.
  - A line starting with `*` is comment text only inside a JSDoc-style block: opened by a line starting with `/*`, with every line since starting with `*`, read both with an unclear `/` taken as division and taken as a regular expression.
  - A tab counts as 4 columns, so 30 tabs are a gap. 150 columns of whitespace before the first character are a gap too (a line that looks empty). In vscode this adds 9 lows: `//` comments aligned 16 to 19 tabs to the right of code, rated like comments aligned with spaces.
  - Comment text after a gap may contain brackets and words like `require` when every reading has the `//` start a real comment (`// require a URI to run the detection for`).
  - In `.jsx` and `.tsx` files nothing is rated lower, since JSX text misleads the reader.
- The reader follows what Node runs whatever the file is called. A file with a `#!… node` line, a file that a `package.json` script runs with `node` (`node server`), `main` or `bin` with any extension or none (`"main": "lib/index"`), and a file loaded with `require()` under a name Node doesn't know (`require("../lib/fonts.dat")`, `require("./notes.txt")`) are read as scripts. 0.1.2 read none of them.
- `disguised-asset`: a file loaded with `require()` under a name Node doesn't know is a high finding of its own, since Node runs it as JavaScript. Not when the `require()` is in a `.jsx` or `.tsx` file: a bundler compiles those, and its loaders decide what the file is (Next.js tests load `.data` files this way).
- The page's GitHub mode fetches the same files (it can't see `#!` lines, since it doesn't download files it won't read).
- The summary counts files checked only by their first bytes (images, fonts, binaries): `Read 12 of 12 files (2 only by their first bytes; nothing was run).` The same count is in the Action summary and on the page for a folder.
- CI: jobs time out after 15 minutes (5 for the self-check), and Dependabot keeps the pinned actions current.
- The README's "What it doesn't do" lists the shapes still rated lower: a long comment inside a template substitution, or after a regular expression containing a quote placed after `return`, `typeof`, `)` or at the start of a line; padding broken up by other characters; `.exec(` through a loop variable or a parameter; and `.vue`, `.svelte` and `.astro` files, whose scripts are not read as scripts.
- Tests cover the samples from the review, including the ones still rated lower. The malicious fixtures give exactly the findings they gave in 0.1.0 (69, 43 of them high).
- On the five repos in the README's false-positive table, the only change is those 9 new lows in vscode. On 35,581 third-party JavaScript and TypeScript files from `node_modules` folders, every rule gives the same findings as in 0.1.2.

## 0.1.2 (2026-12-05)

Fixes a regression in 0.1.1: some real hidden code was rated lower than in 0.1.0, or not listed at all. Two claims in the 0.1.1 notes were false:

- "Padding followed by anything that could … run something, stays high" was not true. A line starting with `*` counted as comment text even when it was code, so `&& Function` hidden after the gap was rated low. That happened when a JSDoc comment closed before the gap (` * @returns */ const render = String<gap>&& Function`) or when a multiplication was continued on the next line. A long comment right after a closing quote (`import x from "x"/* … */ code`) or after a comment that had just ended (`*//*`) was rated medium, although the code after it runs.
- "These lines no longer use up the per-file limit before a real hit" was not true either. The medium for a long comment shared its limit with the lows, so four comment banners anywhere in the file dropped it. On a line that also had an aligned `// comment`, the low won.

The Action fails only on high by default, so with `@v0` on 0.1.1 these shapes passed CI. `v0` now points at 0.1.2.

- `whitespace-padding`:
  - A line starting with `*` is comment text only while a `/* */` comment is still open where the gap ends. A small reader decides this: it follows strings, comments and regular expressions, so a `/*` inside `"src/**/*.js"` opens nothing.
  - A long comment is rated medium only when it starts inside a string or a regular expression (bundled code). It stays high after a closing quote, after a `*` outside a string, or after a comment that just ended.
  - Mediums and lows have separate limits, and each line keeps its most severe finding.
- `whitespace-padding` also counts any whitespace in the gap: no-break spaces, U+3000 and U+2028 too. 0.1.0 and 0.1.1 missed gaps made of no-break or ideographic spaces.
- `base64-decode` and `encoded-url`: `.exec(` on a regex-looking name counts as running code again when the file sets that name to something that isn't a regular expression (`re = require(…)`, `urlPattern = { exec: eval }`).
- Tests cover every shape from an adversarial review of 0.1.1. Each is high again except `cp/* x */.exec(…)` (high in 0.1.0, medium now, because catching it brings back noise from regular expressions in bundled code). Two shapes that 0.1.0 already rated medium stay medium. The README's "What it doesn't do" lists all three. The malicious fixtures give exactly the findings they gave in 0.1.0.
- No finding changes against 0.1.1 on the five repos in the README's false-positive table, or on 17,245 third-party JavaScript files.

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
