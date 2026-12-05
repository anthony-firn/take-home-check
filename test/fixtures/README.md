# Test fixtures

Everything here is **inert text** read by the tests as data. Nothing is run. Do not open these folders in VS Code with workspace trust: some of them contain auto-run task definitions, though every command is `echo` or a missing file.

- `rules/<rule-id>/bad` trips that rule; `rules/<rule-id>/good` is the closest harmless code and must produce no findings at all. `archive-path-escape` uses JSON descriptions that the tests turn into tar and zip files.
- `malicious/` and `clean/` are the original end-to-end fixtures.
- `demo/` is the repo in the README screenshot (`npm run demo-svg`).
- `starters/` holds trimmed copies of public starter templates, used to catch false positives. See `starters/README.md` for sources and licences.
