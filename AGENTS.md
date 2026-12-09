# AGENTS.md

Notes for coding agents working on gitbills.

- Node (`src/`, `bin/`) and Python (`python/gitbills/`) implement the same engine. Change both, keep them byte for byte
  alike, and run `node scripts/regen_golden.mjs` only after an intended behavior change: both suites compare against
  `test/vectors/golden.json`.
- Zero runtime dependencies on either side; the standard library only.
- Every file stays plain ASCII: write invisible, bidi and non-Latin characters as escapes. The one exception is the
  browser extension's three PNG icons, which `extension/build.js` draws and `test/extension.test.js` checks pixel by pixel.
- Tests: `node --test test/` and `python -B -m unittest discover -s python/tests`.

- The release pins (`src/version.js`, `python/gitbills/version.py`, the hook's `PIN`, `install.sh`'s default) name one
  version; a release bumps them together with `package.json`, `pyproject.toml`, `server.json` (the MCP Registry entry) and
  `extension/manifest.json`.

## Pull requests from agents
- Preflight: run `npx --yes github:fitzss/gitbills#v0.10.0 preflight --markdown` and paste its receipt into the PR body.
- Max files changed: 40
- Max lines changed: 1500
- Tests: required for code changes
- Dependencies: none (standard library only)
- Protected paths: LICENSE, .github/, action.yml, action/, bin/, package.json, pyproject.toml, devcontainer-features/, integrations/, scripts/
