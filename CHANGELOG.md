# Changelog

## 0.3.3 - 2026-12-08

- Add `gitbills hook [install | uninstall | status] [--hook pre-push|pre-commit] [--force] [--json]` across Node and Python (`gitbills-hook/1`), installing a `0o755` `# gitbills-managed-hook/1` git hook via `git rev-parse --git-path hooks` with `lstat` symlink refusal and `git push --no-verify` bypass hint.
- Add `glama.json`, `Dockerfile`, and `.dockerignore` for Glama container inspection of `gitbills mcp`.
- Add dark-mode terminal hero SVG (`docs/hero-terminal.svg`), Homebrew tap (`brew install fitzss/tap/gitbills`), and official Hermes catalog install (`hermes plugins install gitbills`) documentation.

## 0.3.2 - 2026-12-07

- Preserve string literals in `skeleton()` so substantive string fixes are not flagged as cosmetic slop.
- Add executable `prove --markdown` repro command and failure excerpt, and 1-line `receipt --markdown`.

## 0.3.1 - 2026-12-07

- Upgrade README hero, collapsible `prove` receipt details, and read-only GitHub Action Step Summary cockpit.

## 0.3.0 - 2026-12-07

- Add `gitbills prove` and `gitbills_prove` MCP tool for fail-before, pass-after execution proofs in temporary git worktrees.
