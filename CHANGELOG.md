# Changelog

## 0.5.0 - 2026-12-08

- Add `gitbills bill [post | claim | list | verify]` (`gitbills-bill/1`, `gitbills-bill-post/1`, `gitbills-bill-claim/1`) across Node (`src/bill.js`) and Python (`python/gitbills/bill.py`) for atomic issue-to-merge signed GitBills (`credit`, `portable_cover`, `pow_htlc` backing tiers), commit-pinned 40-hex PR merge claims, live discovery (`/pilot/v1/gitbills/bills`), and offline `secp256k1` Basis Schnorr verification of bills, claims, and `{bill, claim}` receipt bundles.
- Add MCP tool #8 `gitbills_bills` (`{repo?, status?}`) with byte-identical Node and Python parity so autonomous coding agents can query open and merge-settled GitBills on GitHub issues directly from MCP clients.

## 0.4.1 - 2026-12-08

- Add `gitbills id bind-github` and `gitbills id verify-github` (`gitbills-github-bind/1`) across Node and Python for dual-control cryptographic binding between a local `secp256k1` Basis Schnorr identity and a public GitHub login via a public GitHub Gist (`--gist <ID_OR_URL>` or `--create-gist` via `gh` with no shell) and `--post` cold-start credit tier lookup (`/pilot/v1/gitbills/bind-github`).
- Export `githubBindStatement`, `signGithubBinding`, and `verifyGithubBinding` from `src/index.js` (`src/index.d.ts`) and `python/gitbills/__init__.py`.

## 0.4.0 - 2026-12-08

- Add zero-dependency `secp256k1` Basis Schnorr + BLAKE2b-256 (`src/schnorr.js`, `python/gitbills/schnorr.py`) with cross-language deterministic and CSPRNG signature parity.
- Add `gitbills id [show | init | sign | verify]` (`gitbills-id/1`, `gitbills-sig/1`) with `0700`/`0600` key storage, symlink/junction refusal, and `--register` self-serve enrollment (`valun-pilot/enroll/1`).
- Add `gitbills endorse` and `gitbills endorse verify` (`valun-endorse/1`) for offline Bill-of-Exchange signing, `--post` submission, multi-hop chain verification, velocity multipliers, and circular par set-off loop detection.
- Add `gitbills credit [HANDLE]` (`gitbills-credit/1`) and MCP tools `gitbills_verify_bill` and `gitbills_credit` (7 byte-identical MCP tools across Node and Python).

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
