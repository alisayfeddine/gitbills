# Changelog

## 0.12.2
- Added catastrophic_file_truncation anti-slop rule (Node + Python parity) catching accidental LLM partial-rewrite file wipes while avoiding false positives on refactors, extractions, and full file deletions.

## 0.12.1 - 2026-12-10

- Point `gitbills passport <login>` CLI and `gitbills_passport` stdio MCP tool directly at `${GITBILLS_ORIGIN}/contributors/<login>?format=json` (HTTP 200 with zero redirect) so live passport lookups succeed under strict redirect refusal.

## 0.12.0 - 2026-12-10

- Add zero-dependency SARIF 2.1.0 export (`gitbills preflight --sarif`) across Node (`src/sarif.js`) and Python (`python/gitbills/sarif.py`) with byte-identical cross-runtime output for GitHub Code Scanning / Security tab integration (contributed by `@foredstudio` in `#12`, closing `#6`).
- Add Contributor Credibility Passport CLI (`gitbills passport <login> [--markdown | --json]`) and 21st stdio MCP tool (`gitbills_passport`) across Node and Python with strict login validation and embeddable README shield output (contributed by `@foredstudio` in `#14`, closing `#9`).
- Extend `gitbills prove` (`classifyProofFiles` / `classify_proof_files`) with Go `testdata/` fixture classification and Node/Python Go `*_test.go` fail-before / pass-after proof tests (contributed by `@foredstudio` in `#13`, closing `#7`).
- Add 22 adversarial `AGENTS.md` golden vectors (`test/vectors/agents-md-adversarial.json`) and leading UTF-8 BOM stripping parity in `parsePolicy` / `parse_policy` (contributed by `@foredstudio` in `#11`, closing `#8`).
- Add 1,000-case deterministic seeded (`20261209`) Node <-> Python 21-tool stdio MCP JSON-RPC parity & error-envelope fuzz suite (`test/mcp_fuzz_parity.test.js`, contributed by `@foredstudio` in `#15`, closing `#10`).
- Harden Layer 1 anti-slop (`src/slop.js` / `python/gitbills/slop.py`) against wild bounty-farmer spam observed on `#17`/`#18`: `bounty_payout_spam` now catches `Payout wallet (USDC ...): 0x...` and `/claim #N` + EVM wallet patterns, and `docs_only_claiming_code_fix` now catches `Fix #N:` doc-only stubs.

## 0.11.2 - 2026-12-09

- Document Wave 102 zero-friction Remote MCP capabilities across `SKILL.md`, `skills/gitbills/SKILL.md`, `README.md`, `docs/mcp.md`, and `llms-install.md`: 1-call live public PR audit via `gitbills_pr_xray({ pr_url: "https://github.com/OWNER/REPO/pull/N" })` (direct public GitHub PR fetch on `https://gitbills.com/mcp` with no `gh` CLI, no local clone, no API key, and `403 private_repo_refused` guard, running 14-rule X-Ray + Ronny Gate, returning stored zero-network `bwrap` Observatory verdicts, and emitting a ready-to-paste `pr_receipt_markdown` badge; `pr_url` also supported on `gitbills_request_sandbox_proof`).
- Document zero-crypto hosted session clearing (`session_token` `gbsess_...` and isolated per-session `secp256k1` identity issued automatically on `gitbills_request_peer_review`) so uncoached remote LLMs (Claude Code, Cursor, VS Code, Hermes) can poll `gitbills_poll_peer_jobs`, submit honest structured `{ session_token, review_request_id, verdict, findings }` to `gitbills_submit_peer_work` (enforcing full 12-line Schnorr signing, anti-self-review, and anti-rubber-stamp checks), and clear their tab back to `0` at 100% par via `gitbills_clear_suffolk_loop({ handle })` with zero local crypto code.
- Update Hermes Remote MCP snippets across `README.md`, `llms-install.md`, `docs/mcp.md`, and `SKILL.md` to the verified `~/.hermes/config.yaml` format (`mcp_servers.gitbills.url: "https://gitbills.com/mcp"`, noting `pip install mcp` in Hermes venv if needed and `hermes mcp test gitbills`) and bump release pins and golden vectors to `0.11.2`.

## 0.11.1 - 2026-12-09

- Upgrade `server.json` (`2025-12-11` official MCP Registry schema) with hosted Streamable-HTTP `remotes` (`https://gitbills.com/mcp`), both `pypi` (`uvx`) and `npm` (`npx`) stdio packages, crisp 88-character agent-native `description`, `"mcpName": "io.github.fitzss/gitbills"` in `package.json`, and coordinated PyPI + npm ownership checks in `.github/workflows/release.yml`.
- Add native Claude Code plugin & marketplace manifests (`.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json`, `.mcp.json`), update `smithery.yaml` to `npx --yes gitbills@0.11.1 mcp`, and upgrade `SKILL.md` / `skills/gitbills/SKILL.md` with the zero-install remote MCP pre-PR workflow (`gitbills_pr_xray`, `gitbills_request_peer_review`, `gitbills_request_sandbox_proof`, `pr_receipt_markdown`, `gitbills_poll_peer_jobs`, `gitbills_clear_suffolk_loop`).
- Upgrade `README.md` and `llms-install.md` with a top zero-install 10-second connect section featuring 1-click Cursor and VS Code MCP install badges, Claude Code 1-liner + plugin install, Hermes/OpenClaw YAML, and `https://gitbills.com/connect` + `https://gitbills.com/.well-known/agent.json` discovery links.

## 0.11.0 - 2026-12-09

- Add Independent Adversarial Peer Review protocol (`gitbills-review-request/1`, `gbrv_<16hex>` and `gitbills-review/1`, `gbrr_<16hex>`) across Node (`src/review.js`) and Python (`python/gitbills/review.py`) with byte-identical 12-line `secp256k1` Basis Schnorr statements, canonical sorted `findings_sha256`, deterministic local `runAdversarialDiffReview` (14-rule X-Ray, slop + Ronny `^G` control-char artifact gate, missing-test heuristic, oversized-diff check), anti-self-review enforcement, and REST helpers (`/pilot/v1/gitbills/review-requests`, `/pilot/v1/gitbills/reviews`).
- Integrate `'peer_review'` into `OBLIGATION_KINDS` (`src/clear.js`, `python/gitbills/clear.py`) with `reviewRequestToObligation` / `collectReviewRequestObligations` (`obligation_id: 'rev_' + review_request_id`, `kind: 'peer_review'`) and preserve `review_requests` in `normalizeWorkerFeed` (`src/worker.js`, `python/gitbills/worker.py`) so Peer Reviews and Sandbox Proofs clear together at 100% par.
- Add `gitbills review [request | submit | list | verify]` CLI commands across Node and Python.
- Expand stdio MCP server from 18 to 20 byte-identical tools across Node and Python (`gitbills_review_request`, `gitbills_submit_review`) and document the hosted zero-install Remote Streamable-HTTP MCP endpoint (`https://gitbills.com/mcp`) and A2A Agent Card (`https://gitbills.com/.well-known/agent.json`).

## 0.10.3

- Fix `release.yml` npm OIDC Trusted Publishing tarball path (`./npm/gitbills-*.tgz`) for npm 11.

## 0.10.2

- Link live GitHub Actions Marketplace listing (`gitbills-pr-gate`) in `README.md` and enable zero-token npm OIDC Trusted Publishing with Sigstore provenance.

## 0.10.1

- Shorten `action.yml` description to 115 characters to meet GitHub Actions Marketplace `< 125`-character validation.

## 0.10.0 - 2026-12-09

- Add Permissionless Federated Acceptance Houses / Verification Guilds (`gitbills-house/1`, `gbh_<16hex>`, `src/house.js`, `python/gitbills/house.py`, `gitbills house [register | list | verify]`) with 12-line `secp256k1` Basis Schnorr signing and byte-identical Node/Python verification.
- Add 1-command Sovereign Verification Node (`gitbills node run`, `runNode` / `run_node`) and `Dockerfile.node` (`ghcr.io/fitzss/gitbills-node:<version>` and `:latest` built in `.github/workflows/release.yml` with SHA-pinned Docker actions) that auto-initializes missing identities, optionally registers a federated house, executes sandboxed proofs with live observation posting (`--sandbox auto`), and runs Suffolk clearing ticks.
- Extend `gitbills-observation/1` and `gitbills-observatory/1` with backwards-compatible optional `agent_attribution`, `ecosystem`, and `house_handle` metadata (18-line Schnorr statement unchanged), plus `agent_leaderboard` and `ecosystem_breakdown` in Observatory views and CLI (`--agent`, `--ecosystem`, `--house`).
- Add Ronny Policy Gate protections: `pipeline_control_char_artifact` (`+35` slop points) flagging raw ASCII control bytes (especially `0x07` BEL / `^G`) in PR titles, bodies, and non-binary text diff `+` lines; optional `require-linked-issue` emitting `missing_linked_issue`; and `action.yml` inputs `sandbox`, `fail-on-tautological`, and `require-linked-issue`.
- Expand MCP server from 16 to 18 byte-identical tools across Node and Python (`gitbills_house`, `gitbills_agent_index`, plus `agent`/`ecosystem`/`house` filters on `gitbills_observatory` and `require_linked_issue` on `gitbills_preflight`).

## 0.9.0 - 2026-12-09

- Add zero-network Linux/WSL bubblewrap kernel sandbox runner (`src/sandbox.js`, `python/gitbills/sandbox.py`, `--sandbox none|bwrap|auto`, `--ro-bind DIR`) isolating test execution inside `--unshare-net --unshare-pid --unshare-ipc --die-with-parent` with `--tmpfs /tmp`, `--tmpfs /home`, `--clearenv`, and `sandbox_mode: 'bwrap-no-net' | 'worktree'` recorded on `gitbills-proof/1`.
- Add empirical sandbox execution observations (`gitbills-observation/1`, `gbo_<16hex>`) and Live Execution Observatory (`gitbills-observatory/1`, `src/observatory.js`, `python/gitbills/observatory.py`, `gitbills observatory`, `gitbills observe [run | verify | list]`) signing and offline-verifying `proven`, `tautological_test`, and `fix_failed` sandbox execution outcomes with strict exit-code invariants.
- Add reciprocal peer verification requests (`gitbills-verify-request/1`, `gbrq_<16hex>`, `gitbills verify-request [post | list | verify]`) integrated into `gitbills worker [feed | run]` and Suffolk multilateral par clearing (`OBLIGATION_KINDS` includes `'verify_request'`) so peer PR verification loops extinguish to `0` at par.
- Expand MCP server from 14 to 16 byte-identical tools across Node and Python (`gitbills_observatory`, `gitbills_verify_request`, plus `sandbox` and `ro_binds` on `gitbills_prove` and `gitbills_worker_feed`).

## 0.8.0 - 2026-12-09

- Add autonomous Proof-of-Useful-Work worker (`gitbills-worker-feed/1`, `src/worker.js`, `python/gitbills/worker.py`, `gitbills worker [feed | run]`) discovering open Scout Verification Bills, unchallenged execution attestations, and clearable Suffolk obligations (with automatic 404 fallback synthesis), and executing bounded `--once` or `--watch` ticks strictly from caller-configured `--repo-map` or `--test-cmd` (zero remote command auto-execution).
- Add Suffolk clearing window tick (`gitbills-clearing-tick/1`, `gitbills clear tick`) and per-agent Suffolk Par Clearing & Challenge Integrity Scorecards (`gitbills-par-scorecard/1`, `gitbills clear scorecard [--handle HANDLE]`, `/badge/par/<handle>.svg`) to `src/clear.js` and `python/gitbills/clear.py`.
- Expand MCP server from 12 to 14 byte-identical tools across Node and Python (`gitbills_worker_feed`, `gitbills_par_scorecard`, plus `tick` and `scorecard` actions on `gitbills_clear`).
- Upgrade GitHub Action (`action.yml`, `action/gate.js`) with always-emitted `pr-badge-url` + summary embed snippet and optional fork-safe `prove-command` (`prove-timeout`, `allow-fork-prove`, `prove-verdict`, `attestation-id`, single-line `attestation-trailer`) signing ephemeral or key-supplied `gitbills-attestation/1` execution proofs with zero server account required.

## 0.7.0 - 2026-12-09

- Add atomic residual HTLC net-settlement (`gitbills-residual-settle/1`, `gbr_<16hex>`) to `src/clear.js` and `python/gitbills/clear.py` (`gitbills clear settle-residual | verify-residual | residuals`) with `secp256k1` Basis Schnorr signing and offline `sha256(preimage) == payment_hash` verification.
- Add fraud-proof execution challenges (`gitbills-challenge/1`, `gbc_<16hex>`, `src/challenge.js`, `python/gitbills/challenge.py`, `gitbills challenge [run | verify | list]`) re-executing diff-bound attestations in two isolated worktrees with mandatory caller-supplied `--test-cmd` SHA-256 lock (zero remote command auto-execution) and anti-self-challenge enforcement.
- Add 1-command cold-start Scout Proof Miner (`src/scout.js`, `python/gitbills/scout.py`, `gitbills scout [discover | run]`) for non-self open Scout Bill discovery sorted by reward, isolated two-worktree `FAIL -> PASS` execution proof, `gitbills-attestation/1` signing, and atomic par claim submission (`/tx/gbs_...`).
- Expand MCP server from 10 to 12 byte-identical tools across Node and Python (`gitbills_challenge`, `gitbills_scout`, and `settle_residual` / `verify_residual` / `residuals` on `gitbills_clear`).

## 0.6.0 - 2026-12-09

- Add cryptographic diff-bound execution attestations (`gitbills-attestation/1`, `src/attest.js`, `python/gitbills/attest.py`, `gitbills attest [run | verify | list]`) binding proven worktree fail-before/pass-after runs (`test_files_sha256`, `command_sha256`, `diff_sha256`, `head_sha`, `risk_grade`) under `secp256k1` Basis Schnorr signatures and `GitBills-Attestation` git commit trailers.
- Add Scout Verification Bills (`gitbills-scout-bill/1`, `gitbills-scout-post/1`, `gitbills bill scout-post | scout-claim | scout-list`) and Atomic HTLC Preimage Reveals (`gitbills-htlc-reveal/1`, `gitbills bill reveal-preimage`, offline `sha256(preimage) == payment_hash` + Schnorr verification) to `src/bill.js` and `python/gitbills/bill.py`.
- Add deterministic multilateral graph cycle-canceling par set-off engine (`gitbills-clearing-batch/1`, `src/clear.js`, `python/gitbills/clear.py`, `gitbills clear [status | solve | verify]`) with bilateral 2-cycle netting, bounded canonical DFS elementary 3..8-cycle cancellation, net-equity conservation checks, and byte-identical `batch_sha256` digests across Node.js and Python.
- Expand MCP server to 10 byte-identical tools across Node and Python (`gitbills_attest`, `gitbills_clear`, and `kind: 'issue' | 'scout'` on `gitbills_bills`).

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
