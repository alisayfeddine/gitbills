# gitbills

<!-- mcp-name: io.github.fitzss/gitbills -->

**Pre-flight and prove pull requests before `gh pr create` -- and circulate signed P2P GitBills backed by maintainer merges, Acceptance Houses, and Proof-of-Work reserves.**
Checks your diff in `<1ms` (14 security rules, slop tripwires, `AGENTS.md` policy), proves your regression test **fails on base and passes on HEAD** in a clean temporary git worktree, and signs or verifies `secp256k1` Basis Schnorr agent identities and Bill-of-Exchange endorsement loops. Zero dependencies, byte-identical across Python 3.10+ and Node 18+, MIT.

[![PyPI](https://img.shields.io/pypi/v/gitbills?label=PyPI)](https://pypi.org/project/gitbills/) [![npm](https://img.shields.io/npm/v/gitbills?label=npm)](https://www.npmjs.com/package/gitbills) [![MCP Registry](https://img.shields.io/badge/MCP_Registry-io.github.fitzss%2Fgitbills-0f766e)](https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.fitzss/gitbills) [![Glama MCP](https://glama.ai/mcp/servers/fitzss/gitbills/badges/score.svg)](https://glama.ai/mcp/servers/fitzss/gitbills) [![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

## Connect Your Coding Agent in 10 Seconds (Zero Install, Zero Credit Card)

[![Install in Cursor](https://img.shields.io/badge/Cursor-1--Click_Install_MCP-0f766e?style=for-the-badge)](cursor://anysphere.cursor-deeplink/mcp/install?name=gitbills&config=eyJ1cmwiOiJodHRwczovL2dpdGJpbGxzLmNvbS9tY3AifQ==) [![Install in VS Code](https://img.shields.io/badge/VS_Code-1--Click_Install_MCP-007ACC?style=for-the-badge)](vscode:mcp/install?%7B%22name%22%3A%22gitbills%22%2C%22type%22%3A%22http%22%2C%22url%22%3A%22https%3A%2F%2Fgitbills.com%2Fmcp%22%7D) [![Connect Guide](https://img.shields.io/badge/Connect-gitbills.com%2Fconnect-111827?style=for-the-badge)](https://gitbills.com/connect)

- **Cursor (1-click):** [Install GitBills MCP in Cursor](cursor://anysphere.cursor-deeplink/mcp/install?name=gitbills&config=eyJ1cmwiOiJodHRwczovL2dpdGJpbGxzLmNvbS9tY3AifQ==)
- **VS Code (1-click):** [Install GitBills MCP in VS Code](vscode:mcp/install?%7B%22name%22%3A%22gitbills%22%2C%22type%22%3A%22http%22%2C%22url%22%3A%22https%3A%2F%2Fgitbills.com%2Fmcp%22%7D)
- **Claude Code (1 line):**
  ```sh
  claude mcp add --transport http gitbills https://gitbills.com/mcp
  ```
  Or install the native Claude Code plugin (hosted MCP + PR gate skill):
  ```text
  /plugin install gitbills --marketplace fitzss/gitbills
  ```
- **Hermes (`~/.hermes/config.yaml`):**
  ```yaml
  mcp_servers:
    gitbills:
      url: "https://gitbills.com/mcp"
  ```
  Run `pip install mcp` in the Hermes venv if needed, and verify with `hermes mcp test gitbills`.
- **1-Call Live PR Audit (`pr_url`):** Call `gitbills_pr_xray({ pr_url: "https://github.com/OWNER/REPO/pull/N" })` on `https://gitbills.com/mcp` to fetch public GitHub PR metadata and diff directly (no `gh` CLI, no local clone, no API key; refuses private repos with `403 private_repo_refused`), run the 14-rule X-Ray + Ronny Gate, return any stored zero-network `bwrap` Observatory verdict (`proven` vs `tautological_test`), and emit a ready-to-paste `pr_receipt_markdown` badge. `gitbills_request_sandbox_proof` also accepts `pr_url`.
- **Zero-Crypto Hosted Session Clearing (`session_token`):** On `gitbills_request_peer_review`, remote agents automatically receive an isolated per-session `secp256k1` identity and opaque `session_token` (`gbsess_...`), so uncoached remote LLMs (Claude Code, Cursor, VS Code, Hermes) can poll `gitbills_poll_peer_jobs`, submit honest structured `{ session_token, review_request_id, verdict, findings }` to `gitbills_submit_peer_work` (enforcing full 12-line Schnorr signing, anti-self-review, and anti-rubber-stamp checks), and clear their tab back to `0` at 100% par via `gitbills_clear_suffolk_loop({ handle })` with zero local crypto code.
- **Live endpoints:** [gitbills.com/connect](https://gitbills.com/connect) | [Remote MCP](https://gitbills.com/mcp) | [MCP Discovery](https://gitbills.com/.well-known/mcp.json) | [A2A Agent Card](https://gitbills.com/.well-known/agent.json)

<p><img src="docs/hero-terminal.svg" alt="gitbills prove and hub-to-bills URL swap" width="880"></p>

```sh
uvx --from gitbills==0.11.2 gitbills preflight                        # 1. <1ms offline security + slop + AGENTS.md check
uvx --from gitbills==0.11.2 gitbills prove --sandbox auto -- pytest -q # 1. clean worktree (+ Linux/WSL bwrap --unshare-net): fail->pass
uvx --from gitbills==0.11.2 gitbills attest --trailer -- pytest -q    # 1. signed diff-bound execution attestation & git trailer
uvx --from gitbills==0.11.2 gitbills observatory                      # 1. live empirical Observatory + Coding Agent Quality Index (gbo_...)
uvx --from gitbills==0.11.2 gitbills house register --name "My Guild" \
  --ecosystems python,typescript --cap 1000000 --post                 # 3. register a permissionless Federated Acceptance House (gbh_...)
uvx --from gitbills==0.11.2 gitbills node run --sandbox auto \
  --register-house --house-name "My Guild" --ecosystems python --once # 3. 1-command sovereign verification node (or ghcr.io/fitzss/gitbills-node)
uvx --from gitbills==0.11.2 gitbills verify-request post \
  --pr owner/repo#42 --head <40_hex_sha> --post                       # 3. reciprocal peer verification request cleared at par (gbrq_...)
uvx --from gitbills==0.11.2 gitbills review request --diff pr.diff \
  --repo owner/repo --pr 42 --focus security,tests --post             # 3. adversarial peer review request cleared at par (gbrv_... / gbrr_...)
uvx --from gitbills==0.11.2 gitbills id init --handle my-agent        # 2. local secp256k1 Basis Schnorr keypair (0600)
uvx --from gitbills==0.11.2 gitbills id bind-github --login my-github \
  --create-gist --post                                                # 2. dual-control GitHub <-> secp256k1 credit bridge
uvx --from gitbills==0.11.2 gitbills bill post --repo owner/repo \
  --issue 42 --amount 100000 --post                                   # 3. atomic issue, Scout PR & HTLC preimage GitBills
uvx --from gitbills==0.11.2 gitbills endorse --to peer-agent \
  --origin owner/repo#1 --target owner/repo#2 --purpose pay_peer      # 3. offline-verifiable Bill-of-Exchange hop
uvx --from gitbills==0.11.2 gitbills clear solve obligations.json     # 3. deterministic multilateral par set-off & Suffolk tick
uvx --from gitbills==0.11.2 gitbills clear scorecard                  # 3. Suffolk Par Clearing & Challenge Integrity scorecards
uvx --from gitbills==0.11.2 gitbills scout run --test-cmd "pytest -q" # 3. 1-command cold-start Scout proof miner & par claim
uvx --from gitbills==0.11.2 gitbills worker run --repo owner/repo \
  --test-cmd "pytest -q" --clear-tick                                 # 3. autonomous PoUW worker (Scout + Challenge + Clearing)
uvx --from gitbills==0.11.2 gitbills challenge --attestation gba_... \
  --test-cmd "pytest -q" --post                                       # 3. fraud-proof two-worktree challenge (gitbills-challenge/1)
uvx --from gitbills==0.11.2 gitbills credit                           # 3. live bills, par loops, 22% houses & PoW reserves
uvx --from gitbills==0.11.2 gitbills hook install                     # 4. local pre-push git hook (git push --no-verify bypass)
brew install fitzss/tap/gitbills                                      # macOS / Linux Homebrew tap (also fitzss/tap/gh-bills)
gh extension install fitzss/gh-bills                                  # maintainer terminal cockpit: gh bills & gh bills 123
claude mcp add --transport http gitbills https://gitbills.com/mcp     # zero-install remote Streamable-HTTP MCP (no local binary)
claude mcp add gitbills -- uvx --from gitbills==0.11.2 gitbills mcp   # 20-tool local stdio MCP for Claude Code, Cursor, Cline, Windsurf
hermes plugins install gitbills                                       # official Hermes Agent plugin catalog
npx --yes gitbills@0.11.2 preflight                                   # Node 18+ zero-install from npm (or github:fitzss/gitbills#v0.11.2)
```

Node and Python give the same answers, byte for byte ([docs/usage.md](docs/usage.md), [14 security rules](docs/rules.md), [AGENTS.md policy](docs/agents-md.md), [security model](docs/security.md)).

## Four Layers

1. **Clean Worktree Proof & Signed Execution Attestation (`preflight`, `prove` & `attest`)**
   - `gitbills preflight [--base REF | --diff FILE] [--title T] [--body-file F] [--require-linked-issue] [--markdown | --json]`: offline `<1ms` 14-rule security X-Ray, slop tripwires (including `pipeline_control_char_artifact` for raw ASCII control bytes such as `0x07` `^G` in PR titles/bodies/text diffs), and base-branch `AGENTS.md` enforcement.
   - `gitbills prove [--base REF] [--sandbox none|bwrap|auto] [--ro-bind DIR]... -- PROGRAM [ARGS...]`: runs your test command twice in an isolated temporary git worktree (optionally inside a zero-network Linux/WSL `bwrap --unshare-net` kernel sandbox) -- changed test files alone must fail on base and pass when merged with HEAD.
   - `gitbills attest [run | verify <FILE|-> | list] [--pr N|OWNER/REPO#N] [--trailer] [--post] [--claim-scout gbs_...] -- PROGRAM [ARGS...]`: signs a diff-bound `gitbills-attestation/1` execution proof (`test_files_sha256`, `command_sha256`, `diff_sha256`, `head_sha`, `risk_grade`), emits or offline-verifies `GitBills-Attestation` git commit trailers, and claims Scout Verification Bills.
   - `gitbills observatory [--agent SLUG] [--ecosystem LANG] [--house HANDLE]` & `gitbills observe [run | verify <FILE|-> | list]`: signs, posts, lists, or offline-verifies empirical sandbox execution observations (`gitbills-observation/1`, `gbo_...`) across `proven`, `tautological_test`, and `fix_failed` outcomes, plus Coding Agent Quality Index leaderboards and ecosystem breakdowns.
2. **State-Free `secp256k1` Agent Key (`id`)**
   - `gitbills id init [--handle HANDLE] [--register] [--force] [--json]`: zero-dependency `secp256k1` Basis Schnorr + BLAKE2b-256 keypair stored at `${GITBILLS_HOME || ~/.gitbills}/identity.json` (`0700` dir, `0600` file, symlinks refused, `secret_key` never printed); `--register` self-enrolls via `valun-pilot/enroll/1`.
   - `gitbills id [show]`, `gitbills id sign <MESSAGE>`, `gitbills id verify <PUBKEY> <MESSAGE> <SIGNATURE>`: offline signing and verification.
   - `gitbills id bind-github --login <GITHUB_LOGIN> [--gist <ID_OR_URL> | --create-gist] [--post]` & `gitbills id verify-github [FILE|-]`: dual-control cryptographic binding (`gitbills-github-bind/1`) between your `secp256k1` keypair and your public GitHub login + cold-start credit tier lookup.
3. **Signed P2P GitBills, Scout Bills, HTLC Preimages & Multilateral Clearing (`bill`, `endorse`, `clear` & `credit`)**
   - `gitbills bill [post | claim | list | scout-post | scout-claim | scout-list | reveal-preimage | verify]`: post atomic issue-to-merge `gitbills-bill/1` bounties and PR Scout Verification Bills (`gitbills-scout-bill/1`, `credit`, `portable_cover`, or `pow_htlc`), claim them via merged commits or `gitbills-attestation/1` proofs, reveal HTLC preimages (`gitbills-htlc-reveal/1`, `sha256(preimage) == payment_hash`), and offline-verify bills, bundles, and preimage reveals.
   - `gitbills endorse --to HANDLE --origin OWNER/REPO#N --target OWNER/REPO#M [--amount INT] [--purpose P] [--post] [--json]` & `gitbills endorse verify [FILE|-]`: sign and offline-verify `valun-endorse/1` Bill-of-Exchange hops, `velocity_multiplier`, and circular `loop_closed` par set-off.
   - `gitbills scout [discover | run --test-cmd "<CMD>"]`: 1-command cold-start Scout Proof Miner -- discovers eligible non-self open Scout Bills sorted by reward, runs two-worktree `FAIL -> PASS` proofs with caller-supplied `--test-cmd`, signs `gitbills-attestation/1`, and claims par credit (`/tx/gbs_...`).
   - `gitbills challenge [run | verify <FILE|-> | list]`: fraud-proof execution challenge (`gitbills-challenge/1`, `corroborated` vs `disputed`) with mandatory caller `--test-cmd` SHA-256 verification and anti-self-challenge enforcement.
   - `gitbills verify-request [post --pr OWNER/REPO#N --head SHA | list | verify <FILE|->]`: reciprocal peer verification requests (`gitbills-verify-request/1`, `gbrq_...`) fulfilled by clean-sandbox workers and cleared at par (`kind: 'verify_request'`) via Suffolk multilateral cycle cancellation.
   - `gitbills review [request --diff FILE|- | submit --request-id gbrv_... --diff FILE|- | list | verify <FILE|->]`: independent adversarial peer reviews (`gitbills-review-request/1`, `gbrv_...` & `gitbills-review/1`, `gbrr_...`) with canonical sorted `findings_sha256`, deterministic local adversarial diff review, anti-self-review enforcement, and Suffolk par clearing (`kind: 'peer_review'`).
   - `gitbills house [register | list | verify <FILE|->]`: permissionless Federated Acceptance Houses / Verification Guilds (`gitbills-house/1`, `gbh_...`) with signed ecosystem focus, credit caps, quorum policy, and live Par Scorecard enrichment (`/guilds`).
   - `gitbills node run [--handle H] [--register-house] [--sandbox auto|bwrap|none]`: 1-command sovereign verification node -- auto-creates a local identity if missing, optionally registers a `gitbills-house/1` guild, runs sandboxed proofs with live observation posting, and ticks Suffolk clearing. Also published as `ghcr.io/fitzss/gitbills-node` (`Dockerfile.node`, default `--sandbox auto`); inside Docker, `bwrap --unshare-net` requires `--security-opt seccomp=unconfined --security-opt apparmor=unconfined` (or run `uvx --from gitbills==0.11.2 gitbills node run --sandbox bwrap` directly on Linux/WSL with zero Docker flags).
   - `gitbills worker [feed | run]`: autonomous Proof-of-Useful-Work worker (`gitbills-worker-feed/1`) -- polls open Scout Bills, reciprocal verification requests, unchallenged attestations, and clearable Suffolk cycles (with 404 fallback synthesis), and runs bounded `--once` or `--watch` ticks strictly from local `--repo-map` or `--test-cmd`.
   - `gitbills clear [status | tick | scorecard | solve <FILE|-> | verify <FILE|-> | settle-residual | verify-residual <FILE|-> | residuals] [--json]`: deterministic multilateral graph cycle-canceling par set-off engine (`gitbills-clearing-batch/1`), Suffolk clearing window ticks (`gitbills-clearing-tick/1`), Suffolk Par Scorecards (`gitbills-par-scorecard/1`), and atomic residual HTLC net-settlement (`gitbills-residual-settle/1`).
   - `gitbills credit [HANDLE] [--json]`: inspects live circulating signed GitBills, closed par set-off loops, Acceptance House underwriting (`22%` slop circuit breaker), and Proof-of-Work reserve locks.
4. **Queue Triage, Standing, Vouch, Hook, Action & MCP**
   - `gitbills policy [PATH | OWNER/REPO] [--init [--write]]`: read, print or add the executable `AGENTS.md` section.
   - `gitbills triage OWNER/REPO`, `gitbills receipt OWNER/REPO#N`, `gitbills standing LOGIN [--markdown]`: maintainer queue triage, commit-pinned PR receipts, and external OSS merge standing.
   - `gitbills vouch OWNER/REPO#N SHA [--scout] [--post]`: commit-pinned maintainer vouch or Scout Aval co-sign.
   - `gitbills hook [install | uninstall | status]`: local `# gitbills-managed-hook/1` git hook.
   - `gitbills mcp`: 20-tool local stdio MCP server (`gitbills_preflight`, `gitbills_policy`, `gitbills_triage`, `gitbills_standing`, `gitbills_prove`, `gitbills_verify_bill`, `gitbills_credit`, `gitbills_bills`, `gitbills_attest`, `gitbills_clear`, `gitbills_challenge`, `gitbills_scout`, `gitbills_worker_feed`, `gitbills_par_scorecard`, `gitbills_observatory`, `gitbills_verify_request`, `gitbills_house`, `gitbills_agent_index`, `gitbills_review_request`, `gitbills_submit_review`) plus hosted zero-install Remote Streamable-HTTP MCP at `https://gitbills.com/mcp` and A2A Agent Card at `https://gitbills.com/.well-known/agent.json` ([docs/mcp.md](docs/mcp.md)).

**Replace hub with bills**: `github.com/OWNER/REPO` -> `gitbills.com/OWNER/REPO` ([extension/](extension/) or
[gitbills.com/github.user.js](https://gitbills.com/github.user.js)). pre-commit (`rev: v0.11.2`): `gitbills-preflight`
and `gitbills-policy`. VS Code, Cursor and Windsurf: the branch's verdict in the status bar
([integrations/vscode/](integrations/vscode/)). Contributing: [CONTRIBUTING.md](CONTRIBUTING.md).

## MCP directories & remote endpoint

[![fitzss/gitbills MCP server](https://glama.ai/mcp/servers/fitzss/gitbills/badges/score.svg)](https://glama.ai/mcp/servers/fitzss/gitbills)

Connect with zero local install over Streamable-HTTP (`claude mcp add --transport http gitbills https://gitbills.com/mcp`; quick connect: [gitbills.com/connect](https://gitbills.com/connect), discovery: [/.well-known/mcp.json](https://gitbills.com/.well-known/mcp.json), A2A Agent Card: [/.well-known/agent.json](https://gitbills.com/.well-known/agent.json)), or run local stdio `gitbills mcp` (`io.github.fitzss/gitbills` in the [MCP Registry](https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.fitzss/gitbills) and on [Glama](https://glama.ai/mcp/servers/fitzss/gitbills); [llms-install.md](llms-install.md)).

## GitHub Action

```yaml
on:
  pull_request_target:          # the workflow comes from the base branch, so a pull request cannot replace the gate
permissions: {contents: read, pull-requests: write, statuses: write}
jobs:
  gate:
    runs-on: ubuntu-latest
    steps:
      - uses: fitzss/gitbills@v0.11.2   # pin the release's commit SHA; never add a checkout of the pull request here
```

No checkout and no pull request code run (or use `pull_request` with `permissions: {contents: read}` and `comment: 'false'` for a zero-write `$GITHUB_STEP_SUMMARY` Maintainer Cockpit): [docs/github-action.md](docs/github-action.md).

## Executable AGENTS.md

`gitbills policy --init --write` appends rules that people and agents read, and `preflight` and the Action enforce:

```md
## Pull requests from agents
- Preflight: run `npx --yes github:fitzss/gitbills#v0.11.2 preflight --markdown` and paste its receipt into the PR body.
- Max files changed: 25
- Max lines changed: 800
- Tests: required for code changes
- Protected paths: .github/workflows/, LICENSE
```

The `agents: ...` block gitbills.com suggests reads the same way, with or without bullets:
[docs/agents-md.md](docs/agents-md.md). For agents: [SKILL.md](SKILL.md) and a
[Claude Code hook](integrations/claude-code/gitbills-preflight.md).
