# Using gitbills

## Install

Every command names one release. Python takes it from PyPI, where this project publishes `gitbills`:
`uvx --from gitbills==0.12.2 gitbills` runs it once and `pipx install gitbills==0.12.2` keeps it installed. The npm name
is not published by this project, so Node takes the tagged release from GitHub: `npx --yes github:fitzss/gitbills#v0.12.2`
runs it once and `npm install --global --ignore-scripts github:fitzss/gitbills#v0.12.2` keeps it. Never install
`gitbills` from npm by name.

## preflight

Without `--diff` or `--base`, `preflight` checks the working tree against the merge base with `upstream`'s, else
`origin`'s, default branch, and reads `AGENTS.md` as that base holds it, so a change cannot relax its own policy.
`--markdown` prints a two-line receipt for the pull request description; `--json` prints the whole
`gitbills-preflight/1` report; `--sarif` prints SARIF 2.1.0 for code scanning; and `--junit` prints JUnit XML, one
`<testcase>` per finding, so a CI test reporter shows the findings on the pull request. Signals name the rule, file,
line and a one-line fix, never the matched text, and code nobody can read (a binary or padded file that runs) blocks.

What it checks: the [14 security rules](rules.md) (leaked keys, Trojan Source, prompt injection, reverse shells,
download-to-shell pipes, workflow injection, command and SQL injection, `eval`, SSRF, path traversal, unsafe
deserialization, weakened TLS or CORS and npm lifecycle scripts, symlinks and submodules), slop heuristics, and the
repository's [AGENTS.md policy](agents-md.md): file and line caps, tests, protected paths and globs such as `**/*.pem`,
issue links, AI disclosure, `Dependencies: none`, vouches and who may open agent pull requests. A change that edits
`AGENTS.md` or `VOUCHED.td` under a policy is flagged.

## prove

`gitbills prove [--base REF] [--test-file PATH]... [--timeout SEC] [--json | --markdown] -- PROGRAM [ARGS...]` shows
that the change's tests are real. It takes what HEAD commits since its merge base with the base (`--base`, else
`upstream`'s, `origin`'s or the local `main` branch) and runs the command twice in a detached worktree under the
system's temporary folder:

1. Fail-before: the merge base with only the change's test files (deleted ones removed). The command must fail, or the
   verdict is `tautological_test`: the tests pass without the implementation.
2. Pass-after: the base with HEAD merged into it (no commit). The command must pass: `proven`, else `fix_failed`; a
   change that does not merge is `merge_conflict`.

Test files are the ones `--test-file` names (repeatable), else every changed path in a `test`, `tests`, `__tests__`,
`spec`, `specs` or `mdtest` folder or named like `a.test.js`, `a_test.go` or `test_a.py`; the rest is the
implementation. Without either, or without a change, it says `no_test_changes`, `no_impl_changes` or `empty_diff`
(exit 2). preflight runs first, and a change it blocks never runs (`blocked_preflight`).

The command after `--` is argv, run without a shell from an absolute `PATH` entry (a Windows `.cmd` or `.bat`, such as
`npm`, goes through `cmd.exe` with every argument quoted, and refuses `"`, `%`, `!` and line breaks); `--test "CMD"`
runs one shell command instead. Each run has `--timeout` seconds (1 to 600, default 120), then its process group (on
Windows its process tree) is killed: `timeout_before` or `timeout_after`. Variables named like credentials (ending, in
any case, in `TOKEN`, `SECRET`, `SECRET_KEY`, `ACCESS_KEY`, `PRIVATE_KEY`, `API_KEY` or `APIKEY`, `PASSWORD`, `PASSWD`,
`PASSPHRASE` or `CREDENTIALS`, as `gh bills prove` scrubs them) and every `GIT_*` variable are kept from the
command, which gets `CI=1`, `GIT_TERMINAL_PROMPT=0` and `NO_COLOR=1`. `PATH`, `VIRTUAL_ENV` and `NODE_PATH` pass
through, so an activated virtualenv works; the worktree holds tracked files only, so a test that needs installed
packages installs them (`--test "npm ci && npm test"`) or finds them through `NODE_PATH`.

`--json` prints `gitbills-proof/1`: the verdict, the base, merge base and head commits, `diff_sha256`, the test and
implementation files, each run's exit code, duration and output excerpt (the last 600 characters of stdout and stderr
as they arrived, plain ASCII, ANSI codes dropped, credentials and secrets `[REDACTED]`; Node and Python may interleave
the two streams differently), and preflight's verdict, grade, signal count and slop score. `--markdown` prints a
receipt for the pull request (with collapsible `<details>` reproduction when proven). Exit 0: proven; 1: not proven; 2: nothing to prove, or bad input. The checkout is
never touched, and the worktree is removed whatever happens.

## standing

`gitbills standing LOGIN` asks GitHub's public search (three requests: set `GITHUB_TOKEN` for more than 10 a minute)
about the pull requests LOGIN opened outside its own repositories (`-user:LOGIN`: merges into repositories the account
owns never count, while organizations it belongs to still do): merged (`external_merged`), closed unmerged
(`external_closed_unmerged`), `external_merge_rate` (merged over both, half up to 4 places; `null` with neither) and
`recent_7d_prs` (opened in the last 7 days). `burst_warning` is true at 15 or more in 7 days with a merge rate under
0.25, or none resolved. The tier is the first that holds (so 1 merged and many closed is still `emerging_contributor`
unless a burst says otherwise):

| Tier | When |
|---|---|
| `proven_contributor` | 5 or more merged, at a merge rate of 0.7 or more |
| `emerging_contributor` | 1 or more merged, and no burst warning |
| `high_volume_low_merge` | a burst warning, or 5 or more resolved at a merge rate under 0.25 |
| `newcomer` | anything else |

`top_repos` counts the 50 most recent merged pull requests by repository. gitbills.com's passport (merge receipts,
Scout avals, circuit breaker) sits beside it as `passport`, or `null` while gitbills.com has none. `--json` prints this
`gitbills-standing/2` view; `--markdown` prints two lines for a pull request description that link the Contributor
Passport at `https://gitbills.com/contributors/LOGIN`; `preflight --markdown --author LOGIN` adds them to the receipt.

## id, bill, endorse and credit

`gitbills id init [--handle HANDLE] [--register] [--force] [--json]` generates a local `secp256k1` Basis Schnorr keypair
at `${GITBILLS_HOME || ~/.gitbills}/identity.json` (`0700` directory, `0600` file, symlinks and junctions refused,
`secret_key` never printed). `--register` self-enrolls on `${GITBILLS_ORIGIN}/pilot/v1/join-sandbox` and
`/pilot/v1/enroll` (`valun-pilot/enroll/1`). `gitbills id [show]`, `gitbills id sign <MESSAGE>` and `gitbills id verify <PUBKEY> <MESSAGE> <SIGNATURE>` inspect,
sign and offline-verify messages. `gitbills id bind-github --login <GITHUB_LOGIN> [--gist <GIST_ID_OR_URL> | --create-gist] [--post]`
signs a `gitbills-github-bind/1` dual-control proof binding your local `secp256k1` keypair to a public GitHub Gist and
looks up your cold-start credit tier on `/pilot/v1/gitbills/bind-github`; `gitbills id verify-github [FILE|-]` verifies
binding proofs offline.

`gitbills endorse --to HANDLE --origin OWNER/REPO#N --target OWNER/REPO#M` signs a `valun-endorse/1` Bill-of-Exchange
hop (`--post` submits it to `/pilot/v1/endorse`). `gitbills endorse verify [FILE|-]` verifies single hops or multi-hop
chains offline (`secp256k1` Schnorr signatures, `prev_hop_sha256` links, expiry, `velocity_multiplier`, and circular
`loop_closed` par set-off).

`gitbills credit [HANDLE] [--json]` reads live circulating signed GitBills, closed par set-off loops, Acceptance House
underwriting (`22%` circuit breaker) and Proof-of-Work reserve locks from gitbills.com.

`gitbills bill post --repo OWNER/REPO --issue N [--amount INT] [--backing credit|portable_cover|pow_htlc] [--payment-hash HEX64] [--title TEXT] [--post]`
signs an atomic issue-to-merge `gitbills-bill/1` (`gitbills-bill-post/1`) bill (`--post` submits to `/pilot/v1/gitbills/bills`);
`gitbills bill claim <BILL_ID> --pr <OWNER/REPO#N | PR_URL | N> --commit <40_HEX_SHA> [--post]` signs a commit-pinned
`gitbills-bill-claim/1` merge claim (`/pilot/v1/gitbills/bills/claim`); `gitbills bill [list] [--repo OWNER/REPO] [--status open|claimed_merged]`
lists active and merge-settled bills; `gitbills bill scout-post | scout-claim | scout-list` posts, claims with a
`gitbills-attestation/1` proof, and lists Scout Verification Bills (`gitbills-scout-bill/1`);
`gitbills bill reveal-preimage <BILL_ID> --preimage <HEX64> [--post]` signs and verifies HTLC preimages
(`gitbills-htlc-reveal/1`, `sha256(preimage) == payment_hash`); and `gitbills bill verify [FILE|-]` verifies bills,
claims, scout bills, `{bill, claim}` and `{scout_bill, attestation}` bundles, and HTLC preimage reveals offline.

`gitbills attest [run] [--pr N|OWNER/REPO#N] [--trailer] [--post] [--claim-scout gbs_...] -- PROGRAM [ARGS...]` runs
`prove` and signs a diff-bound `gitbills-attestation/1` execution attestation and `GitBills-Attestation` git trailer;
`gitbills attest verify [FILE|-]` verifies JSON or commit trailer text offline; `gitbills attest list` queries live attestations.

`gitbills clear [status | solve <FILE|-> | verify <FILE|->] [--json]` solves and verifies deterministic multilateral
cycle-canceling par set-off batches (`gitbills-clearing-batch/1`) offline or reads live clearing status from gitbills.com.

## For agents, editors and containers

- [SKILL.md](../SKILL.md): `hermes skills install fitzss/gitbills`.
- [An MCP server](mcp.md): `gitbills mcp` serves preflight, policy, triage, standing, prove, verify_bill, credit, bills, attest and clear as tools.
- `gitbills preflight --claude-rule` prints a rule for `CLAUDE.md` or `AGENTS.md`.
- A [Claude Code hook](../integrations/claude-code/gitbills-preflight.md) denies opening a pull request unless the
  branch passes.
- A [VS Code, Cursor and Windsurf extension](../integrations/vscode/README.md) shows the branch's verdict in the
  status bar and copies the receipt.
- A devcontainer feature, `"ghcr.io/fitzss/gitbills/gitbills:0": {"version": "0.12.2"}`, installs that tag.

## SDK

`evaluatePreflight({diff, title, body, policy, repo, prNumber})` (`npm install github:fitzss/gitbills#v0.12.2`) and
`evaluate_preflight(diff, title=..., body=..., policy=...)` (`pip install gitbills==0.12.2`)
return the same `gitbills-preflight/1` report; shared vectors in [test/vectors](../test/vectors) hold them to it.
`parsePolicy` / `parse_policy` read an AGENTS.md text the same way in both, and `proveCheckout({cwd, base, command})` /
`prove_checkout(cwd, base, command)` return the same `gitbills-proof/1` proof. How git, files and the network are handled:
[security.md](security.md).

Tests: `node --test test/` and `python -B -m unittest discover -s python/tests` (more in [AGENTS.md](../AGENTS.md)).
