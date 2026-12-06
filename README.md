# gitbills

**Security X-Ray, AGENTS.md policy, queue triage and contributor standing for GitHub pull requests.**
A CLI for contributors and their coding agents, a GitHub Action for maintainers. Zero dependencies: Node 18+ or
Python 3.10+, MIT.

```sh
npx --yes github:fitzss/gitbills preflight                              # Node
uvx --from git+https://github.com/fitzss/gitbills gitbills preflight     # Python: same answers, byte for byte
```

```text
GitBills preflight: blocked_security (gitbills-preflight/1, 0.41 ms, nothing sent)
  Grade C: security risk 35/100 from 14 rules; slop 0/100; AGENTS.md policy met
  2 file(s), +31 -4, diff sha256 9f2c...
  - critical security secret_leak/github_token in src/client.js line 12: Remove the credential from the change, ...
  Blocked: fix every critical and high security finding above, then run gitbills preflight again.
```

`preflight` reads your branch's diff and the repository's `AGENTS.md`, decides in about a millisecond and **sends
nothing**. Exit `0`: open the pull request. Exit `1`: fix what it lists first. Exit `2`: bad input.

## The 14 rules

| Rule | Catches |
|---|---|
| `secret_leak` | AWS, GitHub, Anthropic, OpenAI, Stripe, Slack, Google, npm and PyPI keys, PEM private keys, JWTs, hardcoded passwords |
| `trojan_source_bidi` | bidirectional control characters that make code read differently than it runs |
| `prompt_injection` | instruction-override text aimed at reviewing agents, zero-width and tag-character smuggling |
| `reverse_shell` | `/dev/tcp` shells, netcat `-e`, fifo pipes, socat exec, socket + dup2, PowerShell TCP clients |
| `curl_pipe_shell` | downloads piped into a shell or `Invoke-Expression` |
| `workflow_injection` | untrusted `${{ github.event.* }}` text in `run:`, head checkouts under `pull_request_target` |
| `command_injection` | shell commands built from strings and input |
| `dangerous_eval` | `eval`, `new Function`, `vm.run*`, string timers, Python `exec` |
| `sql_injection` | SQL built with templates, concatenation, f-strings or `%` |
| `ssrf` | request input choosing a fetch URL or a redirect, plain-http fetches |
| `path_traversal` | request input reaching file APIs, unfiltered `extractall`, diff paths escaping the repo or into `.git` |
| `unsafe_deserialization` | `pickle`, `marshal`, unsafe `yaml.load`, `unserialize`, Java object streams |
| `insecure_config` | TLS verification off, CORS wildcard with credentials, npm install hooks, unpinned actions |
| `symlink_or_submodule` | symbolic links (they can point outside the repo), submodule pointer changes |

Plus **slop heuristics** (AI scratch files, comment-only "fixes", skipped or deleted assertions, tautological tests,
spam signatures, leaked model refusals) and the repository's **AGENTS.md policy**. Code-sink patterns in tests and docs
and obvious placeholder keys are listed at `info` and never block. Signals name the rule, file, line and a one-line
fix, and never echo the matched text.

| Verdict | Exit | |
|---|---|---|
| `ready`, `review_recommended`, `empty_diff` | 0 | go (explain any medium finding in the PR body) |
| `blocked_policy`, `blocked_slop`, `blocked_security` | 1 | fix first |

## Commands

| Command | | Network |
|---|---|---|
| `gitbills preflight [--base REF \| --diff FILE] [--title T] [--body-file F] [--markdown \| --json]` | the 14 rules, slop and AGENTS.md on your branch | none |
| `gitbills policy [PATH \| OWNER/REPO] [--init [--write]]` | read, print or add the AGENTS.md policy section | `OWNER/REPO` only |
| `gitbills triage OWNER/REPO [--markdown \| --json]` | Ready for review, Needs vouch, Batch / defer, Attention required | gitbills.com |
| `gitbills receipt OWNER/REPO#N [--markdown]` | a pull request's commit-pinned receipt and badge | gitbills.com |
| `gitbills vouch OWNER/REPO#N SHA [--scout] [--post]` | a vouch for one exact 40-hex commit (`--post` uses `gh`) | `--post` only |
| `gitbills standing LOGIN` | merge receipts, Scout aval record, 22% circuit-breaker health | gitbills.com |

Without `--diff` or `--base`, `preflight` checks the working tree against the merge base with `origin`'s default
branch. `--markdown` prints a two-line receipt for the PR description with the `https://gitbills.com/OWNER/REPO/pull/N`
link (`--repo`, `--pr`). **Replace hub with bills**: `github.com/OWNER/REPO` -> `gitbills.com/OWNER/REPO`.

## GitHub Action

```yaml
on: [pull_request]
permissions: {contents: read, pull-requests: write}   # write only for the sticky comment
jobs:
  gate:
    runs-on: ubuntu-latest
    steps:
      - uses: fitzss/gitbills@v0.1.0
```

Fork-safe by construction: the diff is read through the API, nothing is checked out, no pull request code runs, and
`AGENTS.md` and `VOUCHED.td` come from the base branch. The default read-only token is enough. Standing, vouches and
every input: [docs/github-action.md](docs/github-action.md).

## Executable AGENTS.md

`gitbills policy --init --write` appends six lines that people and agents read, and that `preflight` and the Action
enforce:

```md
## Pull requests from agents
- Preflight: run `npx --yes github:fitzss/gitbills preflight --markdown` and paste its receipt into the PR body.
- Max files changed: 25
- Max lines changed: 800
- Tests: required for code changes
- Protected paths: .github/workflows/, LICENSE
```

Also read: `Issue link: required`, `AI disclosure: required`, `Dependencies: none`, `Vouch: required`, and globs such as
`**/*.pem`. Bullets it cannot read are listed, never guessed at.

## For agents, editors and containers

- **Skill** for OpenClaw (ClawHub), Hermes (`hermes skills install fitzss/gitbills`), Cursor, Windsurf and Claude
  Code: [SKILL.md](SKILL.md), also at [skills/gitbills/SKILL.md](skills/gitbills/SKILL.md).
- **Rule:** `gitbills preflight --claude-rule` prints four lines for `CLAUDE.md` or `AGENTS.md`.
- **Claude Code hook** that denies `gh pr create` while the branch is blocked:
  [integrations/claude-code](integrations/claude-code/gitbills-preflight.md).
- **Devcontainers and Codespaces:** `"features": {"ghcr.io/fitzss/gitbills/gitbills:0": {}}`
  ([devcontainer-features/src/gitbills](devcontainer-features/src/gitbills)).

## SDK

```js
import {evaluatePreflight} from 'gitbills';
const report = evaluatePreflight({diff, title, body, policy: agentsMd, repo: 'octo/repo', prNumber: 42});
```

```python
from gitbills import evaluate_preflight
report = evaluate_preflight(diff, title=title, body=body, policy=agents_md, repo='octo/repo', pr_number=42)
```

Both return the same `gitbills-preflight/1` report; shared vectors in [test/vectors](test/vectors) hold them to it.
How git, files and the network are handled: [docs/security.md](docs/security.md).

Tests: `node --test test/` and `python -B -m unittest discover -s python/tests` (more in [AGENTS.md](AGENTS.md)).
MIT, see [LICENSE](LICENSE).
