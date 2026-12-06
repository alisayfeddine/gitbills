# gitbills

**Security X-Ray, AGENTS.md policy, queue triage and contributor standing for GitHub pull requests.**
A CLI for contributors and their coding agents, a GitHub Action for maintainers. Zero dependencies: Node 18+ or
Python 3.10+, MIT.

```sh
npx --yes github:fitzss/gitbills#v0.1.0 preflight                             # Node
uvx --from git+https://github.com/fitzss/gitbills@v0.1.0 gitbills preflight    # Python: same answers, byte for byte
```

Both run the tagged release straight from this repository: npm and uv fetch tag `v0.1.0` from GitHub, nothing comes
from a registry. The `gitbills` names on npm and PyPI are not published yet, so never install `gitbills` by name from
either until this README says so. To keep it installed: `npm install --global --ignore-scripts github:fitzss/gitbills#v0.1.0`
or `pipx install git+https://github.com/fitzss/gitbills@v0.1.0`.

`preflight` reads your branch's diff and the base branch's `AGENTS.md`, decides in about a millisecond and **sends
nothing**. Exit `0`: open the pull request. Exit `1`: fix what it lists first. Exit `2`: it could not check (bad input,
or no base it can trust: pass `--base`).

## What it checks

**14 security rules** ([docs/rules.md](docs/rules.md)): leaked keys, Trojan Source, prompt injection, reverse shells,
download-to-shell pipes, workflow injection, command and SQL injection, `eval`, SSRF, path traversal, unsafe
deserialization, weakened TLS or CORS and npm lifecycle scripts, symlinks and submodules. Plus **slop heuristics** and
the repository's **AGENTS.md policy**. Code nobody can read (a binary or padded file that runs) blocks. Signals name
the rule, file, line and a one-line fix, never the matched text.

## Commands

- `gitbills preflight [--base REF | --diff FILE] [--title T] [--body-file F] [--markdown | --json]`: offline.
- `gitbills policy [PATH | OWNER/REPO] [--init [--write]]`: read, print or add the AGENTS.md policy section.
- `gitbills triage OWNER/REPO`, `gitbills receipt OWNER/REPO#N`, `gitbills standing LOGIN`: read gitbills.com.
- `gitbills vouch OWNER/REPO#N SHA [--scout] [--post]`: a vouch for one exact 40-hex commit (`--post` uses `gh`).

Without `--diff` or `--base`, `preflight` checks the working tree against the merge base with `upstream`'s, else
`origin`'s, default branch, and reads `AGENTS.md` as that base holds it. `--markdown` prints a two-line receipt for the
PR description. **Replace hub with bills**: `github.com/OWNER/REPO` -> `gitbills.com/OWNER/REPO`.

## GitHub Action

```yaml
on:
  pull_request_target:          # the workflow comes from the base branch, so a pull request cannot replace the gate
permissions: {contents: read, pull-requests: write, statuses: write}
jobs:
  gate:
    runs-on: ubuntu-latest
    steps:
      - uses: fitzss/gitbills@v0.1.0   # pin the release's commit SHA; never add a checkout of the pull request here
```

No checkout, no pull request code run: the diff is read through the API, pinned to its base and head commits, and
`AGENTS.md` and `VOUCHED.td` come from the base branch. A diff too large to read fails closed. More:
[docs/github-action.md](docs/github-action.md).

## Executable AGENTS.md

`gitbills policy --init --write` appends six lines that people and agents read, and that `preflight` and the Action
enforce:

```md
## Pull requests from agents
- Preflight: run `npx --yes github:fitzss/gitbills#v0.1.0 preflight --markdown` and paste its receipt into the PR body.
- Max files changed: 25
- Max lines changed: 800
- Tests: required for code changes
- Protected paths: .github/workflows/, LICENSE
```

Also read: `Issue link`, `AI disclosure`, `Dependencies: none`, `Vouch: required` and globs such as `**/*.pem`. A change
that edits `AGENTS.md` or `VOUCHED.td` under a policy is flagged.

## For agents, editors and containers

[SKILL.md](SKILL.md) (`hermes skills install fitzss/gitbills`); `gitbills preflight --claude-rule` for `CLAUDE.md`; a
[Claude Code hook](integrations/claude-code/gitbills-preflight.md) that denies opening a pull request unless the branch
passes; a devcontainer feature, `"ghcr.io/fitzss/gitbills/gitbills:0": {"version": "0.1.0"}`, that installs that tag.

## SDK

`evaluatePreflight({diff, title, body, policy, repo, prNumber})` (`npm install github:fitzss/gitbills#v0.1.0`) and
`evaluate_preflight(diff, title=..., body=..., policy=...)` (`pip install "git+https://github.com/fitzss/gitbills@v0.1.0"`)
return the same `gitbills-preflight/1` report; shared vectors in [test/vectors](test/vectors) hold them to it. How git,
files and the network are handled: [docs/security.md](docs/security.md).

Tests: `node --test test/` and `python -B -m unittest discover -s python/tests` (more in [AGENTS.md](AGENTS.md)).
MIT, see [LICENSE](LICENSE).
