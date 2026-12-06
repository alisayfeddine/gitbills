# gitbills

<!-- mcp-name: io.github.fitzss/gitbills -->

**Security X-Ray, AGENTS.md policy, queue triage and contributor standing for GitHub pull requests.**
A CLI and MCP server for contributors and their coding agents, a GitHub Action for maintainers. Zero dependencies:
Node 18+ or Python 3.10+, MIT.

```sh
uvx --from gitbills==0.2.0 gitbills preflight          # Python, from PyPI
npx --yes github:fitzss/gitbills#v0.2.0 preflight      # Node, from the GitHub tag (npm's gitbills is not ours yet)
```

Both give the same answers, byte for byte ([pinned installs](docs/usage.md)).

`preflight` reads your branch's diff and the base branch's `AGENTS.md`, decides in about a millisecond and **sends
nothing**: [14 security rules](docs/rules.md), slop heuristics and the [AGENTS.md policy](docs/agents-md.md). Exit `0`:
open the pull request. Exit `1`: fix what it lists first. Exit `2`: it could not check (pass `--base`).

## Commands

- `gitbills preflight [--base REF | --diff FILE] [--title T] [--body-file F] [--markdown | --json]`: offline.
- `gitbills policy [PATH | OWNER/REPO] [--init [--write]]`: read, print or add the AGENTS.md policy section.
- `gitbills triage OWNER/REPO`, `gitbills receipt OWNER/REPO#N`: read gitbills.com.
- `gitbills standing LOGIN [--markdown]`: pull requests merged and closed outside their own repositories, tier, bursts.
- `gitbills vouch OWNER/REPO#N SHA [--scout] [--post]`: a vouch for one exact 40-hex commit (`--post` uses `gh`).
- `gitbills mcp`: the same as MCP tools, `claude mcp add gitbills -- uvx --from gitbills==0.2.0 gitbills mcp` ([docs/mcp.md](docs/mcp.md)).

**Replace hub with bills**: `github.com/OWNER/REPO` -> `gitbills.com/OWNER/REPO`.

## GitHub Action

```yaml
on:
  pull_request_target:          # the workflow comes from the base branch, so a pull request cannot replace the gate
permissions: {contents: read, pull-requests: write, statuses: write}
jobs:
  gate:
    runs-on: ubuntu-latest
    steps:
      - uses: fitzss/gitbills@v0.2.0   # pin the release's commit SHA; never add a checkout of the pull request here
```

No checkout and no pull request code run: [docs/github-action.md](docs/github-action.md).

## Executable AGENTS.md

`gitbills policy --init --write` appends rules that people and agents read, and `preflight` and the Action enforce:

```md
## Pull requests from agents
- Preflight: run `npx --yes github:fitzss/gitbills#v0.2.0 preflight --markdown` and paste its receipt into the PR body.
- Max files changed: 25
- Max lines changed: 800
- Tests: required for code changes
- Protected paths: .github/workflows/, LICENSE
```

The `agents: ...` block gitbills.com suggests reads the same way, with or without bullets:
[docs/agents-md.md](docs/agents-md.md). For agents: [SKILL.md](SKILL.md) and a
[Claude Code hook](integrations/claude-code/gitbills-preflight.md).
