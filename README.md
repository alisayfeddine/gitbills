# gitbills

<!-- mcp-name: io.github.fitzss/gitbills -->

**Pre-flight and prove pull requests before `gh pr create` -- so maintainers merge instead of insta-closing.**
Checks your diff in `<1ms` (14 security rules, slop tripwires, `AGENTS.md` policy) and proves your regression test **fails on base and passes on HEAD** in a clean temporary git worktree. Zero dependencies, offline, Python 3.10+ or Node 18+, MIT.

```sh
uvx --from gitbills==0.3.0 gitbills preflight                         # <1ms offline security + slop + AGENTS.md check
uvx --from gitbills==0.3.0 gitbills prove -- pytest tests/test_fix.py # clean worktree: must fail on base, pass on HEAD
claude mcp add gitbills -- uvx --from gitbills==0.3.0 gitbills mcp    # stdio MCP for Claude Code, Cursor, Cline, Windsurf
gh extension install fitzss/gh-bills                                  # maintainer terminal cockpit: gh bills & gh bills 123
npx --yes github:fitzss/gitbills#v0.3.0 preflight                     # Node 18+ zero-install alternative
```

Node and Python give the same answers, byte for byte ([docs/usage.md](docs/usage.md), [14 security rules](docs/rules.md), [AGENTS.md policy](docs/agents-md.md)). Exit `0`: open the PR. Exit `1`: fix what it lists. Exit `2`: pass `--base`.

## Commands

- `gitbills preflight [--base REF | --diff FILE] [--title T] [--body-file F] [--markdown | --json]`: offline.
- `gitbills prove [--base REF] -- PROGRAM [ARGS...]`: the change's tests must fail without it and pass with it.
- `gitbills policy [PATH | OWNER/REPO] [--init [--write]]`: read, print or add the AGENTS.md policy section.
- `gitbills triage OWNER/REPO`, `gitbills receipt OWNER/REPO#N`: read gitbills.com.
- `gitbills standing LOGIN [--markdown]`: pull requests merged and closed outside their own repositories, tier, bursts.
- `gitbills vouch OWNER/REPO#N SHA [--scout] [--post]`: a vouch for one exact 40-hex commit (`--post` uses `gh`).
- `gitbills mcp`: the same as MCP tools, `claude mcp add gitbills -- uvx --from gitbills==0.3.0 gitbills mcp` ([docs/mcp.md](docs/mcp.md)).

**Replace hub with bills**: `github.com/OWNER/REPO` -> `gitbills.com/OWNER/REPO` ([extension/](extension/) or
[gitbills.com/github.user.js](https://gitbills.com/github.user.js)). pre-commit (`rev: v0.3.0`): `gitbills-preflight`
and `gitbills-policy`. VS Code, Cursor and Windsurf: the branch's verdict in the status bar
([integrations/vscode/](integrations/vscode/)). Contributing: [CONTRIBUTING.md](CONTRIBUTING.md).

## MCP directories

[![fitzss/gitbills MCP server](https://glama.ai/mcp/servers/fitzss/gitbills/badges/score.svg)](https://glama.ai/mcp/servers/fitzss/gitbills)

`gitbills mcp` is `io.github.fitzss/gitbills` in the
[MCP Registry](https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.fitzss/gitbills) and on
[Glama](https://glama.ai/mcp/servers/fitzss/gitbills) ([llms-install.md](llms-install.md)).

## GitHub Action

```yaml
on:
  pull_request_target:          # the workflow comes from the base branch, so a pull request cannot replace the gate
permissions: {contents: read, pull-requests: write, statuses: write}
jobs:
  gate:
    runs-on: ubuntu-latest
    steps:
      - uses: fitzss/gitbills@v0.3.0   # pin the release's commit SHA; never add a checkout of the pull request here
```

No checkout and no pull request code run (or use `pull_request` with `permissions: {contents: read}` and `comment: 'false'` for a zero-write `$GITHUB_STEP_SUMMARY` Maintainer Cockpit): [docs/github-action.md](docs/github-action.md).

## Executable AGENTS.md

`gitbills policy --init --write` appends rules that people and agents read, and `preflight` and the Action enforce:

```md
## Pull requests from agents
- Preflight: run `npx --yes github:fitzss/gitbills#v0.3.0 preflight --markdown` and paste its receipt into the PR body.
- Max files changed: 25
- Max lines changed: 800
- Tests: required for code changes
- Protected paths: .github/workflows/, LICENSE
```

The `agents: ...` block gitbills.com suggests reads the same way, with or without bullets:
[docs/agents-md.md](docs/agents-md.md). For agents: [SKILL.md](SKILL.md) and a
[Claude Code hook](integrations/claude-code/gitbills-preflight.md).
