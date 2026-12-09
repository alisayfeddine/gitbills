# Installing the GitBills MCP server (for Cline and other agents)

GitBills needs no API key and no account. Its MCP server runs locally over stdio and serves eighteen tools:
`gitbills_preflight` and `gitbills_verify_bill` offline, plus `gitbills_policy`, `gitbills_triage`,
`gitbills_standing`, `gitbills_prove`, `gitbills_credit`, `gitbills_bills`, `gitbills_attest`, `gitbills_clear`,
`gitbills_challenge`, `gitbills_scout`, `gitbills_worker_feed`, `gitbills_par_scorecard`, `gitbills_observatory`,
`gitbills_verify_request`, `gitbills_house` and `gitbills_agent_index`. Tools that execute
local tests (`gitbills_prove`, `gitbills_challenge`, `gitbills_scout`, `gitbills_worker_feed`) only run explicit
caller-supplied commands in temporary git worktrees: approve them like a shell command.

## Requirements

One of:

- `uv` (it provides `uvx`) with Python 3.10 or newer: https://docs.astral.sh/uv/
- Homebrew on macOS or Linux (`brew install fitzss/tap/gitbills`)
- Node.js 18 or newer (it provides `npx`)
- Docker (`docker build -t gitbills-mcp .` with the root `Dockerfile`)

## Configure the MCP server

Add this entry to the client's MCP settings file (for Cline, `cline_mcp_settings.json`):

```json
{
  "mcpServers": {
    "gitbills": {
      "command": "uvx",
      "args": ["--from", "gitbills==0.10.3", "gitbills", "mcp"],
      "disabled": false,
      "autoApprove": []
    }
  }
}
```

Without `uv`, use Node:

```json
{
  "mcpServers": {
    "gitbills": {
      "command": "npx",
      "args": ["--yes", "gitbills@0.10.3", "mcp"],
      "disabled": false,
      "autoApprove": []
    }
  }
}
```

Or pin the tagged GitHub source directly with `"args": ["--yes", "github:fitzss/gitbills#v0.10.3", "mcp"]`.
On Windows, if the client cannot start `npx`, use `"command": "cmd"` with `"/c", "npx"` in front of the
other arguments.

## Optional

`GITHUB_TOKEN` (or `GH_TOKEN`) in the server's `env` raises GitHub's rate limits for `gitbills_triage` and
`gitbills_standing`. Nothing else is configurable, and `gitbills_preflight` and `gitbills_verify_bill` never
touch the network.

## Check it

List the tools of the `gitbills` server: there are eighteen. Then call `gitbills_policy` with `repo` set to
`fitzss/gitbills`: it answers that repository's AGENTS.md rules for agent pull requests.
