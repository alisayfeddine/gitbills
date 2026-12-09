# Installing the GitBills MCP server (for Cline and other agents)

GitBills needs no API key and no account. Its MCP server runs locally over stdio and serves ten tools: nine
read-only ones (`gitbills_preflight` and `gitbills_verify_bill` offline; `gitbills_policy`, `gitbills_triage`,
`gitbills_standing`, `gitbills_credit`, `gitbills_bills`, `gitbills_attest` and `gitbills_clear`), and `gitbills_prove`, which runs the test command you pass
(argv, no shell) in a temporary worktree: approve it like a shell command.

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
      "args": ["--from", "gitbills==0.7.0", "gitbills", "mcp"],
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
      "args": ["--yes", "gitbills@0.7.0", "mcp"],
      "disabled": false,
      "autoApprove": []
    }
  }
}
```

Or pin the tagged GitHub source directly with `"args": ["--yes", "github:fitzss/gitbills#v0.7.0", "mcp"]`.
On Windows, if the client cannot start `npx`, use `"command": "cmd"` with `"/c", "npx"` in front of the
other arguments.

## Optional

`GITHUB_TOKEN` (or `GH_TOKEN`) in the server's `env` raises GitHub's rate limits for `gitbills_triage` and
`gitbills_standing`. Nothing else is configurable, and `gitbills_preflight` and `gitbills_verify_bill` never
touch the network.

## Check it

List the tools of the `gitbills` server: there are ten. Then call `gitbills_policy` with `repo` set to
`fitzss/gitbills`: it answers that repository's AGENTS.md rules for agent pull requests.
