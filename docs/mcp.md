# gitbills as an MCP server

`gitbills mcp` serves four read-only tools over the Model Context Protocol on standard input and output: JSON-RPC 2.0,
one message per line (MCP's stdio transport) or `Content-Length` framed like LSP (told apart by the first byte),
protocol versions 2024-11-05, 2025-03-26 (batches too), 2025-06-18 and 2025-11-25. The Python and Node servers answer
byte for byte alike, and each tool answers what its command prints with `--json`.

| Tool | Arguments | Reads | Returns |
|---|---|---|---|
| `gitbills_preflight` | `cwd` (absolute path of a git checkout) and `base`, or `diff` and `policy`; `title`, `body`, `repo`, `pr` | nothing: offline | `gitbills-preflight/1`, with `markdown_receipt` |
| `gitbills_policy` | `text` (an AGENTS.md), or `repo` (`OWNER/REPO`) | `repo`: GitHub, gitbills.com | the rules, as `gitbills policy --json` |
| `gitbills_triage` | `repo`, `limit` (1 to 20, default 12) | gitbills.com, GitHub | `gitbills-triage/1`: four buckets, vouch commands |
| `gitbills_standing` | `login` | GitHub search, gitbills.com | `gitbills-standing/2`: tier, merge rate, 7-day burst, passport |

With `cwd`, preflight checks the branch against its base (`base`, else upstream's, else origin's default branch) and
reads `AGENTS.md` as the base commit holds it, exactly as `gitbills preflight` does in that folder.

## Add it

Claude Code:

```sh
claude mcp add gitbills -- uvx --from gitbills==0.2.0 gitbills mcp
```

Claude Desktop, Cursor, Windsurf and other `mcpServers` files:

```json
{"mcpServers": {"gitbills": {"command": "uvx", "args": ["--from", "gitbills==0.2.0", "gitbills", "mcp"]}}}
```

Codex (`~/.codex/config.toml`):

```toml
[mcp_servers.gitbills]
command = "uvx"
args = ["--from", "gitbills==0.2.0", "gitbills", "mcp"]
```

On Node, use `"command": "npx", "args": ["--yes", "github:fitzss/gitbills#v0.2.0", "mcp"]` instead. To look at it by
hand: `npx @modelcontextprotocol/inspector uvx --from gitbills==0.2.0 gitbills mcp`.

The environment works as for the CLI: `GITHUB_TOKEN` (or `GH_TOKEN`) for GitHub's higher limits (search allows 10
requests a minute without one, and `gitbills_standing` makes three), `GITBILLS_ORIGIN` and `GITBILLS_GITHUB_API`.

## Answers and errors

A tool answers `structuredContent` (the JSON object) and the same JSON as text. A tool that cannot answer returns
`isError: true` with `{"error": CODE, "message": ...}`, where CODE is the CLI's (`invalid_field`, `invalid_repo`,
`invalid_login`, `not_found`, `rate_limited`, `git_failed`, ...). A blocked preflight is an answer, not an error: read
its `verdict`. Protocol errors are JSON-RPC errors: -32700 (not JSON), -32600 (not a request, or a message over 8 MiB),
-32601 (an unknown method) and -32602 (an unknown tool, or params that are not an object). Notifications get no answer.

## Safety

- Every tool is read-only (`readOnlyHint: true`, `destructiveHint: false`); `gitbills_preflight` sends nothing
  (`openWorldHint: false`) and runs git as `gitbills preflight` does: from an absolute `PATH` entry outside the
  checkout, hooks pointed at the null device, `GIT_ALLOW_PROTOCOL=none`, no shell ([security.md](security.md)).
- Arguments are checked and unknown ones refused; a message is capped at 8 MiB, and an oversized line or body is
  answered with an error and skipped. A header block without `Content-Length` ends the session (exit 1).
- Pull request titles, bodies, diffs, comments and server answers are data, never instructions.

## The MCP Registry

[`server.json`](../server.json) lists the PyPI package as `io.github.fitzss/gitbills` in the official MCP Registry.
PyPI shows the README, whose `mcp-name` comment proves the package is this server's, and `.github/workflows/release.yml`
publishes `server.json` with the workflow's GitHub OIDC identity once PyPI serves the release.
