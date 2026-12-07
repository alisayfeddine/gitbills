# Using gitbills

## Install

Every command names one release. Python takes it from PyPI, where this project publishes `gitbills`:
`uvx --from gitbills==0.2.2 gitbills` runs it once and `pipx install gitbills==0.2.2` keeps it installed. The npm name
is not published by this project, so Node takes the tagged release from GitHub: `npx --yes github:fitzss/gitbills#v0.2.2`
runs it once and `npm install --global --ignore-scripts github:fitzss/gitbills#v0.2.2` keeps it. Never install
`gitbills` from npm by name.

## preflight

Without `--diff` or `--base`, `preflight` checks the working tree against the merge base with `upstream`'s, else
`origin`'s, default branch, and reads `AGENTS.md` as that base holds it, so a change cannot relax its own policy.
`--markdown` prints a two-line receipt for the pull request description; `--json` prints the whole
`gitbills-preflight/1` report. Signals name the rule, file, line and a one-line fix, never the matched text, and code
nobody can read (a binary or padded file that runs) blocks.

What it checks: the [14 security rules](rules.md) (leaked keys, Trojan Source, prompt injection, reverse shells,
download-to-shell pipes, workflow injection, command and SQL injection, `eval`, SSRF, path traversal, unsafe
deserialization, weakened TLS or CORS and npm lifecycle scripts, symlinks and submodules), slop heuristics, and the
repository's [AGENTS.md policy](agents-md.md): file and line caps, tests, protected paths and globs such as `**/*.pem`,
issue links, AI disclosure, `Dependencies: none`, vouches and who may open agent pull requests. A change that edits
`AGENTS.md` or `VOUCHED.td` under a policy is flagged.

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

## For agents, editors and containers

- [SKILL.md](../SKILL.md): `hermes skills install fitzss/gitbills`.
- [An MCP server](mcp.md): `gitbills mcp` serves preflight, policy, triage and standing as tools.
- `gitbills preflight --claude-rule` prints a rule for `CLAUDE.md` or `AGENTS.md`.
- A [Claude Code hook](../integrations/claude-code/gitbills-preflight.md) denies opening a pull request unless the
  branch passes.
- A [VS Code, Cursor and Windsurf extension](../integrations/vscode/README.md) shows the branch's verdict in the
  status bar and copies the receipt.
- A devcontainer feature, `"ghcr.io/fitzss/gitbills/gitbills:0": {"version": "0.2.2"}`, installs that tag.

## SDK

`evaluatePreflight({diff, title, body, policy, repo, prNumber})` (`npm install github:fitzss/gitbills#v0.2.2`) and
`evaluate_preflight(diff, title=..., body=..., policy=...)` (`pip install gitbills==0.2.2`)
return the same `gitbills-preflight/1` report; shared vectors in [test/vectors](../test/vectors) hold them to it.
`parsePolicy` / `parse_policy` read an AGENTS.md text the same way in both. How git, files and the network are handled:
[security.md](security.md).

Tests: `node --test test/` and `python -B -m unittest discover -s python/tests` (more in [AGENTS.md](../AGENTS.md)).
