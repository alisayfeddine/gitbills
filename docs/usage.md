# Using gitbills

## Install

Every command runs a tagged release from GitHub, never a registry name (`gitbills` is not published on npm or PyPI yet):
`npx --yes github:fitzss/gitbills#v0.1.1` and `uvx --from git+https://github.com/fitzss/gitbills@v0.1.1 gitbills` run it
once; `npm install --global --ignore-scripts github:fitzss/gitbills#v0.1.1` or
`pipx install git+https://github.com/fitzss/gitbills@v0.1.1` keep it installed.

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

## For agents, editors and containers

- [SKILL.md](../SKILL.md): `hermes skills install fitzss/gitbills`.
- `gitbills preflight --claude-rule` prints a rule for `CLAUDE.md` or `AGENTS.md`.
- A [Claude Code hook](../integrations/claude-code/gitbills-preflight.md) denies opening a pull request unless the
  branch passes.
- A devcontainer feature, `"ghcr.io/fitzss/gitbills/gitbills:0": {"version": "0.1.1"}`, installs that tag.

## SDK

`evaluatePreflight({diff, title, body, policy, repo, prNumber})` (`npm install github:fitzss/gitbills#v0.1.1`) and
`evaluate_preflight(diff, title=..., body=..., policy=...)` (`pip install "git+https://github.com/fitzss/gitbills@v0.1.1"`)
return the same `gitbills-preflight/1` report; shared vectors in [test/vectors](../test/vectors) hold them to it.
`parsePolicy` / `parse_policy` read an AGENTS.md text the same way in both. How git, files and the network are handled:
[security.md](security.md).

Tests: `node --test test/` and `python -B -m unittest discover -s python/tests` (more in [AGENTS.md](../AGENTS.md)).
