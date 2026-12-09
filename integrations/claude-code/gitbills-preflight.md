# GitBills preflight for Claude Code

Two pieces, use either or both.

## 1. The rule (CLAUDE.md or AGENTS.md)

Paste this into the repository's `AGENTS.md` (or your own `~/.claude/CLAUDE.md`). `gitbills preflight --claude-rule`
prints it with this repository's GitBills page added.

```md
## Pull request preflight (GitBills)
Before you open or update a pull request, run `npx --yes github:fitzss/gitbills#v0.10.1 preflight --base origin/main` from the repository root (`uvx --from gitbills==0.10.1 gitbills preflight` is the same check). It reads only the local diff and sends nothing.
If it exits with any status but 0 (1: blocked_security, blocked_slop or blocked_policy; 2: it could not check the change), fix what it reports and run it again: never open a pull request until it exits 0.
Paste what `npx --yes github:fitzss/gitbills#v0.10.1 preflight --markdown` prints into the pull request description.
```

`github:fitzss/gitbills#v0.10.1` is the tagged release on GitHub: npx fetches exactly that tag, never a registry name
(`gitbills` on npm is not published by this project; never install it from npm by name). `gitbills==0.10.1` is the same
release on PyPI.

## 2. The hook (denies opening a pull request unless the branch passes)

[`pre-pr-hook.mjs`](pre-pr-hook.mjs) is a `PreToolUse` hook. A `Bash` call that does not open a pull request exits at
once. For `gh pr create` or `gh pr new` (any spelling: `/usr/bin/gh`, `gh.exe`, `'gh'`, flags in between),
`gh api .../pulls` and `hub pull-request`, it runs the offline preflight on the branch (the `--base` the command names,
tried on `upstream` first, else the merge base with upstream's or origin's default branch) and denies the call unless
the verdict passes, telling Claude what to fix. File paths in that message sit in code spans, cut at 80 characters, and
are called data, not instructions.

1. Install gitbills outside the project: `npm install --global --ignore-scripts github:fitzss/gitbills#v0.10.1`.
2. Copy `pre-pr-hook.mjs` to `.claude/hooks/pre-pr-hook.mjs`.
3. Add to `.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|mcp__.*__create_pull_request",
        "hooks": [{"type": "command", "command": "node \"$CLAUDE_PROJECT_DIR/.claude/hooks/pre-pr-hook.mjs\""}]
      }
    ]
  }
}
```

The second pattern covers a GitHub MCP server's create-PR tool (`mcp__github__create_pull_request`); its `base` is used
like `--base`.

The hook loads gitbills only from `GITBILLS_SDK` (a path to its `src/index.js`) or npm's global folder (beside Node, or
`%APPDATA%\npm` on Windows), and only from a path outside the project, the hook's working folder and
`CLAUDE_PROJECT_DIR`: a project's own `src/`, its `node_modules` and anything planted in the checkout never run. It
starts no shell and no npm. With a custom npm prefix (nvm, Volta), set `GITBILLS_SDK` in your user settings.

It fails closed: when gitbills is not found, or the preflight cannot check the branch (git missing, a diff over 1 MiB,
a base it cannot tell), the call is denied with the reason. `GITBILLS_HOOK_FAIL_OPEN=1` lets such calls through with a
note on stderr. `GITBILLS_HOOK_BLOCK=security` blocks only `blocked_security` and lets slop and policy findings through.

The hook is advisory, not a security boundary: an agent that wants to can still open a pull request some other way
(a script, an alias, a GitHub MCP tool). Pair it with the GitHub Action, which checks every pull request on the server.
