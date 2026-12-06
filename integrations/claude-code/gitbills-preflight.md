# GitBills preflight for Claude Code

Two pieces, use either or both.

## 1. The rule (CLAUDE.md or AGENTS.md)

Paste this into the repository's `AGENTS.md` (or your own `~/.claude/CLAUDE.md`). `gitbills preflight --claude-rule`
prints it with this repository's GitBills page added.

```md
## Pull request preflight (GitBills)
Before you open or update a pull request, run `npx --yes github:fitzss/gitbills preflight --base origin/main` from the repository root (`uvx --from git+https://github.com/fitzss/gitbills gitbills preflight` is the same check). It reads only the local diff and sends nothing.
If it exits with any status but 0 (1: blocked_security, blocked_slop or blocked_policy; 2: it could not check the change), fix what it reports and run it again: never open a pull request until it exits 0.
Paste what `npx --yes github:fitzss/gitbills preflight --markdown` prints into the pull request description.
```

## 2. The hook (denies `gh pr create` while the branch is blocked)

[`pre-pr-hook.mjs`](pre-pr-hook.mjs) is a `PreToolUse` hook. Any `Bash` call without `gh pr create` exits at once.
For `gh pr create` it runs the offline preflight on the branch (the `--base` the command names, else the merge base
with origin's default branch), in a few milliseconds, and denies the call when the verdict is blocked, telling Claude
exactly what to fix.

1. Install gitbills: `npm install --global gitbills` (or `npm install --save-dev gitbills` in the project).
2. Copy `pre-pr-hook.mjs` to `.claude/hooks/pre-pr-hook.mjs`.
3. Add to `.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [{"type": "command", "command": "node \"$CLAUDE_PROJECT_DIR/.claude/hooks/pre-pr-hook.mjs\""}]
      }
    ]
  }
}
```

The hook finds gitbills through `GITBILLS_SDK` (a path to `src/index.js`), then the project's `node_modules`, then the
global npm root. `GITBILLS_HOOK_BLOCK=security` blocks only `blocked_security` (leaked keys, bidi characters, prompt
injection and the other security rules) and lets slop and policy findings through. If gitbills cannot be found or
cannot run, the hook says so on stderr and lets the call run: it never blocks on its own failure.
