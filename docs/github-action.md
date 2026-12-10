# GitBills PR Gate (GitHub Action)

```yaml
# .github/workflows/gitbills.yml
name: GitBills PR Gate
on:
  pull_request_target:
    types: [opened, synchronize, reopened, edited]
  issue_comment:
    types: [created]          # re-checks when a maintainer comments /gitbills vouch <sha>
permissions:
  contents: read
  pull-requests: write        # optional: the sticky comment (read is enough for the job summary)
  statuses: write             # optional: the gitbills/pr-gate commit status
jobs:
  gate:
    # Comment runs only for vouch commands on pull requests; the gate checks the rest itself.
    if: github.event_name != 'issue_comment' || (github.event.issue.pull_request && contains(github.event.comment.body, ' vouch '))
    runs-on: ubuntu-latest
    steps:
      - uses: fitzss/gitbills@<40-hex commit of v0.12.1>   # v0.12.1
```

## Why `pull_request_target`, and how to keep it safe

- **Under `pull_request` the pull request supplies the workflow file.** A fork can keep the job's name and replace
  `uses: fitzss/gitbills@...` with `run: exit 0`, and a required check "GitBills PR Gate / gate" then passes. Under
  `pull_request_target` the workflow comes from the base branch, so the pull request cannot change the gate.
- **The gate never checks out or runs pull request code.** The diff, title and body come through the GitHub API as data,
  so the write token `pull_request_target` grants is never in reach of the pull request. Keep it that way: never add an
  `actions/checkout` of the pull request head (or `gh pr checkout`, or `git fetch ... pull/N`) to this job; the gate's
  own `workflow_injection` rule flags exactly that.
- **Pin the action by its full commit SHA**, with the version in a comment, as above.
- For a check no workflow change can remove, add a ruleset with "Require workflows to pass" pointing at this workflow on
  a protected branch, or require the `gitbills/pr-gate` commit status.

## How it stays safe

- **Policy from the base branch.** `AGENTS.md` and `VOUCHED.td` are read from the pull request's base branch, never
  from its head, so a pull request cannot relax its own rules; one that edits them is flagged (`policy_file_modified`).
  A base file over 256 KiB fails the run instead of being skipped.
- **Pinned to its commits.** The diff is `compare/<base sha>...<head sha>` for the head the event names. If the pull
  request moves while the gate runs, the run fails (the report would describe a commit nobody will merge) and the new
  head gets its own run.
- **Fails closed on what it cannot read.** A diff over 1 MiB, or one GitHub refuses or cuts short, is not scanned and
  the verdict is `blocked_policy` until a maintainer reviews it by hand. `on-too-large: review` makes it
  `review_recommended` instead; the AGENTS.md caps (from the pull request's own counts), tests and protected paths
  (from its file list, up to 3,000 files) still apply. Code that cannot be read (a binary `.js`, a line padded past
  8,192 characters in a workflow) is high and blocks.
- **No secrets.** The default `GITHUB_TOKEN` is enough. A fork's `pull_request` run gets a read-only token: the report
  then goes to the job summary instead of a comment, and the check still passes or fails.
- **Workflow commands are escaped.** File paths in annotations are escaped, and untrusted text in the summary sits in
  code spans, so nothing in a pull request can inject a workflow command, a mention or a link.
- **Comment runs are cheap to ignore.** An `issue_comment` run returns before any API call unless the comment is a vouch
  command from an owner, member or collaborator, or a `--scout` co-sign; it then needs the current head's SHA and, for a
  Scout, a `VOUCHED.td` listing. Its result is set as the `gitbills/pr-gate` status on the head commit.

## Standing

| Standing | When |
|---|---|
| `maintainer` | the author is an owner, or a member or collaborator GitHub reports with write access |
| `vouched` | the author is listed in `VOUCHED.td` (`login` or `app[bot]` vouches, `-login` denounces; the mitchellh/vouch format) |
| `vouched_commit` | a maintainer commented `/gitbills vouch <40-hex-sha>` for the current head commit |
| `scout_vouched` | a trusted Scout (a maintainer or a vouched login) commented `/gitbills vouch <sha> --scout` |
| `returning_contributor` | GitHub's own association |
| `bot` | a bot account `VOUCHED.td` does not list: `require-vouch` holds it like a newcomer |
| `newcomer` | none of the above; the summary links the commit and shows the exact vouch command |
| `denounced` | listed as `-login` in `VOUCHED.td`: blocked |

A vouch counts only for the commit it names: a new push needs a new vouch. Nobody can vouch for their own pull request,
and a member or collaborator without write access cannot vouch at all. The older command name gitbills.com receipts
print is accepted as well as `/gitbills vouch`. `require-vouch: true` (or `- Vouch: required`, or
`agents: vouched_only` / gitbills.com's `agents: vouch_required`, in `AGENTS.md`) holds `newcomer` and `bot` pull
requests as `blocked_policy`; a trusted Scout's co-sign (`scout_vouched`) lifts that hold unless `AGENTS.md` sets
`scout_vouches: disabled` (`maintainers_only`): then only a maintainer vouch does, and the summary says why
([agents-md.md](agents-md.md#scout_vouches)). `agents: maintainers_only` blocks every pull request except a
`maintainer`'s, a `vouched` login's and a `vouched_commit` ([agents-md.md](agents-md.md)). `VOUCHED.td` is keyed by
login: after a rename, update it.

## Inputs and outputs

| Input | Default | |
|---|---|---|
| `github-token` | `${{ github.token }}` | API token |
| `comment` | `auto` | sticky comment: `auto`, `true` (warn if it cannot), `false` |
| `fail-on` | `blocked` | fail on `blocked`, on anything but ready (`review`), or `never` |
| `on-too-large` | `block` | a diff too large to read: `block` (fail closed) or `review` |
| `policy-file` | `AGENTS.md` | read from the base branch |
| `vouch-file` | `.github/VOUCHED.td`, then `VOUCHED.td` | read from the base branch |
| `require-vouch` | `false` | hold first-time contributors and unlisted bots for a maintainer vouch |
| `pr-number` | | for `workflow_dispatch` runs |
| `prove-command` | `""` | optional local test command to run a two-worktree `FAIL -> PASS` proof and sign a `GitBills-Attestation` trailer (empty keeps zero-checkout API mode) |
| `prove-timeout` | `120` | timeout in seconds for `prove-command` (1 to 600) |
| `allow-fork-prove` | `false` | allow `prove-command` on external fork PRs (`false` skips fork PRs as `skipped_fork` for RCE protection) |
| `sandbox` | `auto` | sandbox mode for `prove-command`: `auto` (`bwrap --unshare-net` on Linux when available), `bwrap`, or `none` |
| `fail-on-tautological` | `true` | fail the PR gate (`blocked_slop`) when `prove-command` returns `tautological_test` |
| `require-linked-issue` | `false` | require a linked issue reference (`#123` or GitHub `/issues/123`) in the PR title or body (`missing_linked_issue`) |

Outputs: `verdict`, `risk-grade`, `risk-score`, `slop-score` (`?` when the diff was too large to scan), `standing`,
`head-sha`, `receipt-url`, `pr-badge-url`, `prove-verdict`, `attestation-id`, `attestation-trailer`. Annotations mark each critical, high and medium security finding on its line.
