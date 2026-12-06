# GitBills PR Gate (GitHub Action)

```yaml
# .github/workflows/gitbills.yml
name: GitBills PR Gate
on:
  pull_request:
    types: [opened, synchronize, reopened, edited]
  issue_comment:
    types: [created]          # re-checks when a maintainer comments /gitbills vouch <sha>
permissions:
  contents: read
  pull-requests: write        # optional: the sticky comment (read is enough for the job summary)
jobs:
  gate:
    runs-on: ubuntu-latest
    steps:
      - uses: fitzss/gitbills@v0.1.0   # pin to the release's commit SHA in production
```

## How it stays safe

- **Fork-safe by construction.** The diff, title and body come through the GitHub API as data; nothing is checked out
  and no pull request code runs, so it is safe under `pull_request_target` as well.
- **Policy from the base branch.** `AGENTS.md` and `VOUCHED.td` are read from the pull request's base branch, never
  from its head, so a pull request cannot relax its own rules.
- **No secrets.** The default `GITHUB_TOKEN` is enough. A fork's `pull_request` run gets a read-only token: the report
  then goes to the job summary instead of a comment, and the check still passes or fails.
- **Workflow commands are escaped.** File paths in annotations are escaped, and untrusted text in the summary sits in
  code spans, so nothing in a pull request can inject a workflow command, a mention or a link.

## Standing

| Standing | When |
|---|---|
| `maintainer` | the author is an owner, member or collaborator |
| `vouched` | the author is listed in `VOUCHED.td` (`login` vouches, `-login` denounces; the mitchellh/vouch format) |
| `vouched_commit` | a maintainer commented `/gitbills vouch <40-hex-sha>` for the current head commit |
| `scout_vouched` | a trusted Scout (a maintainer or a vouched login) commented `/gitbills vouch <sha> --scout` |
| `returning_contributor`, `bot` | GitHub's own association |
| `newcomer` | none of the above; the summary shows the exact vouch command |
| `denounced` | listed as `-login` in `VOUCHED.td`: blocked |

A vouch counts only for the commit it names: a new push needs a new vouch. Nobody can vouch for their own pull request.
`require-vouch: true` (or `- Vouch: required` in `AGENTS.md`) holds `newcomer` pull requests as `blocked_policy`.

## Inputs and outputs

| Input | Default | |
|---|---|---|
| `github-token` | `${{ github.token }}` | API token |
| `comment` | `auto` | sticky comment: `auto`, `true` (warn if it cannot), `false` |
| `fail-on` | `blocked` | fail on `blocked`, on anything but ready (`review`), or `never` |
| `policy-file` | `AGENTS.md` | read from the base branch |
| `vouch-file` | `.github/VOUCHED.td`, then `VOUCHED.td` | read from the base branch |
| `require-vouch` | `false` | hold first-time contributors for a maintainer vouch |
| `pr-number` | | for `workflow_dispatch` runs |

Outputs: `verdict`, `risk-grade`, `risk-score`, `slop-score`, `standing`, `head-sha`, `receipt-url`.

Annotations mark each critical, high and medium security finding on its line in the Files tab. A diff over 1 MiB is not
scanned: the verdict is `review_recommended` and the summary says to review it by hand.
