# Executable AGENTS.md

`preflight`, `gitbills policy` and the GitHub Action read one section of `AGENTS.md`, as the base branch holds it: from
the first level-2 or level-3 heading named `Pull requests from agents`, `Agent pull requests`, `GitBills` or
`GitBills policy` (the four gitbills.com reads, in any case, with an optional closing `:` or `#`s) up to the next
heading of the same or a higher level. gitbills also takes `Pull request from agents`, `Pull requests from AI agents`
and `AI agent pull requests`, which gitbills.com does not: where both should read the section, use one of the four
names, plain. Each rule is one `key: value` line, with or without a leading `- `, `* ` or `+ `.
Both dialects are read: this tool's (`Max lines changed: 800`) and the one gitbills.com suggests
(`gitbills-agents-policy/1`), so this block works with the CLI, the Action and the site alike:

```md
## Pull requests from agents
- agents: allowed_with_preflight
- max_open_prs_per_author: 2
- max_diff_lines: 800
- require_linked_issue: true
- require_disclosure: true
- require_tests_for_code: true
- commercial_vendor_prs: require_vouch
- scout_vouches: allow
```

`gitbills policy` prints what it read; `gitbills policy OWNER/REPO` puts gitbills.com's reading of the same file beside it.

## Lines

- **Keys** are read in any case, with spaces, `-` or `_` between the words, and with Markdown emphasis or backticks
  around them: `Max diff lines`, `max-diff-lines`, `max_diff_lines`, `**max_diff_lines**` and `` `max_diff_lines` ``
  are one key.
- **Bullets** are always read: a bullet that names no rule, or a value a rule cannot take, is listed as `Not read` (shown,
  never enforced). A **plain line** counts when it starts, at most 3 spaces in, with a key-like word and a colon; a bare
  link (`https://...`) and prose without such a colon are skipped.
- **Examples are not rules**: lines inside fenced code blocks, inside HTML comments (`<!--` to `-->`), and plain lines
  indented 4 spaces or more (Markdown code) are never read.
- **Values** keep their words (`Tests: required for code changes`). A choice (`agents`, `commercial_vendor_prs`,
  `scout_vouches`) is read whole, in any case, with spaces or `-` as `_`, without quotes, backticks, a `(note)`, a
  `# comment` or a final period: `agents: Maintainers only (we review by hand).` is `maintainers_only`. A value neither
  dialect takes (`agents: no restrictions`) is `Not read`, never guessed.
- A key given twice keeps its last value; `Protected paths` lines add up.

## Rules

| Key (other names) | Value | Enforced by |
|---|---|---|
| `preflight` | a preflight receipt is expected unless the value starts with `optional`, `no`, `never`, `off` or `false` | read and shown |
| `max_files_changed` (`max_changed_files`, `max_files`) | a whole number from 1; `null`, `none`, `unlimited` or `~` for no limit | preflight, Action |
| `max_lines_changed` (`max_diff_lines`, `max_changed_lines`, `max_lines`) | as above: added plus removed lines | preflight, Action |
| `tests` (`require_tests_for_code`, `require_tests`, `tests_required`) | `required`, `true`, `yes`, `must`...; `optional`, `false`, `no` | preflight, Action |
| `protected_paths` (`forbidden_paths`, `do_not_touch`) | folders (`dir/`), files and globs (`**/*.pem`), comma-separated | preflight, Action |
| `issue_link` (`require_linked_issue`, `linked_issue`) | as `tests` | preflight (given a title or body), Action |
| `ai_disclosure` (`require_disclosure`, `disclose_ai`, `disclosure`) | as `tests` | preflight (given a body), Action |
| `dependencies` (`new_dependencies`, `runtime_dependencies`) | `none`, `no new`, `forbidden`...: no new runtime dependency | preflight, Action |
| `vouch` (`first_time_contributors`) | `required`: newcomers and unlisted bots wait for a maintainer vouch | Action |
| `agents` (`agent_prs`, `ai_prs`) | see below | preflight, Action |
| `max_open_prs_per_author` (`max_open_prs`) | a whole number from 1, or no limit | read and shown |
| `commercial_vendor_prs` (`vendor_prs`) | `allow`, `require_vouch`, `require_bond` or `reject` | read and shown |
| `scout_vouches` | `allow`, or `maintainers_only` (gitbills.com writes `disabled`): see below | Action |

`max_open_prs_per_author` and `commercial_vendor_prs` need facts only gitbills.com has (an author's open pull requests,
whether a pull request promotes a product), so gitbills reads and shows them, and its own checks leave them to the site.
gitbills.com takes `max_diff_lines` from 10 to 10,000 and `max_open_prs_per_author` up to 20; gitbills enforces any cap
from 1.

Other words a choice takes: `commercial_vendor_prs` reads `allowed` as `allow`, `vouch_required` as `require_vouch`,
`bond_required` as `require_bond` and `rejected` as `reject`; `scout_vouches` reads `allowed` as `allow` and `disabled`
as `maintainers_only`.

## agents

| Value | Also written | Effect |
|---|---|---|
| `allowed` | `welcome` (gitbills.com), `open`, `allow`, `yes`, `true` | none |
| `allowed_with_preflight` | `preflight`, `with_preflight`, `require_preflight` | `preflight` is expected, unless the section sets `preflight` itself |
| `vouched_only` | `vouch_required` (gitbills.com), `require_vouch`, `vouched` | `vouch: required`, unless the section sets `vouch` itself: the Action holds newcomers and unlisted bots for a maintainer vouch (or a Scout co-sign, as `scout_vouches` allows) |
| `maintainers_only` | `none`, `closed`, `no`, `false`, `disallow`, `forbidden` | `agents_maintainers_only` (high, `blocked_policy`) |

The offline preflight cannot tell who will open the pull request, so under `agents: maintainers_only` it reports
`agents_maintainers_only` for every change. The Action can tell: it lets a maintainer, a login `VOUCHED.td` lists and a
commit a maintainer vouched for (`/gitbills vouch <sha>`) through, and blocks everyone else. A Scout co-sign is not a
maintainer vouch.

## scout_vouches

A Scout co-signs a commit with `/gitbills vouch <sha> --scout`; the Action counts the co-sign of a maintainer or a login
`VOUCHED.td` lists. Under `allow` (gitbills.com's default, and what a section without the line means), that co-sign
meets a vouch rule (`vouch: required`, `agents: vouched_only` or the Action's `require-vouch` input) as a maintainer
vouch does. Under `maintainers_only` (`disabled`) it counts for nothing: a newcomer or an unlisted bot waits for a
maintainer's `/gitbills vouch <sha>` or a `VOUCHED.td` listing, and the summary says AGENTS.md disables Scout co-signs.
The `standing` output still reads `scout_vouched`, and a returning contributor, whom a vouch rule never holds, still
passes. A Scout co-sign never lifts `agents: maintainers_only`.
