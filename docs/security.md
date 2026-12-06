# Security model

- **Offline by default.** `preflight`, local `policy`, `policy --init` and `vouch` without `--post` make no network
  request. `triage`, `receipt`, `standing` and `policy OWNER/REPO` read gitbills.com and the GitHub API only.
- **No code from the checkout runs.** git is taken from an absolute `PATH` entry outside the checkout (never a planted
  `./git` or `node_modules/.bin/git`, which npx puts first), started without a shell, with `core.fsmonitor` off, lazy
  fetches off (`GIT_NO_LAZY_FETCH=1`), external diff and textconv drivers off, the checkout's own filter drivers
  neutralized, attributes read from the base commit, and `--` after every revision.
- **Links are not followed.** A `--diff` file or `AGENTS.md` that is a symbolic link or a junction is refused (exit 2).
- **Network answers are bounded.** Redirects are refused, requests time out (8 seconds), answers are read up to a byte
  cap, and server text is shown only as display text with control, bidi and zero-width characters marked `[U+XXXX]`.
  Vouch commands and receipt links are rebuilt from checked 40-hex SHAs, repositories and numbers, never echoed.
- **`vouch --post`** checks with `gh api` that the SHA is still the pull request's head, then runs
  `gh pr comment --body-file -` with the comment on stdin: no shell, no argument interpolation.
- **Secrets are never echoed.** A signal names a rule, a variant, a file and a line, never the matched text.
- **Linear time.** Every pattern is bounded; a hostile 600 KiB diff scans in tens of milliseconds, and lines past 8,192
  characters are flagged (`line_too_long`) and scanned up to that cap.
- **Zero dependencies.** Node's and Python's standard libraries only; `npm pack` and the wheel contain nothing else.
