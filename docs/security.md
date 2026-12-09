# Security model

- **Offline by default.** `preflight`, `id init` (without `--register`), `id sign`, `id verify`, `id bind-github`
  (without `--create-gist` or `--post`), `id verify-github`, `endorse` (without `--post`), `endorse verify`,
  `attest run` (without `--post` or `--claim-scout`), `attest verify`,
  `bill post` (without `--post`), `bill claim` (without `--post`), `bill scout-post` (without `--post`),
  `bill scout-claim` (without `--post`), `bill reveal-preimage` (without `--post`), `bill verify`,
  `clear solve`, `clear verify`, local
  `policy`, `policy --init` and `vouch` without `--post` make no network request.
  `triage`, `receipt`, `standing`, `attest list`, `bill [list]`, `bill scout-list`, `clear [status]`, `credit` and `policy OWNER/REPO` read gitbills.com and the GitHub API only
  (`standing`: three public searches and the passport). `preflight --author` adds that standing lookup and nothing else.
- **Local agent keys stay local (`0700` / `0600`).** `gitbills id init` writes `${GITBILLS_HOME || ~/.gitbills}/identity.json`
  with parent mode `0700`, file mode `0600`, `O_CREAT|O_EXCL` (or atomic sibling rename on `--force`), and `lstat`
  symlink/junction refusal; `secret_key` is never printed to stdout or stderr by any command or MCP tool.
- **The MCP server is read-only, but for `gitbills_prove`.** `gitbills mcp` answers on standard input and output
  only. `gitbills_prove` runs the command it is given (argv, never a shell) as `prove` does, and is marked
  `readOnlyHint: false` so that clients ask first. The other tools are read-only:
  `gitbills_preflight` runs offline exactly as `preflight` does (an absolute `cwd`, the same hardened git) and the
  others make the requests their commands make. Arguments are checked and unknown ones refused, a message is capped at
  8 MiB (an oversized line or body is answered with an error and skipped), and nothing it reads becomes an instruction.
- **Installed from a pinned release.** Every command this project prints or plants (the AGENTS.md block, the CLAUDE.md
  rule, the receipt, the hook, the devcontainer feature, `server.json`) runs PyPI's `gitbills==0.10.2` (published by this
  project), `github:fitzss/gitbills#v0.10.2` or `git+https://github.com/fitzss/gitbills@v0.10.2`, never an unpinned
  registry name. Releases are built and tested in a job without an OIDC token, from hash-pinned build tools, and
  published as those exact files with `--ignore-scripts`.
- **`prove` runs only the command you name.** Twice, in a detached worktree under the system's temporary folder that
  git populates (hooks off, literal pathspecs), never in the checkout; the worktree is removed and pruned whatever
  happens. Variables named like credentials and every `GIT_*` variable are kept from the command, those values and
  the scanner's secret patterns are redacted from its output, each run is killed with its process group (on Windows
  its process tree) at the timeout, and a change that preflight blocks never runs.
- **No code from the checkout runs** (but the tests `prove` is told to run). git is taken from an absolute `PATH` entry outside the checkout (never a planted
  `./git` or `node_modules/.bin/git`, which npx puts first) and run in the checkout's top folder without a shell, with
  `core.fsmonitor` off, hooks pointed at the null device, no index refresh, `GIT_NO_LAZY_FETCH=1` and
  `GIT_ALLOW_PROTOCOL=none` (no fetch, even on a git that predates the first, whatever `protocol.*.allow` says),
  external diff and textconv drivers off, submodules shown as one line (`--submodule=short`, also inherited by any
  child git, so a submodule's own `diff.external` never runs), `--no-relative`, the checkout's own filter drivers
  neutralized, attributes read from the base commit, and `--` after every revision. The Python twin reads git's output
  in chunks and kills it at the byte cap or the 60-second timeout.
- **The base sets the rules.** In git mode `AGENTS.md` is read from the base commit (`git cat-file`, never a symbolic
  link), not from the change under test; a change that edits `AGENTS.md` or `VOUCHED.td` under a policy is flagged. The
  base is `upstream` before `origin`; one that cannot be found, or that already holds HEAD, exits 2 instead of passing
  an empty diff.
- **Nothing unreadable passes.** Lines past 8,192 characters are scanned in overlapping windows; a binary or padded file
  that runs (code, scripts, workflows, manifests) is high. The Action blocks a diff it cannot read in full, pins it to
  its base and head commits, and fails when the pull request moves during the run. The Claude Code hook denies the call
  when it cannot check, and never loads code from the project.
- **Links are not followed.** A `--diff` file, `--body-file` or `AGENTS.md` that is a symbolic link or a junction (the
  file, or a folder below the working folder) is refused (exit 2); the file opened must have the device and inode that
  were checked. `--diff` mode reads no git metadata, and a `.git` file's `gitdir:` is never followed to a UNC or device
  path.
- **Network answers are bounded.** Redirects are refused, every request has one total deadline (8 seconds by default),
  answers are read up to a byte cap, and server text is shown only as display text with control, bidi and zero-width
  characters marked `[U+XXXX]`. Vouch commands and receipt links are rebuilt from checked 40-hex SHAs, repositories and
  numbers, never echoed, and each vouch command comes with the link to the commit it names. `policy OWNER/REPO` takes
  the rules from GitHub, never from a copy served by a third party.
- **`vouch --post`** checks with `gh api` that the SHA is still the pull request's head, then runs
  `gh pr comment --body-file -` with the comment on stdin: no shell, no argument interpolation.
- **Secrets are never echoed.** A signal names a rule, a variant, a file and a line, never the matched text.
- **Linear time.** Every pattern is bounded and every path is folded once; a hostile 600 KiB diff scans in tens of
  milliseconds.
- **Zero dependencies.** Node's and Python's standard libraries only; `npm pack` and the wheel contain nothing else.
