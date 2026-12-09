# Contributing to gitbills

gitbills checks pull requests before anyone has to read them, and this repository runs on the same checks:
every pull request carries a preflight receipt, every change keeps Node and Python in step, and every merge
becomes a commit-pinned record on its author's GitBills passport.

- The open queue, sorted: https://gitbills.com/fitzss/gitbills
- Starter work: issues labeled `good first issue` and `co-sign-sprint`
- The rules people and agents follow here: [AGENTS.md](AGENTS.md)

## For builders

1. Comment on the issue you take, so two people do not build the same thing.
2. Set up Node 18+ and Python 3.10+. There is nothing else to install: both engines use the standard library
   only, and this repository's policy blocks a pull request that adds a runtime dependency.
3. Keep the engines in step. Node (`src/`, `bin/`) and Python (`python/gitbills/`) give the same answers, byte
   for byte: change both, and run `node scripts/regen_golden.mjs` only after an intended behavior change. An
   integration under `integrations/` may use one runtime.
4. Run both test suites:

   ```sh
   node --test test/
   python -B -m unittest discover -s python/tests
   ```

   They check the whole tree too: plain ASCII in every file, every install command pinned to the release
   (`gitbills==0.10.0`, `#v0.10.0`), and no file that trips the 14 security rules.
5. Run preflight from the repository root on your branch. It is offline and sends nothing:

   ```sh
   uvx --from gitbills==0.10.0 gitbills preflight --markdown
   npx --yes github:fitzss/gitbills#v0.10.0 preflight --markdown
   ```

   Exit 0: open the pull request. Exit 1: fix every finding it lists and run it again. Exit 2: it could not
   check; pass `--base origin/main` (or `--base upstream/main` in a fork).
6. Paste the receipt it prints into the pull request body, and link the issue (`Closes #N`).

Protected paths. AGENTS.md protects the paths that hold code running on users' machines or in their CI,
among them `integrations/`, `bin/`, `scripts/` and `.github/`. Preflight lists a change there as
`protected_path_touched`. When your issue asks for such a path, that is the one finding you leave: say so in
the pull request body, and the maintainer reviews it and vouches for the exact commit.

When your pull request merges, the gitbills-pr-gate GitHub App records a Portable Merge Receipt on your
passport, `https://gitbills.com/contributors/<login>`, pinned to the head commit and the diff's sha256.

## For co-signers (`--scout`)

A co-sign is a second reviewer's signature on one exact commit of someone else's pull request. Here it moves a
newcomer's pull request to the front of the maintainer's review, and it builds the co-signer's standing.

Who can co-sign: a contributor with co-sign capacity, in a repository they do not maintain. Capacity opens
with merges the GitBills App verified in repositories of 2 or more different owners, or with one merged
co-sign. Check yours with `gitbills standing <login>` or at `https://gitbills.com/contributors/<login>`. A
maintainer's `--scout` on this repository counts as a maintainer vouch, not a co-sign. Below, `gitbills` is
either pinned command from For builders.

1. Pick an open newcomer pull request from https://gitbills.com/fitzss/gitbills.
2. `gitbills receipt fitzss/gitbills#N` prints its verdict and its exact head commit.
3. Read the whole diff before you run anything:

   ```sh
   gh pr diff N --repo fitzss/gitbills > pr.diff
   gitbills preflight --diff pr.diff --repo fitzss/gitbills --pr N
   ```

4. Run both test suites on its code in a disposable container or VM (`gh pr checkout N`, then the two commands
   under For builders).
5. Only when you would merge it yourself, comment the co-sign as a line of its own, in plain text (not in a
   code block or a quote):

   ```text
   /gitbills vouch <40-hex-head-sha> --scout
   ```

   `gitbills vouch fitzss/gitbills#N <sha> --scout` prints that line; `--post` posts it with `gh` after
   checking that the SHA is still the head.

What happens next:

- The App records the co-sign on that commit and its diff, only on a clean pull request (no slop, no high or
  critical finding), shows it in the pull request's sticky comment and lists it on your passport. The
  maintainer reviews co-signed pull requests first and passes the commit with `/gitbills vouch <sha>`.
- A new commit ends the co-sign without penalty. Never co-sign a short SHA, a commit you did not read, your own
  pull request, or a head that moved after you read it.
- Reviewer Share: when a funded issue's pull request merges with your co-sign on its commit, you earn a 10%
  Reviewer Share (85% to the builder, 10% to the co-signer, 5% platform: https://gitbills.com/pricing). An
  issue is funded only when the maintainer states the amount at the top of the issue and labels it
  `funded: $N`; work on any other issue earns standing, not cash. gitbills.com records the split; it moves no
  money.
- The 22% cutoff: once 3 or more of your co-signs are judged and more than 22% of them were rejected as slop
  (a maintainer's `/gitbills reject-slop`), your co-signing stops automatically, for good.

## No cash? Review Credits

A Review Credit offers work in exchange for a review: repro tests, issue triage, docs or types, or a security
review, for a maintainer review or a co-sign. No money changes hands, and the credit is listed publicly.

1. Open your pull request first.
2. Propose the credit with a JSON POST. It needs no account and no key, and answers with a `gbw_` id and the
   comment to post:

   ```sh
   curl -sS https://gitbills.com/pilot/v1/gitbills/work-bills -H 'content-type: application/json' -d '{
     "proposer_login": "LOGIN", "target_repo": "fitzss/gitbills", "target_pr_number": 12,
     "offer_kind": "write_repro_tests", "requested_action": "maintainer_review_48h",
     "offer_summary": "Repro tests for two open preflight issues."}'
   ```

   `offer_kind` is `write_repro_tests`, `triage_issues`, `fix_docs_or_types` or `security_review`;
   `requested_action` is `maintainer_review_48h` or `scout_aval` (a co-sign); `offer_summary` is 12 to 280
   characters of plain text with no link, domain name, e-mail address or `@handle`.
3. Within 24 hours, comment `/gitbills work-bill gbw_<16-hex>` on that pull request, from your account. The
   credit is then listed at https://gitbills.com/contributors.
4. Do the work you offered, and link it from the pull request.
