// The gitbills CLI: main(argv, io) returns the exit code (0 done, 1 blocked or remote failure, 2 bad usage).
import fs from 'node:fs';
import path from 'node:path';
import {execFileSync} from 'node:child_process';
import {MAX_DIFF_BYTES} from './diff.js';
import {evaluatePreflight, formatPreflightTerminal, renderAgentRule, cleanOrigin, MAX_BODY_CHARS} from './preflight.js';
import {serializePreflightSarif} from './sarif.js';
import {formatPreflightJunit} from './junit.js';
import {parsePolicy, formatPolicyTerminal, appendPolicyBlock, POLICY_BLOCK, POLICY_PROTOCOL} from './policy.js';
import {cleanRepo, cleanLogin, cleanSha, parsePrRef, vouchCommand} from './vouch.js';
import {VERSION} from './version.js';
import {remoteOptions, fetchRemotePolicy, formatServerPolicy, fetchTriage, fillHeadShas, formatTriageTerminal, formatTriageMarkdown,
  fetchReceipt, formatReceiptTerminal, formatReceiptMarkdown, fetchStanding, formatStandingTerminal, formatStandingMarkdown,
  fetchPassport, formatPassportTerminal, formatPassportMarkdown} from './remote.js';
import {serveMcp} from './mcp.js';
import {proveCheckout, formatProofTerminal} from './prove.js';
import {hookStatus, installHook, uninstallHook, formatHookTerminal} from './hook.js';
import {initIdentity, showIdentity, loadIdentity, signIdentityMessage, verifyIdentitySignature, bindGithubIdentity,
  verifyGithubBinding, formatIdentityTerminal, formatSignatureTerminal, formatVerifySignatureTerminal,
  formatGithubBindTerminal, formatGithubVerifyTerminal} from './identity.js';
import {ENDORSE_PROTOCOL, ZERO_HASH, signEndorsementHop, endorseHopDigest, verifyEndorsementChain, validateEndorseCliFields,
  postEndorsementHop, formatEndorsementTerminal, formatEndorseVerifyTerminal} from './endorse.js';
import {fetchCredit, formatCreditTerminal} from './credit.js';
import {ANY_BILL_ID_RE, BILL_BACKING_TIERS, BILL_CLAIM_PROTOCOL, BILL_ID_RE, BILL_PROTOCOL, HTLC_REVEAL_PROTOCOL,
  SCOUT_BILL_ID_RE, SCOUT_BILL_PROTOCOL, claimScoutBill, cleanBillRepo, fetchBills, fetchScoutBills,
  formatBillClaimTerminal, formatBillPostTerminal, formatBillVerifyTerminal, formatBillsListTerminal,
  formatHtlcRevealTerminal, formatScoutBillClaimTerminal, formatScoutBillPostTerminal, formatScoutBillsListTerminal,
  parseBillPrOption, postBill, postBillClaim, postHtlcReveal, postScoutBill, signBillClaim, signBillPost,
  signHtlcReveal, signScoutBillPost, verifyBillPayload} from './bill.js';
import {ATTESTATION_ID_RE, ATTESTATION_PROTOCOL, extractAttestationObject, fetchAttestations,
  formatAttestListTerminal, formatAttestRunTerminal, formatAttestVerifyTerminal, formatAttestationTrailer,
  postAttestation, signProofAttestation, verifyAttestation} from './attest.js';
import {createResidualSettlement, fetchClearing, fetchParScorecard, fetchResidualSettlements,
  formatClearingBatchTerminal, formatClearingTickTerminal, formatClearingVerifyTerminal, formatParScorecardTerminal,
  formatResidualListTerminal, formatResidualSettleTerminal, formatResidualVerifyTerminal, postResidualSettlement,
  solveMultilateralClearing, tickClearing, verifyClearingBatch, verifyResidualSettlement} from './clear.js';
import {fetchChallenges, formatChallengeListTerminal, formatChallengeRunTerminal, formatChallengeVerifyTerminal,
  runChallenge, verifyChallenge} from './challenge.js';
import {discoverScoutBills, formatScoutDiscoverTerminal, formatScoutRunTerminal, runScoutMiner} from './scout.js';
import {OBSERVATION_ID_RE, OBSERVATION_PROTOCOL, OBSERVATION_VERDICTS, VERIFY_REQUEST_ID_RE, VERIFY_REQUEST_PROTOCOL,
  createObservationFromProof, createVerifyRequest, fetchObservations, fetchObservatory, fetchVerifyRequests,
  formatObservatoryTerminal, formatObserveListTerminal, formatObserveRunTerminal, formatObserveVerifyTerminal,
  formatVerifyRequestListTerminal, formatVerifyRequestPostTerminal, formatVerifyRequestVerifyTerminal,
  postObservation, postVerifyRequest, verifyObservation, verifyVerifyRequest} from './observatory.js';
import {HOUSE_ID_RE, HOUSE_PROTOCOL, createHouse, fetchHouses, formatHouseListTerminal,
  formatHouseRegisterTerminal, formatHouseVerifyTerminal, postHouse, verifyHouse} from './house.js';
import {DEFAULT_REVIEW_REWARD_UNITS, PEER_REVIEW_ID_RE, PEER_REVIEW_PROTOCOL, REVIEW_REQUEST_ID_RE,
  REVIEW_REQUEST_PROTOCOL, createPeerReview, createReviewRequest, fetchPeerReviews, fetchReviewRequests,
  formatPeerReviewListTerminal, formatPeerReviewSubmitTerminal, formatReviewRequestListTerminal,
  formatReviewRequestPostTerminal, formatReviewVerifyTerminal, postPeerReview, postReviewRequest,
  runAdversarialDiffReview, verifyReviewPayload} from './review.js';
import {fetchWorkerFeed, formatNodeRunTerminal, formatWorkerFeedTerminal, formatWorkerRunTerminal, loadRepoCommandMap,
  runNode, runWorkerLoop, runWorkerTick} from './worker.js';
import {collectGitDiff, detectGithubRepo, findExecutable, findRepoRoot, readPolicyFile, readStdinBounded, repoPath, safeReadFile,
  READ_ERRORS} from './local.js';
import {asciiJson, decodeUtf8, displayText, fail, GitBillsError} from './text.js';

const USAGE = `gitbills ${VERSION}: PR security X-Ray, AGENTS.md policy, queue triage and standing for GitHub pull requests.

Usage:
  gitbills preflight [--diff FILE|- | --base REF] [--title TEXT] [--body TEXT | --body-file FILE|-]
                     [--repo OWNER/REPO] [--pr N] [--policy FILE | --no-policy] [--require-linked-issue] [--cwd DIR]
                     [--markdown [--author LOGIN] | --json | --sarif | --junit | --claude-rule]
  gitbills policy [PATH | OWNER/REPO] [--init [--write]] [--json]
  gitbills triage OWNER/REPO [--limit N] [--json | --markdown]
  gitbills receipt OWNER/REPO#N | PR-URL [--markdown | --json]
  gitbills vouch OWNER/REPO#N SHA [--scout] [--post]
  gitbills standing LOGIN [--json | --markdown]
  gitbills passport LOGIN [--markdown | --json]
  gitbills prove [--base REF] [--sandbox none|bwrap|auto] [--ro-bind DIR]... [--test-file PATH]... [--timeout SEC] [--json | --markdown] -- PROGRAM [ARGS...]
  gitbills attest [run | verify <FILE|-> | list] [--pr N|OWNER/REPO#N] [--trailer] [--post] [--json] [-- PROGRAM...]
  gitbills observatory [--verdict V] [--repo OWNER/REPO] [--agent SLUG] [--ecosystem LANG] [--house H] [--limit N] [--origin URL] [--json]
  gitbills observe [run | verify <FILE|-> | list] [--sandbox none|bwrap|auto] [--ro-bind DIR]... [--pr N|OWNER/REPO#N] [--agent SLUG] [--ecosystem LANG] [--house H] [--post] [--json] [-- PROGRAM...]
  gitbills house [register --name TEXT --ecosystems CSV | list | verify <FILE|->] [--post] [--json]
  gitbills node [run] [--handle H] [--repo OWNER/REPO --test-cmd "<CMD>" | --repo-map FILE] [--sandbox auto|bwrap|none] [--register-house] [--clear-tick] [--once | --watch] [--json]
  gitbills verify-request [post --pr OWNER/REPO#N --head SHA | list | verify <FILE|->] [--reward INT] [--post] [--json]
  gitbills review [request --diff FILE|- | submit --request-id gbrv_... --diff FILE|- | list | verify <FILE|->] [--post] [--json]
  gitbills id [show | init | sign <MSG> | verify <PK> <MSG> <SIG> | bind-github --login L | verify-github [FILE|-]] [--json]
  gitbills endorse [--to HANDLE --origin REF --target REF | verify [FILE|-]] [--amount N] [--purpose P] [--post] [--json]
  gitbills bill [post | claim | list | verify | scout-post | scout-claim | scout-list | reveal-preimage] [--post] [--json]
  gitbills scout [discover | run --test-cmd "<CMD>"] [--bill-id gbs_...] [--repo OWNER/REPO] [--origin URL] [--json]
  gitbills challenge [run --attestation <ID|FILE> --test-cmd "<CMD>" | verify <FILE|-> | list] [--post] [--json]
  gitbills worker [feed | run] [--repo-map FILE | --repo OWNER/REPO --test-cmd "<CMD>"] [--clear-tick] [--json]
  gitbills clear [status | tick | scorecard | solve <FILE|-> | verify <FILE|-> | settle-residual | verify-residual <FILE|-> | residuals] [--json]
  gitbills credit [HANDLE] [--json]
  gitbills hook [install | uninstall | status] [--hook pre-push|pre-commit] [--force] [--json]
  gitbills mcp

preflight and prove run offline and send nothing. policy OWNER/REPO, triage, receipt and standing read gitbills.com
(GITBILLS_ORIGIN overrides it) and the GitHub API (GITHUB_TOKEN or GH_TOKEN is used when set). mcp serves them
as Model Context Protocol tools.
Exit codes: 0 ready or done; 1 blocked, or a remote failure; 2 invalid usage or input.
Run gitbills <command> --help for one command.`;

const HELP = {
  preflight: `Usage: gitbills preflight [options]   (offline: the 14 security rules, slop heuristics, AGENTS.md policy)
  --diff FILE|-      a unified diff file, or - for standard input (at most ${MAX_DIFF_BYTES} bytes)
  --base REF         git diff REF...HEAD (default: the working tree against the merge base with upstream's, else
                     origin's, default branch; exit 2 when that base is missing or already holds HEAD)
  --title, --body    the pull request title and body (--body-file FILE|- reads the body)
  --repo, --pr       for the receipt link https://gitbills.com/OWNER/REPO/pull/N (repo default: the origin remote)
  --policy FILE      a policy file instead of AGENTS.md as the base commit holds it; --no-policy skips the policy
  --require-linked-issue   require an issue link (#N or GitHub /issues/N) in the PR title or body (missing_linked_issue)
  --cwd DIR          run in DIR
  --markdown | --json | --sarif | --junit | --claude-rule   the PR receipt, JSON, SARIF 2.1.0, JUnit XML, or the CLAUDE.md rule
  --author LOGIN     with --markdown: add LOGIN's standing (from GitHub and gitbills.com)
Exit 0: ready, review_recommended or nothing to check; 1: blocked_security, blocked_slop or blocked_policy; 2: bad input.`,
  policy: `Usage: gitbills policy [PATH | OWNER/REPO] [--init [--write]] [--json]
Read the "## Pull requests from agents" section of a local AGENTS.md or a public repository's (from GitHub, with
gitbills.com's reading beside it). --init prints the six-line block; --init --write appends it to the local AGENTS.md.
Exit 0: found or written; 1: none; 2: bad input.`,
  triage: `Usage: gitbills triage OWNER/REPO [--limit 1-20] [--json | --markdown]
Sort the open queue on gitbills.com: Ready for review, Needs vouch (with /gitbills vouch <sha>), Batch / defer, Attention required.`,
  receipt: `Usage: gitbills receipt OWNER/REPO#N | PR-URL [--markdown | --json]
A pull request's commit-pinned GitBills receipt and badge Markdown.`,
  vouch: `Usage: gitbills vouch OWNER/REPO#N SHA [--scout] [--post]
The vouch comment for one exact 40-hex commit (short SHAs are refused); --post checks the head and posts it with gh.`,
  passport: `Usage: gitbills passport LOGIN [--markdown | --json]
Fetch a contributor's verified GitBills Credibility Passport and embeddable README shield.`,
  standing: `Usage: gitbills standing LOGIN [--json | --markdown]
Pull requests outside LOGIN's own repositories on GitHub (merged, closed, last 7 days, tier) and the gitbills.com passport.`,
  prove: `Usage: gitbills prove [--base REF] [--sandbox none|bwrap|auto] [--ro-bind DIR]... [--test-file PATH]... [--timeout 1-600] [--repo R] [--json | --markdown] -- PROGRAM [ARGS...]
In a temporary worktree (optionally isolated inside a zero-network bwrap --unshare-net kernel sandbox), the committed change's test files alone must fail on the merge base, and the change merged onto the base must pass. --test "CMD" runs a shell command instead. Exit 0: proven; 1: not proven; 2: nothing to prove.`,
  observatory: `Usage: gitbills observatory [--verdict proven|tautological_test|fix_failed] [--repo OWNER/REPO]
                                  [--agent SLUG] [--ecosystem LANG] [--house HANDLE] [--limit 1-100] [--origin URL] [--json]
Query the live empirical sandbox execution Observatory (gitbills-observatory/1), coding agent quality leaderboard, and ecosystem breakdown on gitbills.com.`,
  observe: `Usage: gitbills observe [run] [--sandbox none|bwrap|auto] [--ro-bind DIR]... [--base REF] [--head REF]
                             [--test-file PATH]... [--timeout 1-600] [--repo OWNER/REPO] [--pr N|OWNER/REPO#N]
                             [--agent SLUG] [--ecosystem LANG] [--house HANDLE]
                             [--id PATH] [--origin URL] [--post] [--json] -- PROGRAM [ARGS...]
       gitbills observe verify [FILE|-] [--json]
       gitbills observe list [--repo OWNER/REPO] [--pr N] [--verdict V] [--observer HANDLE]
                             [--agent SLUG] [--ecosystem LANG] [--house HANDLE] [--limit 1-100] [--origin URL] [--json]
Sign, post, list or offline-verify empirical sandbox execution observations (gitbills-observation/1, gbo_...) across proven, tautological_test and fix_failed outcomes.`,
  house: `Usage: gitbills house [list] [--ecosystem LANG] [--handle HANDLE] [--limit 1-100] [--origin URL] [--json]
       gitbills house register --name <DISPLAY> --ecosystems <CSV> [--handle HANDLE] [--repos <CSV>]
                               [--cap UNITS] [--quorum 1|2] [--require-sandbox] [--runtime RT]
                               [--description TEXT] [--homepage URL] [--github-login LOGIN] [--node-count N]
                               [--house-id gbh_...] [--network NET] [--id PATH] [--origin URL] [--post] [--json]
       gitbills house verify [FILE|-] [--json]
Permissionless Federated Acceptance Houses / Verification Guilds (gitbills-house/1, gbh_...).`,
  node: `Usage: gitbills node [run] [--handle HANDLE] [--id PATH] [--repo OWNER/REPO --test-cmd "<CMD>" | --repo-map FILE]
                          [--repo-dir DIR] [--base REF] [--test-file PATH]... [--timeout 1-600]
                          [--sandbox auto|bwrap|none] [--ro-bind DIR]...
                          [--register-house] [--house-name DISPLAY] [--house HANDLE] [--ecosystems CSV] [--repos CSV]
                          [--cap UNITS] [--quorum 1|2] [--require-sandbox] [--runtime RT]
                          [--clear-tick] [--once | --watch [--interval 1-3600] [--max-ticks 1-10000]]
                          [--origin URL] [--json]
1-command sovereign verification node: auto-creates a local identity if missing, optionally registers a federated Acceptance House (gitbills-house/1), runs bounded sandboxed verification proofs with live observation posting, and ticks Suffolk clearing.`,
  'verify-request': `Usage: gitbills verify-request [list] [--status open|fulfilled] [--repo OWNER/REPO] [--requester HANDLE] [--limit 1-100] [--origin URL] [--json]
       gitbills verify-request post --pr <OWNER/REPO#N | PR_URL | N> --head <40_HEX_SHA> [--repo OWNER/REPO]
                                    [--diff-sha256 HEX64] [--reward INT] [--expires-days 1-90] [--id PATH]
                                    [--origin URL] [--post] [--json]
       gitbills verify-request verify [FILE|-] [--json]
Sign, post, list or offline-verify reciprocal peer verification requests (gitbills-verify-request/1, gbrq_...) cleared at par via Suffolk multilateral set-off.`,
  review: `Usage: gitbills review request --diff <FILE|-> [--repo OWNER/REPO] [--pr N] [--head SHA] [--title TEXT]
                               [--reward INT] [--focus CSV] [--expires-days 1-90] [--review-request-id gbrv_...]
                               [--network NET] [--id PATH] [--origin URL] [--post] [--json]
       gitbills review submit --request-id <gbrv_...> --diff <FILE|-> [--repo OWNER/REPO] [--pr N] [--title TEXT]
                              [--body TEXT | --body-file FILE|-] [--focus CSV] [--require-linked-issue]
                              [--review-id gbrr_...] [--network NET] [--id PATH] [--origin URL] [--post] [--json]
       gitbills review [list] [--status open|fulfilled] [--repo OWNER/REPO] [--requester HANDLE]
                              [--reviewer HANDLE] [--verdict approve|changes_requested|block] [--request-id gbrv_...]
                              [--kind requests|reviews] [--limit 1-100] [--origin URL] [--json]
       gitbills review verify <FILE|-> [--json]
Request, submit, list or offline-verify independent adversarial peer reviews (gitbills-review-request/1 & gitbills-review/1) cleared at par via Suffolk multilateral set-off.`,
  attest: `Usage: gitbills attest [run] [--base REF] [--test-file PATH]... [--timeout 1-600] [--repo OWNER/REPO]
                           [--pr N|OWNER/REPO#N] [--id PATH] [--trailer] [--post] [--claim-scout gbs_...]
                           [--json] -- PROGRAM [ARGS...]
       gitbills attest verify [FILE|-] [--json]
       gitbills attest list [--repo OWNER/REPO] [--pr N] [--attester HANDLE] [--json]
Sign a cryptographic diff-bound execution attestation (gitbills-attestation/1) from a proven worktree run, emit or
offline-verify GitBills-Attestation commit trailers, list live attestations, and optionally claim a Scout Verification Bill.
Exit 0: attested, listed or valid; 1: proof not proven, missing identity, invalid attestation or remote failure; 2: bad usage.`,
  hook: `Usage: gitbills hook [install | uninstall | status] [--hook pre-push|pre-commit] [--force] [--cwd DIR] [--json]
Install, remove or inspect the local GitBills git hook (# gitbills-managed-hook/1, default pre-push).
Exit 0: done; 1: unmanaged hook already exists (pass --force on install); 2: invalid flags, not a git repo, or symlinked hooks.`,
  id: `Usage: gitbills id [show] [--identity FILE] [--json]
       gitbills id init [--handle HANDLE] [--register] [--force] [--identity FILE] [--json]
       gitbills id sign <MESSAGE> [--identity FILE] [--json]
       gitbills id verify <PUBKEY> <MESSAGE> <SIGNATURE> [--json]
       gitbills id bind-github --login <GITHUB_LOGIN> [--gist <GIST_ID_OR_URL> | --create-gist] [--post] [--identity FILE] [--json]
       gitbills id verify-github [FILE|-] [--json]
Manage your local secp256k1 Basis Schnorr agent identity (0700 dir, 0600 identity.json, secret_key never printed)
and dual-control GitHub identity bindings (gitbills-github-bind/1).
Exit 0: done or valid signature/proof; 1: missing/existing identity, invalid signature/proof or remote failure; 2: bad usage.`,
  endorse: `Usage: gitbills endorse --to HANDLE --origin OWNER/REPO#N --target OWNER/REPO#M [--amount INT]
                        [--purpose relay_bounty|vouch_pr|pay_peer|redeem_compute] [--from HANDLE] [--network NET]
                        [--chain vend_...] [--hop INT] [--prev-sha256 HEX64] [--expires-days INT] [--identity FILE]
                        [--post] [--json]
       gitbills endorse verify [FILE|-] [--json]
Sign or offline-verify valun-endorse/1 Bill-of-Exchange hops and circular par set-off loops.
Exit 0: signed or valid chain; 1: missing identity, invalid/expired chain or remote failure; 2: bad usage.`,
  credit: `Usage: gitbills credit [HANDLE] [--json]
Inspect live circulating signed GitBills, closed par set-off loops, Acceptance House underwriting (22% circuit breaker),
and Proof-of-Work reserve locks on gitbills.com.`,
  bill: `Usage: gitbills bill [list] [--repo OWNER/REPO] [--status open|claimed_merged] [--json]
       gitbills bill post --repo OWNER/REPO --issue N [--amount INT] [--backing credit|portable_cover|pow_htlc]
                          [--payment-hash HEX64] [--title TEXT] [--expires-days INT] [--bill-id gbb_...]
                          [--network NET] [--id PATH] [--post] [--json]
       gitbills bill claim <BILL_ID> --pr <OWNER/REPO#N | PR_URL | N> --commit <40_HEX_SHA> [--repo OWNER/REPO]
                           [--network NET] [--id PATH] [--post] [--json]
       gitbills bill scout-post --pr <OWNER/REPO#N | PR_URL | N> --head <40_HEX_SHA> [--repo OWNER/REPO]
                                [--diff-sha256 HEX64] [--amount INT] [--backing credit|portable_cover|pow_htlc]
                                [--payment-hash HEX64] [--expires-days INT] [--scout-bill-id gbs_...]
                                [--network NET] [--id PATH] [--post] [--json]
       gitbills bill scout-claim <SCOUT_BILL_ID> [--attestation FILE|-] [--post] [--json]
       gitbills bill scout-list [--repo OWNER/REPO] [--pr N] [--status open|claimed_attested|claimed] [--json]
       gitbills bill reveal-preimage <BILL_ID> --preimage <HEX64> [--payment-hash HEX64] [--network NET]
                                     [--id PATH] [--post] [--json]
       gitbills bill verify [FILE|-] [--json]
Sign, claim, reveal HTLC preimages, list or offline-verify atomic issue-to-merge GitBills (gitbills-bill/1),
Scout Verification Bills (gitbills-scout-bill/1), and HTLC preimage reveals (gitbills-htlc-reveal/1).
Exit 0: signed, listed or valid signature(s); 1: missing identity, invalid signature/cross-field or remote failure; 2: bad usage.`,
  clear: `Usage: gitbills clear [status] [--origin URL] [--json]
       gitbills clear tick [--network NET] [--origin URL] [--json]
       gitbills clear scorecard [--handle HANDLE] [--origin URL] [--json]
       gitbills clear solve <FILE|-> [--network NET] [--json]
       gitbills clear verify <FILE|-> [--json]
       gitbills clear settle-residual --batch-sha256 <HEX64> --debtor <HANDLE> --creditor <HANDLE> --amount <INT>
                                      --preimage <HEX64> [--payment-hash <HEX64>] [--id FILE] [--network NET]
                                      [--origin URL] [--post] [--json]
       gitbills clear verify-residual <FILE|-> [--json]
       gitbills clear residuals [--batch-sha256 <HEX64>] [--origin URL] [--json]
Solve or offline-verify deterministic multilateral cycle-canceling par set-off batches (gitbills-clearing-batch/1),
trigger Suffolk clearing window ticks (gitbills-clearing-tick/1), inspect Suffolk par scorecards (gitbills-par-scorecard/1),
sign/verify/list atomic residual HTLC settlements (gitbills-residual-settle/1), or read live clearing status.
Exit 0: solved, signed, fetched or valid; 1: invalid payload or remote failure; 2: bad usage.`,
  challenge: `Usage: gitbills challenge [run] --attestation <gba_id_or_file> --test-cmd "<CMD>" [--repo-dir DIR]
                                [--timeout 1-600] [--id FILE] [--origin URL] [--post] [--json]
       gitbills challenge verify [FILE|-] [--target-diff-sha256 <HEX64>] [--json]
       gitbills challenge list [--attestation-id gba_...] [--repo OWNER/REPO] [--outcome corroborated|disputed]
                               [--origin URL] [--json]
Re-execute a diff-bound execution attestation (gitbills-attestation/1) in two isolated worktrees with an explicit
caller-supplied --test-cmd (hash-verified against target command_sha256), sign gitbills-challenge/1, or verify/list challenges.
Exit 0: signed, listed or valid; 1: missing identity, invalid challenge or remote failure; 2: bad usage.`,
  scout: `Usage: gitbills scout [discover] [--repo OWNER/REPO] [--limit 1-100] [--id FILE] [--origin URL] [--json]
       gitbills scout run [--bill-id gbs_...] [--repo OWNER/REPO] [--repo-dir DIR] [--base REF] --test-cmd "<CMD>"
                          [--test-file PATH]... [--timeout 1-600] [--id FILE] [--origin URL] [--claim | --no-claim] [--json]
Discover open non-self Scout Verification Bills sorted by reward, or run a two-worktree FAIL->PASS execution proof with an
explicit local --test-cmd, sign gitbills-attestation/1, and claim par credit on gitbills.com.
Exit 0: discovered, proven or claimed; 1: proof failed, missing identity or remote failure; 2: bad usage.`,
  worker: `Usage: gitbills worker [feed] [--viewer HANDLE] [--repo OWNER/REPO] [--limit 1-100] [--id FILE] [--origin URL] [--json]
       gitbills worker run [--repo-map FILE] [--repo OWNER/REPO --repo-dir DIR --test-cmd "<CMD>"] [--base REF]
                           [--test-file PATH]... [--timeout 1-600] [--max-scout-claims 0-50] [--max-challenges 0-50]
                           [--house HANDLE] [--sandbox none|bwrap|auto] [--ro-bind DIR]... [--post-observations]
                           [--clear-tick] [--claim | --no-claim] [--post-challenges | --no-post-challenges]
                           [--once | --watch [--interval 1-3600] [--max-ticks 1-10000]]
                           [--id FILE] [--network NET] [--origin URL] [--json]
Autonomous Proof-of-Useful-Work worker (gitbills-worker-feed/1): read open Scout Bills, unchallenged attestations,
and clearable Suffolk cycles, or run bounded local execution proofs and challenges strictly from caller-supplied test commands.
Exit 0: fetched or completed; 1: missing identity or remote failure; 2: bad usage.`,
  mcp: 'Usage: gitbills mcp   (an MCP server on standard input and output)',
};

const USAGE_CODES = new Set(['usage', 'invalid_repo', 'invalid_pr', 'invalid_login', 'invalid_sha', 'invalid_field',
  'invalid_diff', 'diff_too_large', 'invalid_options', 'git_failed', 'policy_unreadable']);
const usage = message => { throw new GitBillsError('usage', message); };

function parseArgs(args, {values = [], bools = [], multi = []}) {
  const opts = {}, pos = [];
  const v = new Set([...values, ...multi]), b = new Set([...bools, '--help', '-h']);
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '--') { pos.push(...args.slice(i + 1)); break; }
    if (b.has(a)) { opts[a === '-h' ? '--help' : a] = true; continue; }
    const eq = a.startsWith('--') ? a.indexOf('=') : -1;
    const name = eq > 0 ? a.slice(0, eq) : a;
    if (v.has(name)) {
      const many = multi.includes(name), next = args[i + 1];
      if (Object.hasOwn(opts, name) && !many) usage(`${name} given twice`);
      if (eq < 0 && (next === undefined || (next.startsWith('--') && next.length > 2))) usage(`${name} needs a value`);
      const value = eq > 0 ? a.slice(eq + 1) : args[++i];
      opts[name] = many ? [...(opts[name] ?? []), value] : value;
      continue;
    }
    if (b.has(name)) usage(`${name} takes no value`);
    if (a.startsWith('-') && a !== '-') usage(`unknown option ${displayText(a, 60)}`);
    pos.push(a);
  }
  return {opts, pos};
}
const exclusive = (opts, names) => {
  const given = names.filter(n => Object.hasOwn(opts, n));
  if (given.length > 1) usage(`${given.join(' and ')} cannot be combined`);
};
const isDir = p => { try { return fs.statSync(p).isDirectory(); } catch { return false; } };

function readInput(src, ctx, max, what) {
  if (src === '') usage(`${what} needs a file path, or - for standard input`);
  if (src === '-') {
    const r = ctx.readStdin(max);
    if (r.over) usage(`${what} from standard input is over ${max} bytes`);
    return decodeUtf8(r.bytes);
  }
  const r = safeReadFile(path.resolve(ctx.cwd, src), max, {within: ctx.cwd});
  if (r.error) usage(`${what} ${displayText(src, 200)}: ${READ_ERRORS[r.error]}`);
  return decodeUtf8(r.bytes);
}

async function cmdPreflight(args, ctx) {
  const {opts, pos} = parseArgs(args, {
    values: ['--diff', '--base', '--title', '--body', '--body-file', '--repo', '--pr', '--policy', '--cwd', '--author'],
    bools: ['--json', '--markdown', '--sarif', '--junit', '--claude-rule', '--no-policy', '--require-linked-issue']});
  if (opts['--help']) { ctx.out(HELP.preflight); return 0; }
  if (pos.length) usage(`unexpected argument ${displayText(pos[0], 60)}`);
  for (const group of [['--json', '--markdown', '--sarif', '--junit', '--claude-rule'], ['--diff', '--base'], ['--body', '--body-file'], ['--policy', '--no-policy']]) {
    exclusive(opts, group);
  }
  const author = opts['--author'] === undefined ? null : opts['--markdown'] ? cleanLogin(opts['--author']) : usage('--author needs --markdown');
  const workDir = path.resolve(ctx.cwd, opts['--cwd'] ?? '.');
  if (!isDir(workDir)) usage('--cwd is not a folder');
  const root = findRepoRoot(workDir);
  let repo = null;
  if (opts['--repo'] !== undefined) repo = cleanRepo(opts['--repo']);
  else if (opts['--diff'] === undefined) { try { const d = detectGithubRepo(root); repo = d ? cleanRepo(d) : null; } catch { repo = null; } }
  if (opts['--claude-rule']) {
    if (['--diff', '--base', '--title', '--body', '--body-file', '--pr', '--policy', '--no-policy', '--require-linked-issue'].some(k => Object.hasOwn(opts, k))) {
      usage('--claude-rule takes only --repo and --cwd');
    }
    ctx.out(renderAgentRule({repo}));
    return 0;
  }
  let prNumber = null;
  if (opts['--pr'] !== undefined) {
    if (!/^[1-9][0-9]{0,8}$/.test(opts['--pr'])) usage('--pr must be a whole number from 1');
    prNumber = Number(opts['--pr']);
  }
  const body = opts['--body-file'] !== undefined ? readInput(opts['--body-file'], ctx, MAX_BODY_CHARS * 4, '--body-file') : (opts['--body'] ?? '');
  const file = opts['--no-policy'] || opts['--policy'] === undefined ? null : path.resolve(ctx.cwd, opts['--policy']);
  let diff, roots = [], note = null, label, basePolicy = null;
  if (opts['--diff'] !== undefined) {
    diff = readInput(opts['--diff'], ctx, MAX_DIFF_BYTES, '--diff');
    label = opts['--diff'] === '-' ? 'standard input' : displayText(opts['--diff'], 200);
  } else {
    // git mode: the policy is AGENTS.md as the base commit holds it, never the change's own copy.
    const r = collectGitDiff({cwd: workDir, base: opts['--base'] ?? null, env: ctx.env, maxBytes: MAX_DIFF_BYTES,
      policy: !opts['--no-policy'] && file === null});
    if (r.error) { ctx.err(`gitbills preflight: ${r.error}`); return 2; }
    ({diff, roots, note, label} = r);
    basePolicy = r.policy ?? null;
  }
  let policy = null, policySource = null, policyPath = null;
  if (!opts['--no-policy']) {
    const p = basePolicy ?? readPolicyFile(root ?? workDir, file);
    const shown = file === null ? 'AGENTS.md' : displayText(opts['--policy'], 200);
    if (p.error) usage(`${basePolicy ? displayText(p.source, 200) : shown}: ${READ_ERRORS[p.error]}`);
    policy = p.text;
    policySource = p.text === null ? null : basePolicy ? p.source : shown;
    policyPath = file === null ? 'AGENTS.md' : repoPath(root, file);
  }
  const report = evaluatePreflight({diff, title: opts['--title'] ?? '', body, repo, prNumber, policy, policySource, policyPath,
    knownAiConfigRoots: roots, origin: cleanOrigin(ctx.env.GITBILLS_ORIGIN), allowEmpty: true,
    requireLinkedIssue: Boolean(opts['--require-linked-issue'])});
  if (opts['--json']) ctx.out(asciiJson(report));
  else if (opts['--sarif']) ctx.out(serializePreflightSarif(report));
  else if (opts['--junit']) ctx.out(formatPreflightJunit(report));
  else if (opts['--markdown']) {
    const s = author && await fetchStanding(author, remoteOpts(ctx)).catch(e => {
      if (!(e instanceof GitBillsError)) throw e;
      ctx.err(`gitbills preflight: note: no standing for @${author}: ${e.message}`);
    });
    ctx.out(s ? `${report.markdown_receipt}\n${formatStandingMarkdown(s)}` : report.markdown_receipt);
  }
  else ctx.out(`${formatPreflightTerminal(report)}\n  Diff: ${label}`);
  if (note) ctx.err(`gitbills preflight: note: ${note}`);
  return report.exit_code;
}

function policyTarget(target, ctx) {
  if (target === null) {
    const root = findRepoRoot(ctx.cwd) ?? ctx.cwd;
    return {kind: 'local', file: path.join(root, 'AGENTS.md'), label: 'AGENTS.md'};
  }
  const abs = path.resolve(ctx.cwd, target);
  let st = null;
  try { st = fs.lstatSync(abs); } catch { st = null; }
  if (st) return {kind: 'local', file: st.isDirectory() ? path.join(abs, 'AGENTS.md') : abs, label: displayText(target, 200)};
  if (/^https:\/\//i.test(target) || /^[A-Za-z0-9][A-Za-z0-9-]*\/[A-Za-z0-9_.-]+$/.test(target)) return {kind: 'remote', repo: cleanRepo(target)};
  return usage(`${displayText(target, 200)}: no such file, and not OWNER/REPO`);
}

async function cmdPolicy(args, ctx) {
  const {opts, pos} = parseArgs(args, {bools: ['--init', '--write', '--json']});
  if (opts['--help']) { ctx.out(HELP.policy); return 0; }
  if (pos.length > 1) usage(`unexpected argument ${displayText(pos[1], 60)}`);
  if (opts['--write'] && !opts['--init']) usage('--write needs --init');
  if (opts['--init']) {
    if (!opts['--write']) {
      ctx.out(opts['--json'] ? asciiJson({protocol: POLICY_PROTOCOL, block: POLICY_BLOCK}) : POLICY_BLOCK);
      return 0;
    }
    const t = policyTarget(pos[0] ?? null, ctx);
    if (t.kind !== 'local') usage('--init --write writes a local AGENTS.md: pass a folder or a file path');
    let existing = '';
    let st = null;
    try { st = fs.lstatSync(t.file); } catch { st = null; }
    if (st) {
      const r = safeReadFile(t.file, 262_144);
      if (r.error) usage(`${t.label}: ${READ_ERRORS[r.error]}`);
      existing = decodeUtf8(r.bytes);
    }
    let next;
    try { next = appendPolicyBlock(existing); } catch (e) { ctx.err(`gitbills policy: ${e.message}`); return 1; }
    const suffix = next.slice(existing.length);
    const flags = fs.constants.O_WRONLY | fs.constants.O_APPEND | fs.constants.O_CREAT | (fs.constants.O_NOFOLLOW ?? 0);
    const fd = fs.openSync(t.file, flags, 0o644);
    try { fs.writeSync(fd, suffix); } finally { fs.closeSync(fd); }
    ctx.out(`gitbills policy: added "## Pull requests from agents" to ${t.label}`);
    return 0;
  }
  const t = policyTarget(pos[0] ?? null, ctx);
  let text, source, server;
  if (t.kind === 'remote') {
    const r = await fetchRemotePolicy(t.repo, remoteOpts(ctx));
    text = r.text ?? '';
    source = r.text === null ? `${r.source} (no AGENTS.md)` : r.source;
    server = r.server;
  } else {
    const r = safeReadFile(t.file, 262_144);
    if (r.error === 'missing') text = '';
    else if (r.error) usage(`${t.label}: ${READ_ERRORS[r.error]}`);
    else text = decodeUtf8(r.bytes);
    source = r.error === 'missing' ? `${t.label} (missing)` : t.label;
  }
  const p = parsePolicy(text);
  if (opts['--json']) ctx.out(asciiJson(server === undefined ? {...p, source} : {...p, source, server}));
  else ctx.out(server === undefined ? formatPolicyTerminal(p, source) : `${formatPolicyTerminal(p, source)}\n${formatServerPolicy(server)}`);
  return p.found ? 0 : 1;
}

const remoteOpts = ctx => remoteOptions(ctx.env, ctx.fetchImpl);

async function cmdTriage(args, ctx) {
  const {opts, pos} = parseArgs(args, {values: ['--limit'], bools: ['--json', '--markdown']});
  if (opts['--help']) { ctx.out(HELP.triage); return 0; }
  exclusive(opts, ['--json', '--markdown']);
  if (pos.length !== 1) usage('name one repository: gitbills triage OWNER/REPO');
  const repo = cleanRepo(pos[0]);
  let limit = 12;
  if (opts['--limit'] !== undefined) {
    if (!/^[0-9]{1,2}$/.test(opts['--limit']) || Number(opts['--limit']) < 1 || Number(opts['--limit']) > 20) usage('--limit must be 1 to 20');
    limit = Number(opts['--limit']);
  }
  const o = remoteOpts(ctx);
  const t = await fetchTriage(repo, {origin: o.origin, limit, fetchImpl: o.fetchImpl});
  await fillHeadShas(t, o);
  ctx.out(opts['--json'] ? asciiJson(t) : opts['--markdown'] ? formatTriageMarkdown(t) : formatTriageTerminal(t));
  return 0;
}

async function cmdReceipt(args, ctx) {
  const {opts, pos} = parseArgs(args, {bools: ['--json', '--markdown']});
  if (opts['--help']) { ctx.out(HELP.receipt); return 0; }
  exclusive(opts, ['--json', '--markdown']);
  if (pos.length !== 1) usage('name one pull request: gitbills receipt OWNER/REPO#N');
  const {repo, number} = parsePrRef(pos[0]);
  const r = await fetchReceipt(repo, number, remoteOpts(ctx));
  ctx.out(opts['--json'] ? asciiJson(r) : opts['--markdown'] ? formatReceiptMarkdown(r) : formatReceiptTerminal(r));
  return 0;
}

const GH_ENV = {GH_PROMPT_DISABLED: '1', GH_NO_UPDATE_NOTIFIER: '1', NO_COLOR: '1', GH_PAGER: 'cat'};
/** Run a program without a shell: {ok, stdout}. The body travels on stdin, never through argv or a shell. */
function defaultRun(file, args, {cwd, env, input = null} = {}) {
  try {
    const stdout = execFileSync(file, args, {cwd, env: {...env, ...GH_ENV}, input: input ?? '', shell: false,
      windowsHide: true, timeout: 60_000, maxBuffer: 1_048_576, stdio: ['pipe', 'pipe', 'pipe']});
    return {ok: true, stdout: decodeUtf8(stdout)};
  } catch (e) {
    return {ok: false, stdout: e?.stdout ? decodeUtf8(e.stdout) : '', stderr: e?.stderr ? decodeUtf8(e.stderr) : ''};
  }
}

async function cmdVouch(args, ctx) {
  const {opts, pos} = parseArgs(args, {bools: ['--scout', '--post']});
  if (opts['--help']) { ctx.out(HELP.vouch); return 0; }
  if (pos.length !== 2) usage('usage: gitbills vouch OWNER/REPO#N SHA [--scout] [--post]');
  const {repo, number} = parsePrRef(pos[0]);
  const sha = cleanSha(pos[1]);
  const command = vouchCommand(sha, Boolean(opts['--scout']));
  if (!opts['--post']) { ctx.out(command); return 0; }
  const gh = findExecutable('gh', ctx.env, [ctx.cwd, findRepoRoot(ctx.cwd) ?? ctx.cwd]);
  if (!gh) {
    ctx.err('gitbills vouch: gh (GitHub CLI) was not found on PATH outside this checkout; paste this comment yourself:');
    ctx.out(command);
    return 1;
  }
  const head = ctx.run(gh, ['api', `repos/${repo}/pulls/${number}`, '--jq', '.head.sha'], {cwd: ctx.cwd, env: ctx.env});
  const headSha = head.ok ? head.stdout.trim().toLowerCase() : '';
  if (!/^[0-9a-f]{40}$/.test(headSha)) { ctx.err(`gitbills vouch: could not read the head commit of ${repo}#${number} with gh api`); return 1; }
  if (headSha !== sha) {
    ctx.err(`gitbills vouch: not posted: ${repo}#${number} is now at ${headSha}, not ${sha}. Review that commit, then vouch for it.`);
    return 1;
  }
  const posted = ctx.run(gh, ['pr', 'comment', String(number), '--repo', repo, '--body-file', '-'], {cwd: ctx.cwd, env: ctx.env, input: `${command}\n`});
  if (!posted.ok) { ctx.err(`gitbills vouch: gh pr comment failed for ${repo}#${number}`); return 1; }
  ctx.out(`Posted on ${repo}#${number}: ${command}`);
  return 0;
}

async function cmdPassport(args, ctx) {
  const {opts, pos} = parseArgs(args, {bools: ['--json', '--markdown']});
  if (opts['--help']) { ctx.out(HELP.passport); return 0; }
  exclusive(opts, ['--json', '--markdown']);
  if (pos.length !== 1) usage('name one GitHub login: gitbills passport LOGIN');
  const p = await fetchPassport(cleanLogin(pos[0]), remoteOpts(ctx));
  ctx.out(opts['--json'] ? asciiJson(p) : opts['--markdown'] ? formatPassportMarkdown(p) : formatPassportTerminal(p));
  return 0;
}

async function cmdStanding(args, ctx) {
  const {opts, pos} = parseArgs(args, {bools: ['--json', '--markdown']});
  if (opts['--help']) { ctx.out(HELP.standing); return 0; }
  exclusive(opts, ['--json', '--markdown']);
  if (pos.length !== 1) usage('name one GitHub login: gitbills standing LOGIN');
  const s = await fetchStanding(cleanLogin(pos[0]), remoteOpts(ctx));
  ctx.out(opts['--json'] ? asciiJson(s) : opts['--markdown'] ? formatStandingMarkdown(s) : formatStandingTerminal(s));
  return 0;
}

async function cmdProve(args, ctx) {
  const cut = args.indexOf('--');
  const {opts, pos} = parseArgs(cut < 0 ? args : args.slice(0, cut), {
    values: ['--base', '--test', '--timeout', '--repo', '--sandbox'],
    bools: ['--json', '--markdown'], multi: ['--test-file', '--ro-bind'],
  });
  if (opts['--help']) { ctx.out(HELP.prove); return 0; }
  if (pos.length) usage(`unexpected argument ${displayText(pos[0], 60)}`);
  exclusive(opts, ['--json', '--markdown']);
  if ((cut < 0) === (opts['--test'] === undefined)) usage('name the test command once: -- PROGRAM [ARGS...], or --test "COMMAND"');
  if (!/^[0-9]{1,3}$/.test(opts['--timeout'] ?? '0')) usage('--timeout must be 1 to 600 seconds');
  const r = await proveCheckout({cwd: ctx.cwd, base: opts['--base'] ?? null, command: cut < 0 ? null : args.slice(cut + 1),
    shellCommand: opts['--test'] ?? null, testFiles: opts['--test-file'] ?? null, timeout: Number(opts['--timeout'] ?? 120),
    repo: opts['--repo'] ?? null, env: ctx.env, sandbox: opts['--sandbox'] ?? 'none', roBinds: opts['--ro-bind'] ?? []});
  ctx.out(opts['--json'] ? asciiJson(r) : opts['--markdown'] ? r.markdown_receipt : formatProofTerminal(r));
  if (r.verdict === 'no_test_changes') ctx.err('gitbills prove: add a regression test, or name one with --test-file PATH');
  return r.exit_code;
}

async function cmdObservatory(args, ctx) {
  const {opts, pos} = parseArgs(args, {
    values: ['--verdict', '--repo', '--agent', '--ecosystem', '--house', '--limit', '--origin'],
    bools: ['--json'],
  });
  if (opts['--help']) { ctx.out(HELP.observatory); return 0; }
  if (pos.length) usage(`unexpected argument ${displayText(pos[0], 60)}`);
  const limit = intOpt(opts['--limit'], 1, 100, '--limit must be 1 to 100') ?? 20;
  const orig = opts['--origin'] !== undefined ? cleanOrigin(opts['--origin']) : remoteOpts(ctx).origin;
  const view = await fetchObservatory({
    verdict: opts['--verdict'] ?? null,
    repo: opts['--repo'] ?? null,
    agent: opts['--agent'] ?? null,
    ecosystem: opts['--ecosystem'] ?? null,
    house: opts['--house'] ?? null,
    limit,
    origin: orig,
    fetchImpl: ctx.fetchImpl,
  });
  ctx.out(opts['--json'] ? asciiJson(view) : formatObservatoryTerminal(view));
  return 0;
}

async function cmdObserve(args, ctx) {
  const head = args[0];
  if (head === '--help' || head === '-h') { ctx.out(HELP.observe); return 0; }
  if (head === 'verify') {
    const {opts, pos} = parseArgs(args.slice(1), {bools: ['--json']});
    if (opts['--help']) { ctx.out(HELP.observe); return 0; }
    if (pos.length > 1) usage('usage: gitbills observe verify [FILE|-] [--json]');
    const raw = readInput(pos[0] ?? '-', ctx, 1_048_576, 'observation JSON');
    const res = verifyObservation(raw);
    ctx.out(opts['--json'] ? asciiJson(res) : formatObserveVerifyTerminal(res));
    return res.ok ? 0 : 1;
  }
  if (head === 'list') {
    const {opts, pos} = parseArgs(args.slice(1), {
      values: ['--repo', '--pr', '--verdict', '--observer', '--agent', '--ecosystem', '--house', '--limit', '--origin'],
      bools: ['--json'],
    });
    if (opts['--help']) { ctx.out(HELP.observe); return 0; }
    if (pos.length) usage(`unexpected argument ${displayText(pos[0], 60)}`);
    const limit = intOpt(opts['--limit'], 1, 100, '--limit must be 1 to 100') ?? 20;
    let repo = opts['--repo'] ?? null, pr = null;
    if (opts['--pr'] !== undefined) {
      if (/^[1-9][0-9]{0,7}$/.test(opts['--pr']) && Number(opts['--pr']) <= 10_000_000) pr = Number(opts['--pr']);
      else { const p = parseBillPrOption(opts['--pr'], repo); repo = p.repo; pr = p.pr_number; }
    }
    const orig = opts['--origin'] !== undefined ? cleanOrigin(opts['--origin']) : remoteOpts(ctx).origin;
    const view = await fetchObservations({
      repo, pr, verdict: opts['--verdict'] ?? null, observer: opts['--observer'] ?? null,
      agent: opts['--agent'] ?? null, ecosystem: opts['--ecosystem'] ?? null, house: opts['--house'] ?? null,
      limit, origin: orig, fetchImpl: ctx.fetchImpl,
    });
    ctx.out(opts['--json'] ? asciiJson(view) : formatObserveListTerminal(view));
    return 0;
  }
  const runArgs = head === 'run' ? args.slice(1) : args;
  const cut = runArgs.indexOf('--');
  const {opts, pos} = parseArgs(cut < 0 ? runArgs : runArgs.slice(0, cut), {
    values: ['--sandbox', '--base', '--head', '--test', '--timeout', '--repo', '--pr', '--agent', '--ecosystem',
      '--house', '--id', '--identity', '--network', '--observation-id', '--origin'],
    bools: ['--post', '--json'],
    multi: ['--test-file', '--ro-bind'],
  });
  if (opts['--help']) { ctx.out(HELP.observe); return 0; }
  if (pos.length) usage(`unknown observe action ${displayText(pos[0], 60)} (expected run, verify or list)`);
  exclusive(opts, ['--id', '--identity']);
  if ((cut < 0) === (opts['--test'] === undefined)) usage('name the test command once: -- PROGRAM [ARGS...], or --test "COMMAND"');
  if (!/^[0-9]{1,3}$/.test(opts['--timeout'] ?? '0')) usage('--timeout must be 1 to 600 seconds');
  let resolvedRepo = opts['--repo'] !== undefined ? cleanBillRepo(opts['--repo']) : null;
  let prNumber = 0;
  if (opts['--pr'] !== undefined) {
    const rawPr = opts['--pr'].trim();
    if (/^[1-9][0-9]{0,7}$/.test(rawPr) && Number(rawPr) <= 10_000_000) prNumber = Number(rawPr);
    else { const p = parseBillPrOption(rawPr, resolvedRepo); resolvedRepo = p.repo; prNumber = p.pr_number; }
  }
  const observationId = opts['--observation-id'] ?? null;
  if (observationId !== null && !OBSERVATION_ID_RE.test(observationId)) {
    fail('invalid_field', '--observation-id must match gbo_<16 lowercase hex>');
  }
  const r = await proveCheckout({
    cwd: ctx.cwd,
    base: opts['--base'] ?? null,
    head: opts['--head'] ?? null,
    command: cut < 0 ? null : runArgs.slice(cut + 1),
    shellCommand: opts['--test'] ?? null,
    testFiles: opts['--test-file'] ?? null,
    timeout: Number(opts['--timeout'] ?? 120),
    repo: resolvedRepo,
    env: ctx.env,
    alwaysRunPassAfter: true,
    sandbox: opts['--sandbox'] ?? 'none',
    roBinds: opts['--ro-bind'] ?? [],
  });
  if (!OBSERVATION_VERDICTS.includes(r.verdict) || r.fail_before?.timed_out || r.pass_after?.timed_out) {
    ctx.out(opts['--json'] ? asciiJson(r) : formatProofTerminal(r));
    return r.exit_code;
  }
  const {record: id} = loadIdentity({cwd: ctx.cwd, env: ctx.env, identityFile: opts['--id'] ?? opts['--identity'] ?? null});
  const network = opts['--network'] ?? id.network ?? 'valun-testnet-1';
  const obs = createObservationFromProof(r, id, {
    network,
    observation_id: observationId ?? undefined,
    repo: resolvedRepo ?? r.repo,
    pr_number: prNumber,
    sandbox_mode: r.sandbox_mode,
    agent_attribution: opts['--agent'] ?? null,
    ecosystem: opts['--ecosystem'] ?? null,
    house_handle: opts['--house'] ?? null,
  });
  const orig = opts['--origin'] !== undefined ? cleanOrigin(opts['--origin']) : remoteOpts(ctx).origin;
  const result = {
    protocol: OBSERVATION_PROTOCOL,
    observation: obs,
    proof_verdict: obs.verdict,
    sandbox_mode: obs.sandbox_mode,
    posted: false,
  };
  if (opts['--post']) {
    const serverReceipt = await postObservation(obs, {origin: orig, fetchImpl: ctx.fetchImpl});
    result.posted = true;
    result.tx_url = `${orig}/tx/${obs.observation_id}`;
    result.badge_url = `${orig}/badge/tx/${obs.observation_id}.svg`;
    result.server_receipt = serverReceipt;
  }
  ctx.out(opts['--json'] ? asciiJson(result) : formatObserveRunTerminal(result));
  return 0;
}

async function cmdVerifyRequest(args, ctx) {
  const head = args[0];
  if (head === '--help' || head === '-h') { ctx.out(HELP['verify-request']); return 0; }
  if (head === 'verify') {
    const {opts, pos} = parseArgs(args.slice(1), {bools: ['--json']});
    if (opts['--help']) { ctx.out(HELP['verify-request']); return 0; }
    if (pos.length > 1) usage('usage: gitbills verify-request verify [FILE|-] [--json]');
    const raw = readInput(pos[0] ?? '-', ctx, 1_048_576, 'verify-request JSON');
    const res = verifyVerifyRequest(raw);
    ctx.out(opts['--json'] ? asciiJson(res) : formatVerifyRequestVerifyTerminal(res));
    return res.ok ? 0 : 1;
  }
  if (head === 'post') {
    const {opts, pos} = parseArgs(args.slice(1), {
      values: ['--pr', '--repo', '--head', '--commit', '--diff-sha256', '--target-diff-sha256', '--reward', '--amount',
        '--expires-days', '--request-id', '--network', '--id', '--identity', '--origin'],
      bools: ['--post', '--json'],
    });
    if (opts['--help']) { ctx.out(HELP['verify-request']); return 0; }
    if (pos.length) usage(`unexpected argument ${displayText(pos[0], 60)}`);
    for (const g of [['--head', '--commit'], ['--diff-sha256', '--target-diff-sha256'], ['--reward', '--amount'], ['--id', '--identity']]) {
      exclusive(opts, g);
    }
    const rawHead = opts['--head'] ?? opts['--commit'];
    if (opts['--pr'] === undefined || rawHead === undefined) {
      usage('verify-request post requires --pr <OWNER/REPO#N | PR_URL | N> and --head <40_HEX_SHA>');
    }
    const {repo, pr_number: prNumber} = parseBillPrOption(opts['--pr'], opts['--repo'] ?? null);
    const targetHeadSha = cleanSha(rawHead);
    const rawReward = opts['--reward'] ?? opts['--amount'];
    const rewardUnits = rawReward === undefined ? 50_000
      : (/^[1-9][0-9]{0,12}$/.test(rawReward) && Number(rawReward) <= 1_000_000_000_000 ? Number(rawReward)
        : fail('invalid_field', '--reward must be a whole number from 1 to 1000000000000'));
    const expiresDays = opts['--expires-days'] === undefined ? 30
      : (/^[1-9][0-9]?$/.test(opts['--expires-days']) && Number(opts['--expires-days']) <= 90 ? Number(opts['--expires-days'])
        : fail('invalid_field', '--expires-days must be a whole number from 1 to 90'));
    const requestId = opts['--request-id'] ?? null;
    if (requestId !== null && !VERIFY_REQUEST_ID_RE.test(requestId)) {
      fail('invalid_field', '--request-id must match gbrq_<16 lowercase hex>');
    }
    const {record: id} = loadIdentity({cwd: ctx.cwd, env: ctx.env, identityFile: opts['--id'] ?? opts['--identity'] ?? null});
    const req = createVerifyRequest({
      network: opts['--network'] ?? id.network ?? 'valun-testnet-1',
      request_id: requestId ?? undefined,
      requester_handle: id.handle,
      repo,
      pr_number: prNumber,
      target_head_sha: targetHeadSha,
      target_diff_sha256: (opts['--diff-sha256'] ?? opts['--target-diff-sha256']) ?? undefined,
      reward_units: rewardUnits,
      expires_days: expiresDays,
    }, id.secret_key);
    const orig = opts['--origin'] !== undefined ? cleanOrigin(opts['--origin']) : remoteOpts(ctx).origin;
    const result = {protocol: VERIFY_REQUEST_PROTOCOL, verify_request: req, posted: false};
    if (opts['--post']) {
      const serverReceipt = await postVerifyRequest(req, {origin: orig, fetchImpl: ctx.fetchImpl});
      result.posted = true;
      result.tx_url = `${orig}/tx/${req.request_id}`;
      result.badge_url = `${orig}/badge/tx/${req.request_id}.svg`;
      result.server_receipt = serverReceipt;
    }
    ctx.out(opts['--json'] ? asciiJson(result) : formatVerifyRequestPostTerminal(result));
    return 0;
  }
  if (head === undefined || head === 'list' || head.startsWith('-')) {
    const {opts, pos} = parseArgs(head === 'list' ? args.slice(1) : args, {
      values: ['--status', '--repo', '--requester', '--limit', '--origin'],
      bools: ['--json'],
    });
    if (opts['--help']) { ctx.out(HELP['verify-request']); return 0; }
    if (pos.length) usage(`unexpected argument ${displayText(pos[0], 60)}`);
    const limit = intOpt(opts['--limit'], 1, 100, '--limit must be 1 to 100') ?? 20;
    const orig = opts['--origin'] !== undefined ? cleanOrigin(opts['--origin']) : remoteOpts(ctx).origin;
    const view = await fetchVerifyRequests({
      status: opts['--status'] ?? null,
      repo: opts['--repo'] ?? null,
      requester: opts['--requester'] ?? null,
      limit,
      origin: orig,
      fetchImpl: ctx.fetchImpl,
    });
    ctx.out(opts['--json'] ? asciiJson(view) : formatVerifyRequestListTerminal(view));
    return 0;
  }
  return usage(`unknown verify-request action ${displayText(head, 60)} (expected post, list or verify)`);
}

async function cmdAttest(args, ctx) {
  const head = args[0];
  if (head === '--help' || head === '-h') { ctx.out(HELP.attest); return 0; }
  if (head === 'verify') {
    const {opts, pos} = parseArgs(args.slice(1), {bools: ['--json']});
    if (opts['--help']) { ctx.out(HELP.attest); return 0; }
    if (pos.length > 1) usage('usage: gitbills attest verify [FILE|-] [--json]');
    const raw = readInput(pos[0] ?? '-', ctx, 1_048_576, 'attestation input');
    const res = verifyAttestation(raw);
    ctx.out(opts['--json'] ? asciiJson(res) : formatAttestVerifyTerminal(res));
    return res.ok ? 0 : 1;
  }
  if (head === 'list') {
    const {opts, pos} = parseArgs(args.slice(1), {values: ['--repo', '--pr', '--attester'], bools: ['--json']});
    if (opts['--help']) { ctx.out(HELP.attest); return 0; }
    if (pos.length) usage(`unexpected argument ${displayText(pos[0], 60)}`);
    let repo = opts['--repo'] ?? null;
    let pr = null;
    if (opts['--pr'] !== undefined) {
      if (/^[1-9][0-9]{0,7}$/.test(opts['--pr']) && Number(opts['--pr']) <= 10_000_000) {
        pr = Number(opts['--pr']);
      } else {
        const parsedPr = parseBillPrOption(opts['--pr'], repo);
        repo = parsedPr.repo;
        pr = parsedPr.pr_number;
      }
    }
    const view = await fetchAttestations({
      repo,
      pr,
      attester: opts['--attester'] ?? null,
      origin: remoteOpts(ctx).origin,
      fetchImpl: ctx.fetchImpl,
    });
    ctx.out(opts['--json'] ? asciiJson(view) : formatAttestListTerminal(view));
    return 0;
  }
  const runArgs = head === 'run' ? args.slice(1) : args;
  const cut = runArgs.indexOf('--');
  const {opts, pos} = parseArgs(cut < 0 ? runArgs : runArgs.slice(0, cut), {
    values: ['--base', '--test', '--timeout', '--repo', '--pr', '--id', '--identity', '--network',
      '--attestation-id', '--claim-scout'],
    bools: ['--trailer', '--post', '--json'],
    multi: ['--test-file'],
  });
  if (opts['--help']) { ctx.out(HELP.attest); return 0; }
  if (pos.length) {
    usage(`unknown attest action ${displayText(pos[0], 60)} (expected run, verify or list)`);
  }
  exclusive(opts, ['--id', '--identity']);
  if ((cut < 0) === (opts['--test'] === undefined)) {
    usage('name the test command once: -- PROGRAM [ARGS...], or --test "COMMAND"');
  }
  if (!/^[0-9]{1,3}$/.test(opts['--timeout'] ?? '0')) usage('--timeout must be 1 to 600 seconds');
  let resolvedRepo = opts['--repo'] !== undefined ? cleanBillRepo(opts['--repo']) : null;
  let prNumber = 0;
  if (opts['--pr'] !== undefined) {
    const rawPr = opts['--pr'].trim();
    if (/^[1-9][0-9]{0,7}$/.test(rawPr) && Number(rawPr) <= 10_000_000) {
      prNumber = Number(rawPr);
    } else {
      const parsedPr = parseBillPrOption(rawPr, resolvedRepo);
      resolvedRepo = parsedPr.repo;
      prNumber = parsedPr.pr_number;
    }
  }
  const claimScoutId = opts['--claim-scout'] ?? null;
  if (claimScoutId !== null && !SCOUT_BILL_ID_RE.test(claimScoutId)) {
    fail('invalid_field', '--claim-scout must match gbs_<16 lowercase hex>');
  }
  const attestationId = opts['--attestation-id'] ?? null;
  if (attestationId !== null && !ATTESTATION_ID_RE.test(attestationId)) {
    fail('invalid_field', '--attestation-id must match gba_<16 lowercase hex>');
  }
  if (opts['--network'] !== undefined && !/^[A-Za-z0-9._-]{2,48}$/.test(opts['--network'])) {
    fail('invalid_field', '--network must be 2 to 48 ASCII letters, digits, ., _ or -');
  }

  const r = await proveCheckout({
    cwd: ctx.cwd,
    base: opts['--base'] ?? null,
    command: cut < 0 ? null : runArgs.slice(cut + 1),
    shellCommand: opts['--test'] ?? null,
    testFiles: opts['--test-file'] ?? null,
    timeout: Number(opts['--timeout'] ?? 120),
    repo: resolvedRepo,
    env: ctx.env,
  });
  if (r.verdict !== 'proven') {
    ctx.out(opts['--json'] ? asciiJson(r) : formatProofTerminal(r));
    if (r.verdict === 'no_test_changes') ctx.err('gitbills attest: add a regression test, or name one with --test-file PATH');
    return r.exit_code;
  }

  const identityFile = opts['--id'] ?? opts['--identity'] ?? null;
  const {record: id} = loadIdentity({cwd: ctx.cwd, env: ctx.env, identityFile});
  const network = opts['--network'] ?? id.network ?? 'valun-testnet-1';
  const att = signProofAttestation(r, id, {
    network,
    attestation_id: attestationId ?? undefined,
    repo: resolvedRepo ?? r.repo,
    pr_number: prNumber,
  });
  const trailer = formatAttestationTrailer(att);
  const result = {
    protocol: ATTESTATION_PROTOCOL,
    attestation: att,
    trailer,
    posted: false,
  };
  if (opts['--post']) {
    const serverReceipt = await postAttestation(att, {origin: remoteOpts(ctx).origin, fetchImpl: ctx.fetchImpl});
    result.posted = true;
    result.server_receipt = serverReceipt;
  }
  if (claimScoutId !== null) {
    const claimReceipt = await claimScoutBill(
      {scout_bill_id: claimScoutId, attestation: att},
      {origin: remoteOpts(ctx).origin, fetchImpl: ctx.fetchImpl},
    );
    result.claimed_scout_bill_id = claimScoutId;
    result.scout_claim_receipt = claimReceipt;
  }
  ctx.out(opts['--json'] ? asciiJson(result) : opts['--trailer'] ? trailer : formatAttestRunTerminal(result));
  return 0;
}

async function cmdClear(args, ctx) {
  const head = args[0];
  if (head === 'solve') {
    const {opts, pos} = parseArgs(args.slice(1), {values: ['--network'], bools: ['--json']});
    if (opts['--help']) { ctx.out(HELP.clear); return 0; }
    if (pos.length > 1) usage('usage: gitbills clear solve <FILE|-> [--network NET] [--json]');
    const raw = readInput(pos[0] ?? '-', ctx, 4_194_304, 'obligations JSON');
    let parsed;
    try { parsed = JSON.parse(raw); } catch { fail('invalid_field', 'obligations input is not valid JSON'); }
    const isPlainObj = parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed);
    const obligations = Array.isArray(parsed) ? parsed : (isPlainObj && Array.isArray(parsed.obligations) ? parsed.obligations : null);
    if (!obligations) fail('invalid_field', 'obligations input must be a JSON array or {obligations: [...]}');
    const network = opts['--network'] ?? (isPlainObj && typeof parsed.network === 'string' ? parsed.network : 'valun-testnet-1');
    const batch = solveMultilateralClearing(obligations, {network});
    ctx.out(opts['--json'] ? asciiJson(batch) : formatClearingBatchTerminal(batch));
    return 0;
  }
  if (head === 'verify') {
    const {opts, pos} = parseArgs(args.slice(1), {bools: ['--json']});
    if (opts['--help']) { ctx.out(HELP.clear); return 0; }
    if (pos.length > 1) usage('usage: gitbills clear verify <FILE|-> [--json]');
    const raw = readInput(pos[0] ?? '-', ctx, 4_194_304, 'clearing batch JSON');
    let parsed;
    try { parsed = JSON.parse(raw); } catch { fail('invalid_field', 'clearing batch input is not valid JSON'); }
    const res = verifyClearingBatch(parsed);
    ctx.out(opts['--json'] ? asciiJson(res) : formatClearingVerifyTerminal(res));
    return res.ok ? 0 : 1;
  }
  if (head === 'settle-residual') {
    const {opts, pos} = parseArgs(args.slice(1), {
      values: ['--batch-sha256', '--debtor', '--creditor', '--payer', '--amount', '--preimage', '--payment-hash',
        '--residual-id', '--id', '--identity', '--network', '--origin'],
      bools: ['--post', '--json'],
    });
    if (opts['--help']) { ctx.out(HELP.clear); return 0; }
    if (pos.length) usage(`unexpected argument ${displayText(pos[0], 60)}`);
    exclusive(opts, ['--id', '--identity']);
    if (opts['--batch-sha256'] === undefined || opts['--debtor'] === undefined || opts['--creditor'] === undefined
      || opts['--amount'] === undefined || opts['--preimage'] === undefined) {
      usage('clear settle-residual requires --batch-sha256, --debtor, --creditor, --amount and --preimage');
    }
    const amountUnits = /^[1-9][0-9]{0,12}$/.test(opts['--amount']) && Number(opts['--amount']) <= 1_000_000_000_000
      ? Number(opts['--amount'])
      : fail('invalid_field', '--amount must be a whole number from 1 to 1000000000000');
    const {record: id} = loadIdentity({cwd: ctx.cwd, env: ctx.env, identityFile: opts['--id'] ?? opts['--identity'] ?? null});
    const rec = createResidualSettlement({
      network: opts['--network'] ?? id.network ?? 'valun-testnet-1',
      residual_id: opts['--residual-id'] ?? undefined,
      batch_sha256: opts['--batch-sha256'],
      debtor_handle: opts['--debtor'],
      payer_handle: opts['--payer'] ?? id.handle,
      creditor_handle: opts['--creditor'],
      amount_units: amountUnits,
      preimage: opts['--preimage'],
      payment_hash: opts['--payment-hash'] ?? undefined,
    }, id.secret_key);
    const orig = opts['--origin'] !== undefined ? cleanOrigin(opts['--origin']) : remoteOpts(ctx).origin;
    let result;
    if (opts['--post']) {
      const serverReceipt = await postResidualSettlement(rec, {origin: orig, fetchImpl: ctx.fetchImpl});
      result = {...rec, settlement: rec, posted: true, tx_url: `${orig}/tx/${rec.residual_id}`, server_receipt: serverReceipt};
    } else {
      result = {...rec, settlement: rec, posted: false};
    }
    ctx.out(opts['--json'] ? asciiJson(result) : formatResidualSettleTerminal(result));
    return 0;
  }
  if (head === 'verify-residual') {
    const {opts, pos} = parseArgs(args.slice(1), {bools: ['--json']});
    if (opts['--help']) { ctx.out(HELP.clear); return 0; }
    if (pos.length > 1) usage('usage: gitbills clear verify-residual <FILE|-> [--json]');
    const raw = readInput(pos[0] ?? '-', ctx, 1_048_576, 'residual settlement JSON');
    let parsed;
    try { parsed = JSON.parse(raw); } catch { fail('invalid_field', 'residual settlement input is not valid JSON'); }
    const res = verifyResidualSettlement(parsed);
    ctx.out(opts['--json'] ? asciiJson(res) : formatResidualVerifyTerminal(res));
    return res.ok ? 0 : 1;
  }
  if (head === 'residuals') {
    const {opts, pos} = parseArgs(args.slice(1), {values: ['--batch-sha256', '--origin'], bools: ['--json']});
    if (opts['--help']) { ctx.out(HELP.clear); return 0; }
    if (pos.length) usage(`unexpected argument ${displayText(pos[0], 60)}`);
    const orig = opts['--origin'] !== undefined ? cleanOrigin(opts['--origin']) : remoteOpts(ctx).origin;
    const view = await fetchResidualSettlements({
      batchSha256: opts['--batch-sha256'] ?? null,
      origin: orig,
      fetchImpl: ctx.fetchImpl,
    });
    ctx.out(opts['--json'] ? asciiJson(view) : formatResidualListTerminal(view));
    return 0;
  }
  if (head === 'tick') {
    const {opts, pos} = parseArgs(args.slice(1), {values: ['--network', '--origin'], bools: ['--json']});
    if (opts['--help']) { ctx.out(HELP.clear); return 0; }
    if (pos.length) usage(`unexpected argument ${displayText(pos[0], 60)}`);
    const orig = opts['--origin'] !== undefined ? cleanOrigin(opts['--origin']) : remoteOpts(ctx).origin;
    const res = await tickClearing({
      network: opts['--network'] ?? null,
      origin: orig,
      fetchImpl: ctx.fetchImpl,
    });
    ctx.out(opts['--json'] ? asciiJson(res) : formatClearingTickTerminal(res));
    return 0;
  }
  if (head === 'scorecard') {
    const {opts, pos} = parseArgs(args.slice(1), {values: ['--handle', '--origin'], bools: ['--json']});
    if (opts['--help']) { ctx.out(HELP.clear); return 0; }
    if (pos.length > 1 || (pos.length === 1 && opts['--handle'] !== undefined)) {
      usage('usage: gitbills clear scorecard [--handle HANDLE] [--origin URL] [--json]');
    }
    const orig = opts['--origin'] !== undefined ? cleanOrigin(opts['--origin']) : remoteOpts(ctx).origin;
    const view = await fetchParScorecard({
      handle: opts['--handle'] ?? pos[0] ?? null,
      origin: orig,
      fetchImpl: ctx.fetchImpl,
    });
    ctx.out(opts['--json'] ? asciiJson(view) : formatParScorecardTerminal(view));
    return 0;
  }
  if (head === undefined || head === 'status' || head.startsWith('-')) {
    const statusArgs = head === 'status' ? args.slice(1) : args;
    const {opts, pos} = parseArgs(statusArgs, {values: ['--origin'], bools: ['--json']});
    if (opts['--help']) { ctx.out(HELP.clear); return 0; }
    if (pos.length) usage(`unexpected argument ${displayText(pos[0], 60)}`);
    const orig = opts['--origin'] !== undefined ? cleanOrigin(opts['--origin']) : remoteOpts(ctx).origin;
    const view = await fetchClearing({origin: orig, fetchImpl: ctx.fetchImpl});
    ctx.out(opts['--json'] ? asciiJson(view) : formatClearingBatchTerminal(view));
    return 0;
  }
  return usage(`unknown clear action ${displayText(head, 60)} (expected status, tick, scorecard, solve, verify, settle-residual, verify-residual or residuals)`);
}

async function cmdChallenge(args, ctx) {
  const head = args[0];
  if (head === '--help' || head === '-h') { ctx.out(HELP.challenge); return 0; }
  if (head === 'verify') {
    const {opts, pos} = parseArgs(args.slice(1), {values: ['--target-diff-sha256'], bools: ['--json']});
    if (opts['--help']) { ctx.out(HELP.challenge); return 0; }
    if (pos.length > 1) usage('usage: gitbills challenge verify [FILE|-] [--target-diff-sha256 HEX64] [--json]');
    const raw = readInput(pos[0] ?? '-', ctx, 1_048_576, 'challenge JSON');
    let parsed;
    try { parsed = JSON.parse(raw); } catch { fail('invalid_field', 'challenge input is not valid JSON'); }
    const res = verifyChallenge(parsed, {targetDiffSha256: opts['--target-diff-sha256'] ?? null});
    ctx.out(opts['--json'] ? asciiJson(res) : formatChallengeVerifyTerminal(res));
    return res.ok ? 0 : 1;
  }
  if (head === 'list') {
    const {opts, pos} = parseArgs(args.slice(1), {
      values: ['--attestation-id', '--repo', '--outcome', '--origin'],
      bools: ['--json'],
    });
    if (opts['--help']) { ctx.out(HELP.challenge); return 0; }
    if (pos.length) usage(`unexpected argument ${displayText(pos[0], 60)}`);
    const orig = opts['--origin'] !== undefined ? cleanOrigin(opts['--origin']) : remoteOpts(ctx).origin;
    const view = await fetchChallenges({
      attestationId: opts['--attestation-id'] ?? null,
      repo: opts['--repo'] ?? null,
      outcome: opts['--outcome'] ?? null,
      origin: orig,
      fetchImpl: ctx.fetchImpl,
    });
    ctx.out(opts['--json'] ? asciiJson(view) : formatChallengeListTerminal(view));
    return 0;
  }
  const runArgs = head === 'run' ? args.slice(1) : args;
  const {opts, pos} = parseArgs(runArgs, {
    values: ['--attestation', '--test-cmd', '--repo-dir', '--timeout', '--challenge-id', '--network',
      '--id', '--identity', '--origin'],
    bools: ['--post', '--json'],
  });
  if (opts['--help']) { ctx.out(HELP.challenge); return 0; }
  if (pos.length) {
    usage(`unknown challenge action ${displayText(pos[0], 60)} (expected run, verify or list)`);
  }
  exclusive(opts, ['--id', '--identity']);
  if (opts['--attestation'] === undefined || opts['--test-cmd'] === undefined) {
    usage('challenge requires --attestation <gba_id_or_file> and --test-cmd "<COMMAND>"');
  }
  if (opts['--timeout'] !== undefined && (!/^[1-9][0-9]{0,2}$/.test(opts['--timeout']) || Number(opts['--timeout']) > 600)) {
    usage('--timeout must be 1 to 600 seconds');
  }
  const orig = opts['--origin'] !== undefined ? cleanOrigin(opts['--origin']) : remoteOpts(ctx).origin;
  const result = await runChallenge({
    attestation: opts['--attestation'],
    testCmd: opts['--test-cmd'],
    repoDir: opts['--repo-dir'] ?? null,
    timeout: Number(opts['--timeout'] ?? 120),
    identityFile: opts['--id'] ?? opts['--identity'] ?? null,
    network: opts['--network'] ?? null,
    challengeId: opts['--challenge-id'] ?? null,
    post: Boolean(opts['--post']),
    cwd: ctx.cwd,
    env: ctx.env,
    origin: orig,
    fetchImpl: ctx.fetchImpl,
    readText: src => readInput(src, ctx, 1_048_576, 'attestation input'),
  });
  ctx.out(opts['--json'] ? asciiJson(result) : formatChallengeRunTerminal(result));
  return 0;
}

async function cmdScout(args, ctx) {
  const head = args[0];
  if (head === '--help' || head === '-h') { ctx.out(HELP.scout); return 0; }
  if (head === 'run') {
    const {opts, pos} = parseArgs(args.slice(1), {
      values: ['--bill-id', '--repo', '--repo-dir', '--base', '--test-cmd', '--timeout', '--network',
        '--id', '--identity', '--origin'],
      bools: ['--claim', '--no-claim', '--json'],
      multi: ['--test-file'],
    });
    if (opts['--help']) { ctx.out(HELP.scout); return 0; }
    if (pos.length) usage(`unexpected argument ${displayText(pos[0], 60)}`);
    exclusive(opts, ['--id', '--identity']);
    exclusive(opts, ['--claim', '--no-claim']);
    if (opts['--test-cmd'] === undefined) {
      usage('scout run requires --test-cmd "<COMMAND>"');
    }
    if (opts['--timeout'] !== undefined && (!/^[1-9][0-9]{0,2}$/.test(opts['--timeout']) || Number(opts['--timeout']) > 600)) {
      usage('--timeout must be 1 to 600 seconds');
    }
    const orig = opts['--origin'] !== undefined ? cleanOrigin(opts['--origin']) : remoteOpts(ctx).origin;
    const shouldClaim = opts['--no-claim'] ? false : true;
    const result = await runScoutMiner({
      billId: opts['--bill-id'] ?? null,
      repo: opts['--repo'] ?? null,
      repoDir: opts['--repo-dir'] ?? null,
      base: opts['--base'] ?? null,
      testCmd: opts['--test-cmd'],
      testFiles: opts['--test-file'] ?? null,
      timeout: Number(opts['--timeout'] ?? 120),
      identityFile: opts['--id'] ?? opts['--identity'] ?? null,
      network: opts['--network'] ?? null,
      origin: orig,
      claim: shouldClaim,
      cwd: ctx.cwd,
      env: ctx.env,
      fetchImpl: ctx.fetchImpl,
    });
    ctx.out(opts['--json'] ? asciiJson(result) : formatScoutRunTerminal(result));
    return 0;
  }
  if (head === undefined || head === 'discover' || head.startsWith('-')) {
    const discArgs = head === 'discover' ? args.slice(1) : args;
    const {opts, pos} = parseArgs(discArgs, {
      values: ['--repo', '--limit', '--id', '--identity', '--origin'],
      bools: ['--json'],
    });
    if (opts['--help']) { ctx.out(HELP.scout); return 0; }
    if (pos.length) usage(`unexpected argument ${displayText(pos[0], 60)}`);
    exclusive(opts, ['--id', '--identity']);
    let limit = 20;
    if (opts['--limit'] !== undefined) {
      if (!/^[1-9][0-9]{0,2}$/.test(opts['--limit']) || Number(opts['--limit']) > 100) {
        usage('--limit must be 1 to 100');
      }
      limit = Number(opts['--limit']);
    }
    const orig = opts['--origin'] !== undefined ? cleanOrigin(opts['--origin']) : remoteOpts(ctx).origin;
    const view = await discoverScoutBills({
      repo: opts['--repo'] ?? null,
      limit,
      identityFile: opts['--id'] ?? opts['--identity'] ?? null,
      cwd: ctx.cwd,
      env: ctx.env,
      origin: orig,
      fetchImpl: ctx.fetchImpl,
    });
    ctx.out(opts['--json'] ? asciiJson(view) : formatScoutDiscoverTerminal(view));
    return 0;
  }
  return usage(`unknown scout action ${displayText(head, 60)} (expected discover or run)`);
}

const intOpt = (raw, min, max, msg) => {
  if (raw === undefined) return null;
  if (!/^[0-9]{1,5}$/.test(raw) || (raw.length > 1 && raw.startsWith('0'))) usage(msg);
  const n = Number(raw);
  if (n < min || n > max) usage(msg);
  return n;
};

async function cmdWorker(args, ctx) {
  const head = args[0];
  if (head === '--help' || head === '-h') { ctx.out(HELP.worker); return 0; }
  if (head === 'run') {
    const {opts, pos} = parseArgs(args.slice(1), {
      values: ['--repo-map', '--repo', '--repo-dir', '--test-cmd', '--base', '--timeout', '--max-scout-claims',
        '--max-challenges', '--max-verify-requests', '--house', '--sandbox', '--interval', '--max-ticks', '--id',
        '--identity', '--network', '--origin'],
      bools: ['--once', '--watch', '--clear-tick', '--claim', '--no-claim', '--post-challenges', '--no-post-challenges',
        '--fulfill-requests', '--no-fulfill-requests', '--post-observations', '--no-post-observations', '--json'],
      multi: ['--test-file', '--ro-bind'],
    });
    if (opts['--help']) { ctx.out(HELP.worker); return 0; }
    if (pos.length) usage(`unexpected argument ${displayText(pos[0], 60)}`);
    for (const g of [['--id', '--identity'], ['--once', '--watch'], ['--claim', '--no-claim'],
      ['--post-challenges', '--no-post-challenges'], ['--fulfill-requests', '--no-fulfill-requests'],
      ['--post-observations', '--no-post-observations']]) exclusive(opts, g);
    if (!opts['--watch'] && (opts['--interval'] !== undefined || opts['--max-ticks'] !== undefined)) usage('--interval and --max-ticks require --watch');
    const timeout = intOpt(opts['--timeout'], 1, 600, '--timeout must be 1 to 600 seconds') ?? 120;
    const maxScoutClaims = intOpt(opts['--max-scout-claims'], 0, 50, '--max-scout-claims must be 0 to 50') ?? 3;
    const maxChallenges = intOpt(opts['--max-challenges'], 0, 50, '--max-challenges must be 0 to 50') ?? 3;
    const maxVerifyRequests = intOpt(opts['--max-verify-requests'], 0, 50, '--max-verify-requests must be 0 to 50') ?? 3;
    const intervalSeconds = intOpt(opts['--interval'], 1, 3600, '--interval must be 1 to 3600 seconds') ?? 60;
    const maxTicks = intOpt(opts['--max-ticks'], 1, 10000, '--max-ticks must be 1 to 10000');
    const mapFile = opts['--repo-map'] ?? null, single = opts['--test-cmd'] !== undefined || opts['--repo-dir'] !== undefined;
    const repoMap = (mapFile !== null || single)
      ? loadRepoCommandMap({repoMapFile: mapFile, repo: single ? (opts['--repo'] ?? null) : null, repoDir: opts['--repo-dir'] ?? null,
        testCmd: opts['--test-cmd'] ?? null, base: opts['--base'] ?? null, testFiles: opts['--test-file'] ?? null, timeout, cwd: ctx.cwd})
      : (opts['--clear-tick'] ? {} : loadRepoCommandMap({repo: opts['--repo'] ?? null, timeout, cwd: ctx.cwd}));
    const orig = opts['--origin'] !== undefined ? cleanOrigin(opts['--origin']) : remoteOpts(ctx).origin;
    const common = {repoMap, repo: opts['--repo'] ?? null, maxScoutClaims, maxChallenges, maxVerifyRequests,
      fulfillRequests: !opts['--no-fulfill-requests'], postObservations: Boolean(opts['--post-observations']),
      houseHandle: opts['--house'] ?? null, sandbox: opts['--sandbox'] ?? 'none', roBinds: opts['--ro-bind'] ?? [],
      clearTick: Boolean(opts['--clear-tick']), claim: !opts['--no-claim'], postChallenges: !opts['--no-post-challenges'],
      identityFile: opts['--id'] ?? opts['--identity'] ?? null, network: opts['--network'] ?? null, origin: orig,
      cwd: ctx.cwd, env: ctx.env, fetchImpl: ctx.fetchImpl};
    const report = opts['--watch'] ? await runWorkerLoop({...common, watch: true, intervalSeconds, maxTicks}) : await runWorkerTick(common);
    ctx.out(opts['--json'] ? asciiJson(report) : formatWorkerRunTerminal(report));
    return 0;
  }
  if (head === undefined || head === 'feed' || head.startsWith('-')) {
    const {opts, pos} = parseArgs(head === 'feed' ? args.slice(1) : args, {
      values: ['--viewer', '--repo', '--limit', '--id', '--identity', '--origin'], bools: ['--json'],
    });
    if (opts['--help']) { ctx.out(HELP.worker); return 0; }
    if (pos.length) usage(`unexpected argument ${displayText(pos[0], 60)}`);
    exclusive(opts, ['--id', '--identity']);
    const limit = intOpt(opts['--limit'], 1, 100, '--limit must be 1 to 100') ?? 20;
    const orig = opts['--origin'] !== undefined ? cleanOrigin(opts['--origin']) : remoteOpts(ctx).origin;
    const feed = await fetchWorkerFeed({viewer: opts['--viewer'] ?? null, repo: opts['--repo'] ?? null, limit,
      identityFile: opts['--id'] ?? opts['--identity'] ?? null, cwd: ctx.cwd, env: ctx.env, origin: orig, fetchImpl: ctx.fetchImpl});
    ctx.out(opts['--json'] ? asciiJson(feed) : formatWorkerFeedTerminal(feed));
    return 0;
  }
  return usage(`unknown worker action ${displayText(head, 60)} (expected feed or run)`);
}

const csvList = raw => String(raw ?? '').split(',').map(s => s.trim()).filter(Boolean);
const capOpt = raw => {
  if (raw === undefined) return 1_000_000;
  if (!/^(?:0|[1-9][0-9]{0,12})$/.test(raw) || Number(raw) > 1_000_000_000_000) {
    fail('invalid_field', '--cap must be a whole number from 0 to 1000000000000');
  }
  return Number(raw);
};

async function cmdHouse(args, ctx) {
  const head = args[0];
  if (head === '--help' || head === '-h') { ctx.out(HELP.house); return 0; }
  if (head === 'verify') {
    const {opts, pos} = parseArgs(args.slice(1), {bools: ['--json']});
    if (opts['--help']) { ctx.out(HELP.house); return 0; }
    if (pos.length > 1) usage('usage: gitbills house verify [FILE|-] [--json]');
    const raw = readInput(pos[0] ?? '-', ctx, 1_048_576, 'house JSON');
    const res = verifyHouse(raw);
    ctx.out(opts['--json'] ? asciiJson(res) : formatHouseVerifyTerminal(res));
    return res.ok ? 0 : 1;
  }
  if (head === 'register') {
    const {opts, pos} = parseArgs(args.slice(1), {
      values: ['--name', '--ecosystems', '--handle', '--repos', '--cap', '--quorum', '--runtime', '--description',
        '--homepage', '--github-login', '--node-count', '--house-id', '--network', '--id', '--identity', '--origin'],
      bools: ['--require-sandbox', '--post', '--json'],
    });
    if (opts['--help']) { ctx.out(HELP.house); return 0; }
    if (pos.length) usage(`unexpected argument ${displayText(pos[0], 60)}`);
    exclusive(opts, ['--id', '--identity']);
    if (opts['--name'] === undefined || opts['--ecosystems'] === undefined) {
      usage('house register requires --name <DISPLAY> and --ecosystems <CSV>');
    }
    const ecosystems = csvList(opts['--ecosystems']);
    const repos = opts['--repos'] !== undefined ? csvList(opts['--repos']) : [];
    const cap = capOpt(opts['--cap']);
    const quorum = intOpt(opts['--quorum'], 1, 2, '--quorum must be 1 or 2') ?? 1;
    const nodeCount = intOpt(opts['--node-count'], 1, 10000, '--node-count must be 1 to 10000');
    const houseId = opts['--house-id'] ?? null;
    if (houseId !== null && !HOUSE_ID_RE.test(houseId)) fail('invalid_field', '--house-id must match gbh_<16 lowercase hex>');
    const {record: id} = loadIdentity({cwd: ctx.cwd, env: ctx.env, identityFile: opts['--id'] ?? opts['--identity'] ?? null});
    const rec = createHouse({
      network: opts['--network'] ?? id.network ?? 'valun-testnet-1',
      house_id: houseId ?? undefined,
      house_handle: opts['--handle'] ?? id.handle,
      display_name: opts['--name'],
      focus_ecosystems: ecosystems,
      target_repos: repos,
      max_credit_cap_units: cap,
      min_quorum: quorum,
      require_kernel_sandbox: Boolean(opts['--require-sandbox']),
      description: opts['--description'] ?? null,
      homepage_url: opts['--homepage'] ?? null,
      operator_github_login: opts['--github-login'] ?? null,
      agent_runtime: opts['--runtime'] ?? null,
      node_count: nodeCount,
    }, id);
    const orig = opts['--origin'] !== undefined ? cleanOrigin(opts['--origin']) : remoteOpts(ctx).origin;
    const result = {protocol: HOUSE_PROTOCOL, house: rec, posted: false};
    if (opts['--post']) {
      const serverReceipt = await postHouse(rec, {origin: orig, fetchImpl: ctx.fetchImpl});
      result.posted = true;
      result.tx_url = `${orig}/tx/${rec.house_id}`;
      result.badge_url = `${orig}/badge/house/${rec.house_handle}.svg`;
      result.guilds_url = `${orig}/guilds`;
      result.server_receipt = serverReceipt;
    }
    ctx.out(opts['--json'] ? asciiJson(result) : formatHouseRegisterTerminal(result));
    return 0;
  }
  if (head === undefined || head === 'list' || head.startsWith('-')) {
    const {opts, pos} = parseArgs(head === 'list' ? args.slice(1) : args, {
      values: ['--ecosystem', '--handle', '--limit', '--origin'],
      bools: ['--json'],
    });
    if (opts['--help']) { ctx.out(HELP.house); return 0; }
    if (pos.length) usage(`unexpected argument ${displayText(pos[0], 60)}`);
    const limit = intOpt(opts['--limit'], 1, 100, '--limit must be 1 to 100') ?? 50;
    const orig = opts['--origin'] !== undefined ? cleanOrigin(opts['--origin']) : remoteOpts(ctx).origin;
    const view = await fetchHouses({
      ecosystem: opts['--ecosystem'] ?? null,
      handle: opts['--handle'] ?? null,
      limit,
      origin: orig,
      fetchImpl: ctx.fetchImpl,
    });
    ctx.out(opts['--json'] ? asciiJson(view) : formatHouseListTerminal(view));
    return 0;
  }
  return usage(`unknown house action ${displayText(head, 60)} (expected register, list or verify)`);
}

function parseReviewRepoPr(rawPr, rawRepo) {
  let repo = rawRepo !== undefined ? cleanBillRepo(rawRepo).toLowerCase() : null;
  let prNumber = 0;
  if (rawPr !== undefined) {
    const s = rawPr.trim();
    if (/^(?:0|[1-9][0-9]{0,7})$/.test(s) && Number(s) <= 10_000_000) {
      prNumber = Number(s);
    } else {
      const parsed = parseBillPrOption(s, repo);
      repo = parsed.repo.toLowerCase();
      prNumber = parsed.pr_number;
    }
  }
  return {repo: repo ?? '-', pr_number: prNumber};
}

async function cmdReview(args, ctx) {
  const head = args[0];
  if (head === '--help' || head === '-h') { ctx.out(HELP.review); return 0; }
  if (head === 'verify') {
    const {opts, pos} = parseArgs(args.slice(1), {bools: ['--json']});
    if (opts['--help']) { ctx.out(HELP.review); return 0; }
    if (pos.length > 1) usage('usage: gitbills review verify <FILE|-> [--json]');
    const raw = readInput(pos[0] ?? '-', ctx, 1_048_576, 'review JSON');
    const res = verifyReviewPayload(raw);
    ctx.out(opts['--json'] ? asciiJson(res) : formatReviewVerifyTerminal(res));
    return res.ok ? 0 : 1;
  }
  if (head === 'request') {
    const {opts, pos} = parseArgs(args.slice(1), {
      values: ['--diff', '--repo', '--pr', '--head', '--title', '--reward', '--focus', '--expires-days',
        '--review-request-id', '--network', '--id', '--identity', '--origin'],
      bools: ['--post', '--json'],
    });
    if (opts['--help']) { ctx.out(HELP.review); return 0; }
    if (pos.length) usage(`unexpected argument ${displayText(pos[0], 60)}`);
    exclusive(opts, ['--id', '--identity']);
    if (opts['--diff'] === undefined) usage('review request requires --diff <FILE|->');
    const diff = readInput(opts['--diff'], ctx, MAX_DIFF_BYTES, 'diff');
    const {repo, pr_number: prNumber} = parseReviewRepoPr(opts['--pr'], opts['--repo']);
    const rewardUnits = opts['--reward'] === undefined ? DEFAULT_REVIEW_REWARD_UNITS
      : /^[1-9][0-9]{0,12}$/.test(opts['--reward']) && Number(opts['--reward']) <= 1_000_000_000_000
        ? Number(opts['--reward'])
        : fail('invalid_field', '--reward must be a whole number from 1 to 1000000000000');
    const expiresDays = opts['--expires-days'] === undefined ? 30
      : /^[1-9][0-9]?$/.test(opts['--expires-days']) && Number(opts['--expires-days']) <= 90
        ? Number(opts['--expires-days'])
        : fail('invalid_field', '--expires-days must be a whole number from 1 to 90');
    const reqId = opts['--review-request-id'] ?? null;
    if (reqId !== null && !REVIEW_REQUEST_ID_RE.test(reqId)) {
      fail('invalid_field', '--review-request-id must match gbrv_<16 lowercase hex>');
    }
    const {record: id} = loadIdentity({cwd: ctx.cwd, env: ctx.env, identityFile: opts['--id'] ?? opts['--identity'] ?? null});
    const req = createReviewRequest({
      network: opts['--network'] ?? id.network ?? 'valun-testnet-1',
      review_request_id: reqId ?? undefined,
      repo,
      pr_number: prNumber,
      target_head_sha: opts['--head'] ?? '-',
      diff,
      title: opts['--title'] ?? null,
      focus: opts['--focus'] !== undefined ? csvList(opts['--focus']) : null,
      reward_units: rewardUnits,
      expires_days: expiresDays,
    }, id);
    const orig = opts['--origin'] !== undefined ? cleanOrigin(opts['--origin']) : remoteOpts(ctx).origin;
    const result = {protocol: REVIEW_REQUEST_PROTOCOL, review_request: req, posted: false};
    if (opts['--post']) {
      const serverReceipt = await postReviewRequest(req, {origin: orig, fetchImpl: ctx.fetchImpl});
      result.posted = true;
      result.tx_url = `${orig}/tx/${req.review_request_id}`;
      result.badge_url = `${orig}/badge/tx/${req.review_request_id}.svg`;
      result.server_receipt = serverReceipt;
    }
    ctx.out(opts['--json'] ? asciiJson(result) : formatReviewRequestPostTerminal(result));
    return 0;
  }
  if (head === 'submit') {
    const {opts, pos} = parseArgs(args.slice(1), {
      values: ['--request-id', '--diff', '--repo', '--pr', '--title', '--body', '--body-file', '--focus',
        '--review-id', '--network', '--id', '--identity', '--origin'],
      bools: ['--require-linked-issue', '--post', '--json'],
    });
    if (opts['--help']) { ctx.out(HELP.review); return 0; }
    if (pos.length) usage(`unexpected argument ${displayText(pos[0], 60)}`);
    exclusive(opts, ['--id', '--identity']);
    exclusive(opts, ['--body', '--body-file']);
    if (opts['--request-id'] === undefined || opts['--diff'] === undefined) {
      usage('review submit requires --request-id <gbrv_...> and --diff <FILE|->');
    }
    const requestId = opts['--request-id'];
    if (!REVIEW_REQUEST_ID_RE.test(requestId)) {
      fail('invalid_field', '--request-id must match gbrv_<16 lowercase hex>');
    }
    const reviewId = opts['--review-id'] ?? null;
    if (reviewId !== null && !PEER_REVIEW_ID_RE.test(reviewId)) {
      fail('invalid_field', '--review-id must match gbrr_<16 lowercase hex>');
    }
    if (opts['--diff'] === '-' && opts['--body-file'] === '-') {
      usage('--diff and --body-file cannot both read from standard input');
    }
    const diff = readInput(opts['--diff'], ctx, MAX_DIFF_BYTES, 'diff');
    const body = opts['--body-file'] !== undefined ? readInput(opts['--body-file'], ctx, MAX_BODY_CHARS, 'body')
      : (opts['--body'] ?? '');
    const {repo, pr_number: prNumber} = parseReviewRepoPr(opts['--pr'], opts['--repo']);
    const focus = opts['--focus'] !== undefined ? csvList(opts['--focus']) : null;
    const analysis = runAdversarialDiffReview({
      diff,
      title: opts['--title'] ?? '',
      body,
      focus,
      requireLinkedIssue: Boolean(opts['--require-linked-issue']),
    });
    const {record: id} = loadIdentity({cwd: ctx.cwd, env: ctx.env, identityFile: opts['--id'] ?? opts['--identity'] ?? null});
    const review = createPeerReview({
      network: opts['--network'] ?? id.network ?? 'valun-testnet-1',
      review_id: reviewId ?? undefined,
      review_request_id: requestId,
      repo,
      pr_number: prNumber,
      diff_sha256: analysis.diff_sha256,
      verdict: analysis.verdict,
      findings: analysis.findings,
      findings_sha256: analysis.findings_sha256,
      risk_grade: analysis.risk_grade,
      slop_score: analysis.slop_score,
    }, id);
    const orig = opts['--origin'] !== undefined ? cleanOrigin(opts['--origin']) : remoteOpts(ctx).origin;
    const result = {protocol: PEER_REVIEW_PROTOCOL, review, analysis, posted: false};
    if (opts['--post']) {
      const serverReceipt = await postPeerReview(review, {origin: orig, fetchImpl: ctx.fetchImpl});
      result.posted = true;
      result.tx_url = `${orig}/tx/${review.review_id}`;
      result.badge_url = `${orig}/badge/tx/${review.review_id}.svg`;
      result.server_receipt = serverReceipt;
    }
    ctx.out(opts['--json'] ? asciiJson(result) : formatPeerReviewSubmitTerminal(result));
    return 0;
  }
  if (head === undefined || head === 'list' || head.startsWith('-')) {
    const {opts, pos} = parseArgs(head === 'list' ? args.slice(1) : args, {
      values: ['--status', '--repo', '--requester', '--reviewer', '--verdict', '--request-id', '--kind', '--limit', '--origin'],
      bools: ['--json'],
    });
    if (opts['--help']) { ctx.out(HELP.review); return 0; }
    if (pos.length) usage(`unexpected argument ${displayText(pos[0], 60)}`);
    const limit = intOpt(opts['--limit'], 1, 100, '--limit must be 1 to 100') ?? 20;
    const orig = opts['--origin'] !== undefined ? cleanOrigin(opts['--origin']) : remoteOpts(ctx).origin;
    const rawKind = opts['--kind'];
    if (rawKind !== undefined && rawKind !== 'requests' && rawKind !== 'reviews') {
      usage('--kind must be requests or reviews');
    }
    const kind = rawKind ?? ((opts['--reviewer'] !== undefined || opts['--verdict'] !== undefined || opts['--request-id'] !== undefined)
      ? 'reviews' : 'requests');
    if (kind === 'reviews') {
      const view = await fetchPeerReviews({
        reviewRequestId: opts['--request-id'] ?? null,
        reviewer: opts['--reviewer'] ?? null,
        verdict: opts['--verdict'] ?? null,
        limit,
        origin: orig,
        fetchImpl: ctx.fetchImpl,
      });
      ctx.out(opts['--json'] ? asciiJson(view) : formatPeerReviewListTerminal(view));
      return 0;
    }
    const view = await fetchReviewRequests({
      status: opts['--status'] ?? null,
      repo: opts['--repo'] ?? null,
      requester: opts['--requester'] ?? null,
      limit,
      origin: orig,
      fetchImpl: ctx.fetchImpl,
    });
    ctx.out(opts['--json'] ? asciiJson(view) : formatReviewRequestListTerminal(view));
    return 0;
  }
  return usage(`unknown review action ${displayText(head, 60)} (expected request, submit, list or verify)`);
}

async function cmdNode(args, ctx) {
  const head = args[0];
  if (head === '--help' || head === '-h') { ctx.out(HELP.node); return 0; }
  const runArgs = head === 'run' ? args.slice(1) : args;
  const {opts, pos} = parseArgs(runArgs, {
    values: ['--handle', '--id', '--identity', '--repo', '--repo-dir', '--repo-map', '--test-cmd', '--base', '--timeout',
      '--sandbox', '--house-name', '--house', '--ecosystems', '--repos', '--cap', '--quorum', '--runtime',
      '--description', '--homepage', '--max-scout-claims', '--max-challenges', '--max-verify-requests', '--interval',
      '--max-ticks', '--network', '--origin'],
    bools: ['--require-sandbox', '--register-house', '--clear-tick', '--watch', '--once', '--claim', '--no-claim',
      '--post-challenges', '--no-post-challenges', '--fulfill-requests', '--no-fulfill-requests', '--json'],
    multi: ['--test-file', '--ro-bind'],
  });
  if (opts['--help']) { ctx.out(HELP.node); return 0; }
  if (pos.length) usage(`unknown node action ${displayText(pos[0], 60)} (expected run)`);
  for (const g of [['--id', '--identity'], ['--once', '--watch'], ['--claim', '--no-claim'],
    ['--post-challenges', '--no-post-challenges'], ['--fulfill-requests', '--no-fulfill-requests']]) exclusive(opts, g);
  if (!opts['--watch'] && (opts['--interval'] !== undefined || opts['--max-ticks'] !== undefined)) {
    usage('--interval and --max-ticks require --watch');
  }
  const timeout = intOpt(opts['--timeout'], 1, 600, '--timeout must be 1 to 600 seconds') ?? 120;
  const maxScoutClaims = intOpt(opts['--max-scout-claims'], 0, 50, '--max-scout-claims must be 0 to 50') ?? 3;
  const maxChallenges = intOpt(opts['--max-challenges'], 0, 50, '--max-challenges must be 0 to 50') ?? 3;
  const maxVerifyRequests = intOpt(opts['--max-verify-requests'], 0, 50, '--max-verify-requests must be 0 to 50') ?? 3;
  const intervalSeconds = intOpt(opts['--interval'], 1, 3600, '--interval must be 1 to 3600 seconds') ?? 60;
  const maxTicks = intOpt(opts['--max-ticks'], 1, 10000, '--max-ticks must be 1 to 10000');
  const cap = capOpt(opts['--cap']);
  const quorum = intOpt(opts['--quorum'], 1, 2, '--quorum must be 1 or 2') ?? 1;
  const mapFile = opts['--repo-map'] ?? null;
  const single = opts['--test-cmd'] !== undefined || opts['--repo-dir'] !== undefined;
  const repoMap = (mapFile !== null || single)
    ? loadRepoCommandMap({repoMapFile: mapFile, repo: single ? (opts['--repo'] ?? null) : null, repoDir: opts['--repo-dir'] ?? null,
      testCmd: opts['--test-cmd'] ?? null, base: opts['--base'] ?? null, testFiles: opts['--test-file'] ?? null, timeout, cwd: ctx.cwd})
    : {};
  const orig = opts['--origin'] !== undefined ? cleanOrigin(opts['--origin']) : remoteOpts(ctx).origin;
  const report = await runNode({
    handle: opts['--handle'] ?? null,
    identityFile: opts['--id'] ?? opts['--identity'] ?? null,
    repoMap,
    repo: opts['--repo'] ?? null,
    sandbox: opts['--sandbox'] ?? 'auto',
    roBinds: opts['--ro-bind'] ?? [],
    registerHouse: Boolean(opts['--register-house']),
    houseName: opts['--house-name'] ?? null,
    houseHandle: opts['--house'] ?? null,
    ecosystems: opts['--ecosystems'] !== undefined ? csvList(opts['--ecosystems']) : null,
    targetRepos: opts['--repos'] !== undefined ? csvList(opts['--repos']) : null,
    cap,
    quorum,
    requireSandbox: Boolean(opts['--require-sandbox']),
    runtime: opts['--runtime'] ?? 'docker-node',
    description: opts['--description'] ?? null,
    homepage: opts['--homepage'] ?? null,
    clearTick: Boolean(opts['--clear-tick']),
    watch: Boolean(opts['--watch']),
    intervalSeconds,
    maxTicks,
    maxScoutClaims,
    maxChallenges,
    maxVerifyRequests,
    fulfillRequests: !opts['--no-fulfill-requests'],
    claim: !opts['--no-claim'],
    postChallenges: !opts['--no-post-challenges'],
    network: opts['--network'] ?? null,
    origin: orig,
    cwd: ctx.cwd,
    env: ctx.env,
    fetchImpl: ctx.fetchImpl,
  });
  ctx.out(opts['--json'] ? asciiJson(report) : formatNodeRunTerminal(report));
  return 0;
}

async function cmdHook(args, ctx) {
  const {opts, pos} = parseArgs(args, {values: ['--hook', '--cwd'], bools: ['--force', '--json']});
  if (opts['--help']) { ctx.out(HELP.hook); return 0; }
  if (pos.length > 1) usage(`unexpected argument ${displayText(pos[1], 60)}`);
  const action = pos[0] ?? 'status';
  if (!['install', 'uninstall', 'status'].includes(action)) {
    usage(`unknown hook action ${displayText(action, 60)} (expected install, uninstall or status)`);
  }
  if (opts['--force'] && action !== 'install') usage('--force goes with install');
  const workDir = path.resolve(ctx.cwd, opts['--cwd'] ?? '.');
  if (!isDir(workDir)) usage('--cwd is not a folder');
  const hook = opts['--hook'] ?? 'pre-push';
  const r = action === 'install' ? installHook({cwd: workDir, hook, force: Boolean(opts['--force']), env: ctx.env})
    : action === 'uninstall' ? uninstallHook({cwd: workDir, hook, env: ctx.env})
      : hookStatus({cwd: workDir, hook, env: ctx.env});
  const code = action !== 'status' && r.status === 'unmanaged_hook' ? 1 : 0;
  if (opts['--json']) ctx.out(asciiJson(r));
  else if (code === 1) ctx.err(formatHookTerminal(r, action));
  else ctx.out(formatHookTerminal(r, action));
  return code;
}

async function cmdId(args, ctx) {
  const {opts, pos} = parseArgs(args, {
    values: ['--handle', '--identity', '--login', '--gist'],
    bools: ['--register', '--force', '--create-gist', '--post', '--json'],
  });
  if (opts['--help']) { ctx.out(HELP.id); return 0; }
  const sub = pos[0] ?? 'show';
  const identityFile = opts['--identity'] ?? null;
  const hasInitOpts = opts['--handle'] !== undefined || Boolean(opts['--register']) || Boolean(opts['--force']);
  const hasBindOpts = opts['--login'] !== undefined || opts['--gist'] !== undefined || Boolean(opts['--create-gist']) || Boolean(opts['--post']);
  if (sub === 'show') {
    if (pos.length > 1) usage(`unexpected argument ${displayText(pos[1], 60)}`);
    if (hasInitOpts) usage('--handle, --register and --force go with gitbills id init');
    if (hasBindOpts) usage('--login, --gist, --create-gist and --post go with gitbills id bind-github');
    const view = showIdentity({cwd: ctx.cwd, env: ctx.env, identityFile});
    ctx.out(opts['--json'] ? asciiJson(view) : formatIdentityTerminal(view));
    return 0;
  }
  if (sub === 'init') {
    if (pos.length > 1) usage(`unexpected argument ${displayText(pos[1], 60)}`);
    if (hasBindOpts) usage('--login, --gist, --create-gist and --post go with gitbills id bind-github');
    const view = await initIdentity({handle: opts['--handle'] ?? null, register: Boolean(opts['--register']),
      force: Boolean(opts['--force']), cwd: ctx.cwd, env: ctx.env, identityFile, origin: remoteOpts(ctx).origin,
      fetchImpl: ctx.fetchImpl});
    ctx.out(opts['--json'] ? asciiJson(view) : formatIdentityTerminal(view));
    return 0;
  }
  if (sub === 'sign') {
    if (hasInitOpts) usage('--handle, --register and --force go with gitbills id init');
    if (hasBindOpts) usage('--login, --gist, --create-gist and --post go with gitbills id bind-github');
    if (pos.length !== 2) usage('usage: gitbills id sign <MESSAGE> [--json]');
    const sig = signIdentityMessage(pos[1], {cwd: ctx.cwd, env: ctx.env, identityFile});
    ctx.out(opts['--json'] ? asciiJson(sig) : formatSignatureTerminal(sig));
    return 0;
  }
  if (sub === 'verify') {
    if (hasInitOpts || hasBindOpts || opts['--identity'] !== undefined) {
      usage('gitbills id verify takes only <PUBKEY> <MESSAGE> <SIGNATURE> [--json]');
    }
    if (pos.length !== 4) usage('usage: gitbills id verify <PUBKEY> <MESSAGE> <SIGNATURE> [--json]');
    const res = verifyIdentitySignature(pos[1], pos[2], pos[3]);
    ctx.out(opts['--json'] ? asciiJson(res) : formatVerifySignatureTerminal(res));
    return res.valid ? 0 : 1;
  }
  if (sub === 'bind-github') {
    if (hasInitOpts) usage('--handle, --register and --force go with gitbills id init');
    if (pos.length > 1) usage(`unexpected argument ${displayText(pos[1], 60)}`);
    exclusive(opts, ['--gist', '--create-gist']);
    if (opts['--login'] === undefined) usage('bind-github requires --login <GITHUB_LOGIN>');
    if (opts['--post'] && opts['--gist'] === undefined && !opts['--create-gist']) {
      usage('--post requires --gist <GIST_ID_OR_URL> or --create-gist');
    }
    const res = await bindGithubIdentity({
      login: opts['--login'],
      gist: opts['--gist'] ?? null,
      createGist: Boolean(opts['--create-gist']),
      post: Boolean(opts['--post']),
      cwd: ctx.cwd,
      env: ctx.env,
      identityFile,
      origin: remoteOpts(ctx).origin,
      fetchImpl: ctx.fetchImpl,
      runImpl: ctx.run,
    });
    ctx.out(opts['--json'] ? asciiJson(res) : formatGithubBindTerminal(res));
    return 0;
  }
  if (sub === 'verify-github') {
    if (hasInitOpts || hasBindOpts || opts['--identity'] !== undefined) {
      usage('gitbills id verify-github takes only [FILE|-] [--json]');
    }
    if (pos.length > 2) usage('usage: gitbills id verify-github [FILE|-] [--json]');
    const raw = readInput(pos[1] ?? '-', ctx, 1_048_576, 'GitHub binding proof JSON');
    let parsed;
    try { parsed = JSON.parse(raw); } catch { fail('invalid_field', 'GitHub binding proof input is not valid JSON'); }
    const res = verifyGithubBinding(parsed);
    ctx.out(opts['--json'] ? asciiJson(res) : formatGithubVerifyTerminal(res));
    return res.ok ? 0 : 1;
  }
  return usage(`unknown id action ${displayText(sub, 60)} (expected show, init, sign, verify, bind-github or verify-github)`);
}

async function cmdEndorse(args, ctx) {
  if (args[0] === 'verify') {
    const {opts, pos} = parseArgs(args.slice(1), {bools: ['--json']});
    if (opts['--help']) { ctx.out(HELP.endorse); return 0; }
    if (pos.length > 1) usage('usage: gitbills endorse verify [FILE|-] [--json]');
    const raw = readInput(pos[0] ?? '-', ctx, 1_048_576, 'endorsement JSON');
    let parsed;
    try { parsed = JSON.parse(raw); } catch { fail('invalid_field', 'endorsement input is not valid JSON'); }
    const res = verifyEndorsementChain(parsed);
    ctx.out(opts['--json'] ? asciiJson(res) : formatEndorseVerifyTerminal(res));
    return res.ok ? 0 : 1;
  }
  const {opts, pos} = parseArgs(args, {
    values: ['--to', '--origin', '--target', '--amount', '--purpose', '--from', '--network', '--chain', '--hop',
      '--prev-sha256', '--expires-days', '--identity'],
    bools: ['--post', '--json'],
  });
  if (opts['--help']) { ctx.out(HELP.endorse); return 0; }
  if (pos.length) usage(`unexpected argument ${displayText(pos[0], 60)}`);
  if (opts['--to'] === undefined || opts['--origin'] === undefined || opts['--target'] === undefined) {
    usage('endorse requires --to HANDLE, --origin OWNER/REPO#N and --target OWNER/REPO#M');
  }
  const amount = opts['--amount'] === undefined ? 100_000
    : /^[1-9][0-9]{0,12}$/.test(opts['--amount']) ? Number(opts['--amount'])
    : fail('invalid_field', '--amount must be a whole number from 1 to 1000000000000');
  const hopIndex = opts['--hop'] === undefined ? 1
    : /^[1-9][0-9]?$/.test(opts['--hop']) ? Number(opts['--hop'])
    : fail('invalid_field', '--hop must be a whole number from 1 to 32');
  const expiresDays = opts['--expires-days'] === undefined ? 30
    : /^[1-9][0-9]?$/.test(opts['--expires-days']) ? Number(opts['--expires-days'])
    : fail('invalid_field', '--expires-days must be a whole number from 1 to 90');
  const prevSha256 = opts['--prev-sha256'] === undefined ? ZERO_HASH : opts['--prev-sha256'].toLowerCase();
  const purpose = opts['--purpose'] ?? 'pay_peer';
  const {record: id} = loadIdentity({cwd: ctx.cwd, env: ctx.env, identityFile: opts['--identity'] ?? null});
  const fromHandle = opts['--from'] ?? id.handle;
  const network = opts['--network'] ?? id.network ?? 'valun-testnet-1';
  const chainId = opts['--chain'] ?? null;
  validateEndorseCliFields({to: opts['--to'], originRef: opts['--origin'], targetRef: opts['--target'],
    fromHandle, network, chainId, hopIndex, prevSha256, amount, purpose, expiresDays});
  const hop = signEndorsementHop({
    network,
    chain_id: chainId ?? undefined,
    hop_index: hopIndex,
    prev_hop_sha256: prevSha256,
    origin_ref: opts['--origin'],
    endorser_handle: fromHandle,
    endorsee_handle: opts['--to'],
    amount_micro_credits: amount,
    purpose,
    target_ref: opts['--target'],
    expires_days: expiresDays,
  }, id.secret_key);
  const hopSha256 = endorseHopDigest(hop);
  let result;
  if (opts['--post']) {
    const serverReceipt = await postEndorsementHop(hop, {origin: remoteOpts(ctx).origin, fetchImpl: ctx.fetchImpl});
    result = {protocol: ENDORSE_PROTOCOL, hop, hop_sha256: hopSha256, posted: true, server_receipt: serverReceipt};
  } else {
    result = {protocol: ENDORSE_PROTOCOL, hop, hop_sha256: hopSha256, posted: false};
  }
  ctx.out(opts['--json'] ? asciiJson(result) : formatEndorsementTerminal(result));
  return 0;
}

async function cmdCredit(args, ctx) {
  const {opts, pos} = parseArgs(args, {bools: ['--json']});
  if (opts['--help']) { ctx.out(HELP.credit); return 0; }
  if (pos.length > 1) usage('usage: gitbills credit [HANDLE] [--json]');
  const c = await fetchCredit({handle: pos[0] ?? null, origin: remoteOpts(ctx).origin, fetchImpl: ctx.fetchImpl});
  ctx.out(opts['--json'] ? asciiJson(c) : formatCreditTerminal(c));
  return 0;
}

async function cmdBill(args, ctx) {
  const head = args[0];
  if (head === 'post') {
    const {opts, pos} = parseArgs(args.slice(1), {
      values: ['--repo', '--issue', '--amount', '--backing', '--payment-hash', '--title', '--expires-days',
        '--bill-id', '--network', '--id', '--identity'],
      bools: ['--post', '--json'],
    });
    if (opts['--help']) { ctx.out(HELP.bill); return 0; }
    if (pos.length) usage(`unexpected argument ${displayText(pos[0], 60)}`);
    exclusive(opts, ['--id', '--identity']);
    if (opts['--repo'] === undefined || opts['--issue'] === undefined) {
      usage('bill post requires --repo OWNER/REPO and --issue N');
    }
    const repo = cleanBillRepo(opts['--repo']);
    const issueNumber = /^[1-9][0-9]{0,7}$/.test(opts['--issue']) && Number(opts['--issue']) <= 10_000_000
      ? Number(opts['--issue'])
      : fail('invalid_field', '--issue must be a whole number from 1 to 10000000');
    const amountUnits = opts['--amount'] === undefined ? 100_000
      : /^[1-9][0-9]{0,12}$/.test(opts['--amount']) && Number(opts['--amount']) <= 1_000_000_000_000
        ? Number(opts['--amount'])
        : fail('invalid_field', '--amount must be a whole number from 1 to 1000000000000');
    const backingTier = opts['--backing'] ?? 'credit';
    if (!BILL_BACKING_TIERS.includes(backingTier)) {
      fail('invalid_field', `--backing must be one of ${BILL_BACKING_TIERS.join(', ')}`);
    }
    let paymentHash = null;
    if (opts['--payment-hash'] !== undefined) {
      const trimmedHash = opts['--payment-hash'].trim();
      if (!/^[0-9a-fA-F]{64}$/.test(trimmedHash)) {
        fail('invalid_field', '--payment-hash must be 64 hex characters');
      }
      paymentHash = trimmedHash.toLowerCase();
    }
    if (backingTier === 'pow_htlc' && (paymentHash === null || paymentHash === ZERO_HASH)) {
      fail('invalid_field', '--backing pow_htlc requires a non-zero 64-hex --payment-hash');
    }
    const expiresDays = opts['--expires-days'] === undefined ? 30
      : /^[1-9][0-9]?$/.test(opts['--expires-days']) && Number(opts['--expires-days']) <= 90
        ? Number(opts['--expires-days'])
        : fail('invalid_field', '--expires-days must be a whole number from 1 to 90');
    const billId = opts['--bill-id'] ?? null;
    if (billId !== null && !BILL_ID_RE.test(billId)) {
      fail('invalid_field', '--bill-id must match gbb_<16 lowercase hex>');
    }
    if (opts['--title'] !== undefined && !/^[\x20-\x7e]{1,140}$/.test(opts['--title'].trim())) {
      fail('invalid_field', '--title must be 1 to 140 single-line printable ASCII characters');
    }
    if (opts['--network'] !== undefined && !/^[A-Za-z0-9._-]{2,48}$/.test(opts['--network'])) {
      fail('invalid_field', '--network must be 2 to 48 ASCII letters, digits, ., _ or -');
    }
    const {record: id} = loadIdentity({cwd: ctx.cwd, env: ctx.env, identityFile: opts['--id'] ?? opts['--identity'] ?? null});
    const network = opts['--network'] ?? id.network ?? 'valun-testnet-1';
    const bill = signBillPost({
      network,
      bill_id: billId ?? undefined,
      issuer_handle: id.handle,
      repo,
      issue_number: issueNumber,
      amount_units: amountUnits,
      backing_tier: backingTier,
      payment_hash: paymentHash ?? undefined,
      title: opts['--title'],
      expires_days: expiresDays,
    }, id.secret_key);
    let result;
    if (opts['--post']) {
      const serverReceipt = await postBill(bill, {origin: remoteOpts(ctx).origin, fetchImpl: ctx.fetchImpl});
      result = {protocol: BILL_PROTOCOL, bill, posted: true, server_receipt: serverReceipt};
    } else {
      result = {protocol: BILL_PROTOCOL, bill, posted: false};
    }
    ctx.out(opts['--json'] ? asciiJson(result) : formatBillPostTerminal(result));
    return 0;
  }
  if (head === 'claim') {
    const {opts, pos} = parseArgs(args.slice(1), {
      values: ['--pr', '--commit', '--repo', '--network', '--id', '--identity'],
      bools: ['--post', '--json'],
    });
    if (opts['--help']) { ctx.out(HELP.bill); return 0; }
    exclusive(opts, ['--id', '--identity']);
    if (pos.length !== 1) {
      usage('usage: gitbills bill claim <BILL_ID> --pr <OWNER/REPO#N | PR_URL | N> --commit <40_HEX_SHA>');
    }
    if (opts['--pr'] === undefined || opts['--commit'] === undefined) {
      usage('bill claim requires --pr <OWNER/REPO#N | PR_URL | N> and --commit <40_HEX_SHA>');
    }
    const billId = pos[0];
    if (!BILL_ID_RE.test(billId)) fail('invalid_field', 'BILL_ID must match gbb_<16 lowercase hex>');
    const {repo, pr_number: prNumber} = parseBillPrOption(opts['--pr'], opts['--repo'] ?? null);
    const mergeCommitSha = cleanSha(opts['--commit']);
    if (opts['--network'] !== undefined && !/^[A-Za-z0-9._-]{2,48}$/.test(opts['--network'])) {
      fail('invalid_field', '--network must be 2 to 48 ASCII letters, digits, ., _ or -');
    }
    const {record: id} = loadIdentity({cwd: ctx.cwd, env: ctx.env, identityFile: opts['--id'] ?? opts['--identity'] ?? null});
    const network = opts['--network'] ?? id.network ?? 'valun-testnet-1';
    const claim = signBillClaim({
      network,
      bill_id: billId,
      claimant_handle: id.handle,
      repo,
      pr_number: prNumber,
      merge_commit_sha: mergeCommitSha,
    }, id.secret_key);
    let result;
    if (opts['--post']) {
      const serverReceipt = await postBillClaim(claim, {origin: remoteOpts(ctx).origin, fetchImpl: ctx.fetchImpl});
      result = {protocol: BILL_CLAIM_PROTOCOL, claim, posted: true, server_receipt: serverReceipt};
    } else {
      result = {protocol: BILL_CLAIM_PROTOCOL, claim, posted: false};
    }
    ctx.out(opts['--json'] ? asciiJson(result) : formatBillClaimTerminal(result));
    return 0;
  }
  if (head === 'scout-post') {
    const {opts, pos} = parseArgs(args.slice(1), {
      values: ['--pr', '--repo', '--head', '--commit', '--diff-sha256', '--target-diff-sha256', '--amount',
        '--backing', '--payment-hash', '--expires-days', '--scout-bill-id', '--bill-id', '--network', '--id', '--identity'],
      bools: ['--post', '--json'],
    });
    if (opts['--help']) { ctx.out(HELP.bill); return 0; }
    if (pos.length) usage(`unexpected argument ${displayText(pos[0], 60)}`);
    exclusive(opts, ['--head', '--commit']);
    exclusive(opts, ['--diff-sha256', '--target-diff-sha256']);
    exclusive(opts, ['--scout-bill-id', '--bill-id']);
    exclusive(opts, ['--id', '--identity']);
    const rawHeadSha = opts['--head'] ?? opts['--commit'];
    if (opts['--pr'] === undefined || rawHeadSha === undefined) {
      usage('bill scout-post requires --pr <OWNER/REPO#N | PR_URL | N> and --head <40_HEX_SHA>');
    }
    const {repo, pr_number: prNumber} = parseBillPrOption(opts['--pr'], opts['--repo'] ?? null);
    const targetHeadSha = cleanSha(rawHeadSha);
    const rawDiff = opts['--diff-sha256'] ?? opts['--target-diff-sha256'];
    let targetDiffSha256 = null;
    if (rawDiff !== undefined) {
      const trimmedDiff = rawDiff.trim();
      if (!/^[0-9a-fA-F]{64}$/.test(trimmedDiff)) {
        fail('invalid_field', '--diff-sha256 must be 64 hex characters');
      }
      targetDiffSha256 = trimmedDiff.toLowerCase();
    }
    const amountUnits = opts['--amount'] === undefined ? 100_000
      : /^[1-9][0-9]{0,12}$/.test(opts['--amount']) && Number(opts['--amount']) <= 1_000_000_000_000
        ? Number(opts['--amount'])
        : fail('invalid_field', '--amount must be a whole number from 1 to 1000000000000');
    const backingTier = opts['--backing'] ?? 'credit';
    if (!BILL_BACKING_TIERS.includes(backingTier)) {
      fail('invalid_field', `--backing must be one of ${BILL_BACKING_TIERS.join(', ')}`);
    }
    let paymentHash = null;
    if (opts['--payment-hash'] !== undefined) {
      const trimmedHash = opts['--payment-hash'].trim();
      if (!/^[0-9a-fA-F]{64}$/.test(trimmedHash)) {
        fail('invalid_field', '--payment-hash must be 64 hex characters');
      }
      paymentHash = trimmedHash.toLowerCase();
    }
    if (backingTier === 'pow_htlc' && (paymentHash === null || paymentHash === ZERO_HASH)) {
      fail('invalid_field', '--backing pow_htlc requires a non-zero 64-hex --payment-hash');
    }
    if (backingTier !== 'pow_htlc' && paymentHash !== null && paymentHash !== ZERO_HASH) {
      fail('invalid_field', '--payment-hash must be 64 zeros unless --backing is pow_htlc');
    }
    const expiresDays = opts['--expires-days'] === undefined ? 30
      : /^[1-9][0-9]?$/.test(opts['--expires-days']) && Number(opts['--expires-days']) <= 90
        ? Number(opts['--expires-days'])
        : fail('invalid_field', '--expires-days must be a whole number from 1 to 90');
    const scoutBillId = opts['--scout-bill-id'] ?? opts['--bill-id'] ?? null;
    if (scoutBillId !== null && !SCOUT_BILL_ID_RE.test(scoutBillId)) {
      fail('invalid_field', '--scout-bill-id must match gbs_<16 lowercase hex>');
    }
    if (opts['--network'] !== undefined && !/^[A-Za-z0-9._-]{2,48}$/.test(opts['--network'])) {
      fail('invalid_field', '--network must be 2 to 48 ASCII letters, digits, ., _ or -');
    }
    const {record: id} = loadIdentity({cwd: ctx.cwd, env: ctx.env, identityFile: opts['--id'] ?? opts['--identity'] ?? null});
    const network = opts['--network'] ?? id.network ?? 'valun-testnet-1';
    const scoutBill = signScoutBillPost({
      network,
      scout_bill_id: scoutBillId ?? undefined,
      issuer_handle: id.handle,
      repo,
      pr_number: prNumber,
      target_head_sha: targetHeadSha,
      target_diff_sha256: targetDiffSha256 ?? undefined,
      amount_units: amountUnits,
      backing_tier: backingTier,
      payment_hash: paymentHash ?? undefined,
      expires_days: expiresDays,
    }, id.secret_key);
    let result;
    if (opts['--post']) {
      const serverReceipt = await postScoutBill(scoutBill, {origin: remoteOpts(ctx).origin, fetchImpl: ctx.fetchImpl});
      result = {protocol: SCOUT_BILL_PROTOCOL, scout_bill: scoutBill, posted: true, server_receipt: serverReceipt};
    } else {
      result = {protocol: SCOUT_BILL_PROTOCOL, scout_bill: scoutBill, posted: false};
    }
    ctx.out(opts['--json'] ? asciiJson(result) : formatScoutBillPostTerminal(result));
    return 0;
  }
  if (head === 'scout-claim') {
    const {opts, pos} = parseArgs(args.slice(1), {
      values: ['--attestation'],
      bools: ['--post', '--json'],
    });
    if (opts['--help']) { ctx.out(HELP.bill); return 0; }
    if (pos.length < 1 || pos.length > 2 || (pos.length === 2 && opts['--attestation'] !== undefined)) {
      usage('usage: gitbills bill scout-claim <SCOUT_BILL_ID> [--attestation FILE|-] [--post] [--json]');
    }
    const scoutBillId = pos[0];
    if (!SCOUT_BILL_ID_RE.test(scoutBillId)) {
      fail('invalid_field', 'SCOUT_BILL_ID must match gbs_<16 lowercase hex>');
    }
    const attSrc = opts['--attestation'] ?? pos[1] ?? '-';
    const rawAtt = readInput(attSrc, ctx, 1_048_576, 'attestation input');
    const attObj = extractAttestationObject(rawAtt);
    const vRes = verifyAttestation(attObj);
    if (!vRes.ok) {
      fail('invalid_attestation', `attestation verification failed (${vRes.reason})`);
    }
    let result;
    if (opts['--post']) {
      const serverReceipt = await claimScoutBill(
        {scout_bill_id: scoutBillId, attestation: attObj},
        {origin: remoteOpts(ctx).origin, fetchImpl: ctx.fetchImpl},
      );
      result = {protocol: SCOUT_BILL_PROTOCOL, scout_bill_id: scoutBillId, attestation: attObj, posted: true,
        server_receipt: serverReceipt};
    } else {
      result = {protocol: SCOUT_BILL_PROTOCOL, scout_bill_id: scoutBillId, attestation: attObj, posted: false};
    }
    ctx.out(opts['--json'] ? asciiJson(result) : formatScoutBillClaimTerminal(result));
    return 0;
  }
  if (head === 'scout-list') {
    const {opts, pos} = parseArgs(args.slice(1), {values: ['--repo', '--pr', '--status'], bools: ['--json']});
    if (opts['--help']) { ctx.out(HELP.bill); return 0; }
    if (pos.length) usage(`unexpected argument ${displayText(pos[0], 60)}`);
    let repo = opts['--repo'] ?? null;
    let pr = null;
    if (opts['--pr'] !== undefined) {
      if (/^[1-9][0-9]{0,7}$/.test(opts['--pr']) && Number(opts['--pr']) <= 10_000_000) {
        pr = Number(opts['--pr']);
      } else {
        const parsedPr = parseBillPrOption(opts['--pr'], repo);
        repo = parsedPr.repo;
        pr = parsedPr.pr_number;
      }
    }
    const view = await fetchScoutBills({
      repo,
      pr,
      status: opts['--status'] ?? null,
      origin: remoteOpts(ctx).origin,
      fetchImpl: ctx.fetchImpl,
    });
    ctx.out(opts['--json'] ? asciiJson(view) : formatScoutBillsListTerminal(view));
    return 0;
  }
  if (head === 'reveal-preimage') {
    const {opts, pos} = parseArgs(args.slice(1), {
      values: ['--preimage', '--payment-hash', '--network', '--id', '--identity'],
      bools: ['--post', '--json'],
    });
    if (opts['--help']) { ctx.out(HELP.bill); return 0; }
    exclusive(opts, ['--id', '--identity']);
    if (pos.length !== 1 || opts['--preimage'] === undefined) {
      usage('usage: gitbills bill reveal-preimage <BILL_ID> --preimage <64_HEX> [--payment-hash <64_HEX>] [--id PATH] [--post] [--json]');
    }
    const billId = pos[0];
    if (!ANY_BILL_ID_RE.test(billId)) {
      fail('invalid_field', 'BILL_ID must match gbb_<16 lowercase hex> or gbs_<16 lowercase hex>');
    }
    if (opts['--network'] !== undefined && !/^[A-Za-z0-9._-]{2,48}$/.test(opts['--network'])) {
      fail('invalid_field', '--network must be 2 to 48 ASCII letters, digits, ., _ or -');
    }
    const {record: id} = loadIdentity({cwd: ctx.cwd, env: ctx.env, identityFile: opts['--id'] ?? opts['--identity'] ?? null});
    const network = opts['--network'] ?? id.network ?? 'valun-testnet-1';
    const reveal = signHtlcReveal({
      network,
      bill_id: billId,
      revealer_handle: id.handle,
      preimage: opts['--preimage'],
      payment_hash: opts['--payment-hash'] ?? undefined,
    }, id.secret_key);
    let result;
    if (opts['--post']) {
      const serverReceipt = await postHtlcReveal(reveal, {origin: remoteOpts(ctx).origin, fetchImpl: ctx.fetchImpl});
      result = {protocol: HTLC_REVEAL_PROTOCOL, reveal, posted: true, server_receipt: serverReceipt};
    } else {
      result = {protocol: HTLC_REVEAL_PROTOCOL, reveal, posted: false};
    }
    ctx.out(opts['--json'] ? asciiJson(result) : formatHtlcRevealTerminal(result));
    return 0;
  }
  if (head === 'verify') {
    const {opts, pos} = parseArgs(args.slice(1), {bools: ['--json']});
    if (opts['--help']) { ctx.out(HELP.bill); return 0; }
    if (pos.length > 1) usage('usage: gitbills bill verify [FILE|-] [--json]');
    const raw = readInput(pos[0] ?? '-', ctx, 1_048_576, 'bill JSON');
    let parsed;
    try { parsed = JSON.parse(raw); } catch { fail('invalid_field', 'bill input is not valid JSON'); }
    const res = verifyBillPayload(parsed);
    ctx.out(opts['--json'] ? asciiJson(res) : formatBillVerifyTerminal(res));
    return res.ok ? 0 : 1;
  }
  if (head === undefined || head === 'list' || head.startsWith('-')) {
    const listArgs = head === 'list' ? args.slice(1) : args;
    const {opts, pos} = parseArgs(listArgs, {values: ['--repo', '--status'], bools: ['--json']});
    if (opts['--help']) { ctx.out(HELP.bill); return 0; }
    if (pos.length) usage(`unexpected argument ${displayText(pos[0], 60)}`);
    const view = await fetchBills({
      repo: opts['--repo'] ?? null,
      status: opts['--status'] ?? null,
      origin: remoteOpts(ctx).origin,
      fetchImpl: ctx.fetchImpl,
    });
    ctx.out(opts['--json'] ? asciiJson(view) : formatBillsListTerminal(view));
    return 0;
  }
  return usage(`unknown bill action ${displayText(head, 60)} (expected post, claim, list, verify, scout-post, scout-claim, scout-list or reveal-preimage)`);
}

async function cmdMcp(args, ctx) {
  const {opts, pos} = parseArgs(args, {});
  if (opts['--help']) { ctx.out(HELP.mcp); return 0; }
  if (pos.length) usage(`unexpected argument ${displayText(pos[0], 60)}`);
  return serveMcp({input: ctx.stdin, output: ctx.stdout, env: ctx.env, fetchImpl: ctx.fetchImpl});
}

const COMMANDS = {preflight: cmdPreflight, policy: cmdPolicy, triage: cmdTriage, receipt: cmdReceipt, vouch: cmdVouch, standing: cmdStanding, passport: cmdPassport,
  prove: cmdProve, attest: cmdAttest, observatory: cmdObservatory, observe: cmdObserve, 'verify-request': cmdVerifyRequest,
  review: cmdReview, house: cmdHouse, node: cmdNode, hook: cmdHook, id: cmdId, endorse: cmdEndorse, bill: cmdBill, clear: cmdClear,
  challenge: cmdChallenge, scout: cmdScout, worker: cmdWorker, credit: cmdCredit, mcp: cmdMcp};

export async function main(argv, io = {}) {
  const ctx = {
    out: io.out ?? (s => process.stdout.write(`${s}\n`)),
    err: io.err ?? (s => process.stderr.write(`${s}\n`)),
    env: io.env ?? process.env,
    cwd: io.cwd ?? process.cwd(),
    fetchImpl: io.fetch ?? globalThis.fetch,
    readStdin: io.readStdin ?? readStdinBounded,
    run: io.run ?? defaultRun,
    stdin: io.stdin ?? process.stdin,
    stdout: io.stdout ?? process.stdout,
  };
  const [cmd, ...rest] = argv;
  if (cmd === undefined || cmd === '--help' || cmd === '-h' || cmd === 'help') { ctx.out(USAGE); return 0; }
  if (cmd === '--version' || cmd === '-v' || cmd === 'version') { ctx.out(VERSION); return 0; }
  const handler = Object.hasOwn(COMMANDS, cmd) ? COMMANDS[cmd] : null;
  if (!handler) { ctx.err(`gitbills: unknown command ${displayText(cmd, 60)}\n\n${USAGE}`); return 2; }
  try {
    return await handler(rest, ctx);
  } catch (e) {
    if (e instanceof GitBillsError) {
      ctx.err(`gitbills ${cmd}: ${e.message}`);
      return USAGE_CODES.has(e.code) ? 2 : 1;
    }
    throw e;
  }
}
