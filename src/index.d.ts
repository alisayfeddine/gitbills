// Types for the gitbills SDK (the main entry points; every export is plain data in, plain data out).
export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type Verdict = 'ready' | 'review_recommended' | 'blocked_policy' | 'blocked_slop' | 'blocked_security' | 'empty_diff';
export interface Signal {source: 'security' | 'policy' | 'slop' | 'diff'; rule: string; detail: string; severity: Severity;
  path: string | null; line: number | null; remediation: string}
export interface PreflightReport {
  protocol: 'gitbills-preflight/1'; verdict: Verdict; ok: boolean; exit_code: 0 | 1; risk_grade: 'A' | 'B' | 'C' | 'D' | 'F';
  risk_score: number; slop_score: number; rules_checked: number; files_changed: number; lines_added: number;
  lines_removed: number; signal_count: number; signals: Signal[]; slop_reasons: string[];
  policy: {source: string | null; found: boolean; rules: Record<string, unknown>; violations: string[]};
  diff_sha256: string; repo: string | null; pr_number: number | null; receipt_url: string | null; markdown_receipt: string;
  elapsed_ms: number;
}
export interface PreflightOptions {diff?: string; title?: string; body?: string; repo?: string | null; prNumber?: number | null;
  policy?: string | null; policySource?: string | null; policyPath?: string | null; knownAiConfigRoots?: string[];
  origin?: string; allowEmpty?: boolean; requireLinkedIssue?: boolean}

export class GitBillsError extends Error { code: string; }
export const VERSION: string;
export const NPX_COMMAND: string;
export const UVX_COMMAND: string;
export const RULE_IDS: readonly string[];
export const POLICY_BLOCK: string;
export const HOOK_PROTOCOL: 'gitbills-hook/1';
export const HOOK_MARKER: '# gitbills-managed-hook/1';
export const HOOK_TYPES: readonly ['pre-push', 'pre-commit'];
export interface HookReport {protocol: 'gitbills-hook/1'; hook: 'pre-push' | 'pre-commit'; path: string;
  status: 'installed' | 'not_installed' | 'unmanaged_hook' | 'removed'}

export function evaluatePreflight(options: PreflightOptions): PreflightReport;
export function preflightCheckout(options?: {cwd?: string; base?: string | string[] | null; title?: string; body?: string;
  repo?: string | null; prNumber?: number | null; policyFile?: string | null; noPolicy?: boolean;
  requireLinkedIssue?: boolean}): PreflightReport;
export function hasLinkedIssue(text: string): boolean;
export function detectControlCharArtifacts(parsed: Record<string, unknown>, options?: {title?: string; body?: string}):
  {found: boolean; locations: string[]; codes: string[]; detail: string};
export function formatPreflightTerminal(report: PreflightReport): string;
export function renderAgentRule(options?: {repo?: string | null}): string;
export function parsePolicy(text: string): {found: boolean; heading_line: number | null; rules: Record<string, unknown>; unrecognized: string[]};
export function parseVouchedTd(text: string): {vouched: string[]; denounced: string[]};
export function lookupVouchedTd(list: string | {vouched: string[]; denounced: string[]}, login: string): 'vouched' | 'denounced' | 'unlisted';
export function vouchCommand(sha: string, scout?: boolean): string;
export function parsePrRef(ref: string): {repo: string; number: number};
export function fetchTriage(repo: string, options?: {origin?: string; limit?: number}): Promise<Record<string, unknown>>;
export function fetchReceipt(repo: string, number: number, options?: {origin?: string}): Promise<Record<string, unknown>>;
export function fetchStanding(login: string, options?: {origin?: string; githubApi?: string; token?: string | null}):
  Promise<Record<string, unknown>>;
export function fetchRemotePolicy(repo: string, options?: {origin?: string; githubApi?: string; token?: string | null}):
  Promise<{repo: string; source: string; text: string | null; server: Record<string, unknown> | null}>;
export function proveCheckout(options: {cwd?: string; command?: string[]; shellCommand?: string; base?: string; head?: string;
  testFiles?: string[]; timeout?: number; repo?: string; env?: Record<string, string | undefined>;
  alwaysRunPassAfter?: boolean; sandbox?: 'none' | 'bwrap' | 'auto'; roBinds?: string[]}): Promise<Record<string, unknown>>;
export function provePullRequest(options: Record<string, unknown>): Promise<Record<string, unknown>>;
export function renderHookScript(hook?: 'pre-push' | 'pre-commit'): string;
export function hookStatus(options?: {cwd?: string; hook?: 'pre-push' | 'pre-commit'; env?: Record<string, string | undefined>}): HookReport;
export function installHook(options?: {cwd?: string; hook?: 'pre-push' | 'pre-commit'; force?: boolean;
  env?: Record<string, string | undefined>}): HookReport;
export function uninstallHook(options?: {cwd?: string; hook?: 'pre-push' | 'pre-commit'; env?: Record<string, string | undefined>}): HookReport;
export function formatHookTerminal(report: HookReport, action?: 'status' | 'install' | 'uninstall'): string;
export const IDENTITY_PROTOCOL: 'gitbills-id/1';
export const SIGNATURE_PROTOCOL: 'gitbills-sig/1';
export const GITHUB_BIND_PROTOCOL: 'gitbills-github-bind/1';
export const ENDORSE_PROTOCOL: 'valun-endorse/1';
export const CREDIT_PROTOCOL: 'gitbills-credit/1';
export const BILL_PROTOCOL: 'gitbills-bill/1';
export const BILL_POST_STATEMENT_PROTOCOL: 'gitbills-bill-post/1';
export const BILL_CLAIM_PROTOCOL: 'gitbills-bill-claim/1';
export const SCOUT_BILL_PROTOCOL: 'gitbills-scout-bill/1';
export const SCOUT_POST_STATEMENT_PROTOCOL: 'gitbills-scout-post/1';
export const HTLC_REVEAL_PROTOCOL: 'gitbills-htlc-reveal/1';
export const ATTESTATION_PROTOCOL: 'gitbills-attestation/1';
export const ATTESTATION_RISK_GRADES: readonly ['A', 'B', 'C', 'D', 'F'];
export const CLEARING_BATCH_PROTOCOL: 'gitbills-clearing-batch/1';
export const RESIDUAL_SETTLE_PROTOCOL: 'gitbills-residual-settle/1';
export const CLEARING_TICK_PROTOCOL: 'gitbills-clearing-tick/1';
export const PAR_SCORECARD_PROTOCOL: 'gitbills-par-scorecard/1';
export const WORKER_FEED_PROTOCOL: 'gitbills-worker-feed/1';
export const CHALLENGE_PROTOCOL: 'gitbills-challenge/1';
export const CHALLENGE_OUTCOMES: readonly ['corroborated', 'disputed'];
export const OBLIGATION_KINDS: readonly ['issue_bill', 'scout_bill', 'endorsement', 'verify_request'];
export const SANDBOX_MODES: readonly ['none', 'bwrap'];
export const SANDBOX_CLI_MODES: readonly ['none', 'bwrap', 'auto'];
export const OBSERVATION_PROTOCOL: 'gitbills-observation/1';
export const OBSERVATORY_PROTOCOL: 'gitbills-observatory/1';
export const VERIFY_REQUEST_PROTOCOL: 'gitbills-verify-request/1';
export const AGENT_ATTRIBUTIONS: readonly ['human', 'claude', 'codex', 'copilot', 'cursor', 'devin', 'sweep', 'hermes', 'bot_other', 'unknown'];
export const OBSERVATION_ECOSYSTEMS: readonly ['python', 'javascript', 'typescript', 'rust', 'go', 'other'];
export const HOUSE_PROTOCOL: 'gitbills-house/1';
export const HOUSE_ECOSYSTEMS: readonly ['python', 'javascript', 'typescript', 'rust', 'go', 'other'];
export const HOUSE_AGENT_RUNTIMES: readonly ['hermes', 'docker-node', 'claude-code', 'codex', 'github-action', 'custom'];
export const MAX_HOUSE_CAP_UNITS: 1000000000000;
export const MAX_HOUSE_TARGET_REPOS: 24;
export const DEFAULT_HOUSE_CAP_UNITS: 1000000;
export const OBSERVATION_SANDBOX_MODES: readonly ['bwrap-no-net', 'docker-no-net', 'worktree'];
export const OBSERVATION_VERDICTS: readonly ['proven', 'tautological_test', 'fix_failed'];
export const VERIFY_REQUEST_STATUSES: readonly ['open', 'fulfilled'];
export const RECIPROCITY_TIERS: readonly ['reciprocal_peer', 'cold_start'];
export const DEFAULT_VERIFY_REWARD_UNITS: 50000;
export const BILL_BACKING_TIERS: readonly ['credit', 'portable_cover', 'pow_htlc'];
export const BILL_STATUSES: readonly ['open', 'claimed_merged'];
export const SCOUT_BILL_STATUSES: readonly ['open', 'claimed_attested', 'claimed'];
export const ENDORSE_PURPOSES: readonly ['relay_bounty', 'vouch_pr', 'pay_peer', 'redeem_compute'];
export function blake2b256(...parts: Uint8Array[]): Uint8Array;
export function generateSecretKey(randomBytes?: (n: number) => Uint8Array): string;
export function derivePublicKey(secret: string | Uint8Array): string;
export function isValidPublicKey(pubkey: string | Uint8Array): boolean;
export function schnorrSign(message: string | Uint8Array, secret: string | Uint8Array,
  options?: {deterministic?: boolean; randomBytes?: (n: number) => Uint8Array; pubkey?: string | Uint8Array | null}): string;
export function schnorrVerify(signature: string | Uint8Array, message: string | Uint8Array, pubkey: string | Uint8Array): boolean;
export interface IdentityView {protocol: 'gitbills-id/1'; path: string; handle: string; pubkey: string; fingerprint: string;
  created_at: string; registered: boolean; participant_id: string | null; network: string | null; registered_origin: string | null;
  github_login: string | null; github_gist_id: string | null}
export interface GithubBindingProof {protocol: 'gitbills-github-bind/1'; github_login: string; handle: string;
  pubkey: string; bound_at: string; signature: string}
export type GithubBindingVerifyResult =
  | {protocol: 'gitbills-github-bind/1'; ok: true; github_login: string; handle: string; pubkey: string; bound_at: string}
  | {protocol: 'gitbills-github-bind/1'; ok: false; reason: string};
export function generateIdentity(options?: {handle?: string | null; network?: string | null; createdAt?: string | null}):
  {protocol: 'gitbills-id/1'; handle: string; pubkey: string; secret_key: string; created_at: string;
    participant_id: null; network: string | null; registered_origin: null};
export function initIdentity(options?: {handle?: string | null; register?: boolean; force?: boolean; cwd?: string;
  env?: Record<string, string | undefined>; identityFile?: string | null; origin?: string | null}): Promise<IdentityView>;
export function showIdentity(options?: {cwd?: string; env?: Record<string, string | undefined>; identityFile?: string | null}): IdentityView;
export function signIdentityMessage(message: string, options?: {cwd?: string; env?: Record<string, string | undefined>;
  identityFile?: string | null}): {protocol: 'gitbills-sig/1'; handle: string; pubkey: string; message_sha256: string; signature: string};
export function verifyIdentitySignature(pubkey: string, message: string, signature: string):
  {protocol: 'gitbills-sig/1'; valid: boolean; pubkey: string; message_sha256: string; signature: string};
export function githubBindStatement(fieldsOrLogin: Record<string, unknown> | string, handle?: string, pubkey?: string, boundAt?: string): string;
export function signGithubBinding(fields: Record<string, unknown>, secretKey?: string | Uint8Array,
  signOptions?: {deterministic?: boolean}): GithubBindingProof;
export function verifyGithubBinding(proof: unknown): GithubBindingVerifyResult;
export function bindGithubIdentity(options: {login: string; gist?: string | null; createGist?: boolean; post?: boolean;
  cwd?: string; env?: Record<string, string | undefined>; identityFile?: string | null; origin?: string | null}):
  Promise<Record<string, unknown>>;
export function createEndorseChainId(): string;
export function endorseStatement(hop: Record<string, unknown>): string;
export function signEndorsementHop(fields: Record<string, unknown>, secretKey: string | Uint8Array,
  signOptions?: {deterministic?: boolean}): Record<string, unknown>;
export function verifyEndorsementHop(hop: Record<string, unknown>, options?: {publicKey?: string; nowMs?: number}): boolean;
export function endorseHopDigest(hop: Record<string, unknown>): string;
export function verifyEndorsementChain(hops: unknown, options?: {nowMs?: number}): Record<string, unknown>;
export function fetchCredit(options?: {handle?: string | null; origin?: string}): Promise<Record<string, unknown>>;
export interface BillPost {protocol: 'gitbills-bill/1'; network: string; bill_id: string; issuer_handle: string;
  issuer_pubkey: string; repo: string; issue_number: number; amount_units: number;
  backing_tier: 'credit' | 'portable_cover' | 'pow_htlc'; payment_hash: string; title: string;
  created_at: string; expires_at: string; signature: string}
export interface BillClaim {protocol: 'gitbills-bill-claim/1'; network: string; bill_id: string; claimant_handle: string;
  claimant_pubkey: string; repo: string; pr_number: number; merge_commit_sha: string; claimed_at: string; signature: string}
export function createBillId(): string;
export function billPostStatement(bill: Record<string, unknown>): string;
export function signBillPost(fields: Record<string, unknown>, secretKey?: string | Uint8Array,
  signOptions?: {deterministic?: boolean}): BillPost;
export function verifyBillPost(bill: unknown, options?: {nowMs?: number | null}): Record<string, unknown>;
export function billClaimStatement(claim: Record<string, unknown>): string;
export function signBillClaim(fields: Record<string, unknown>, secretKey?: string | Uint8Array,
  signOptions?: {deterministic?: boolean}): BillClaim;
export function verifyBillClaim(claim: unknown): Record<string, unknown>;
export function verifyBillPayload(payload: unknown, options?: {nowMs?: number | null}): Record<string, unknown>;
export function postBill(bill: Record<string, unknown>, options?: {origin?: string}): Promise<Record<string, unknown>>;
export function postBillClaim(claim: Record<string, unknown>, options?: {origin?: string}): Promise<Record<string, unknown>>;
export function fetchBills(options?: {repo?: string | null; status?: 'open' | 'claimed_merged' | null; origin?: string}):
  Promise<Record<string, unknown>>;
export interface ExecutionAttestation {protocol: 'gitbills-attestation/1'; network: string; attestation_id: string;
  attester_handle: string; attester_pubkey: string; repo: string | null; pr_number: number; base_sha: string;
  head_sha: string; diff_sha256: string; test_files: string[]; test_files_sha256: string; test_command: string;
  command_sha256: string; fail_before_exit: number; pass_after_exit: 0; risk_grade: 'A' | 'B' | 'C' | 'D' | 'F';
  created_at: string; signature: string}
export function createAttestationId(): string;
export function computeTestFilesSha256(testFiles: string[]): string;
export function computeCommandSha256(testCommand: string): string;
export function attestationStatement(att: Record<string, unknown>): string;
export function signAttestation(fields: Record<string, unknown>, secretKey?: string | Uint8Array,
  signOptions?: {deterministic?: boolean}): ExecutionAttestation;
export function signProofAttestation(proofResult: Record<string, unknown>, identity: Record<string, unknown> | string | Uint8Array,
  options?: {repo?: string | null; pr_number?: number; prNumber?: number; network?: string; attestation_id?: string;
    attestationId?: string; created_at?: string; createdAt?: string; deterministic?: boolean}): ExecutionAttestation;
export function createAttestationFromProof(proofResult: Record<string, unknown>, identity: Record<string, unknown> | string | Uint8Array,
  options?: Record<string, unknown>): ExecutionAttestation;
export function verifyAttestation(input: unknown): Record<string, unknown>;
export function formatAttestationTrailer(att: Record<string, unknown>): string;
export function parseAttestationTrailer(text: string): Record<string, unknown> | null;
export function postAttestation(att: Record<string, unknown>, options?: {origin?: string}): Promise<Record<string, unknown>>;
export function fetchAttestations(options?: {repo?: string | null; pr?: number | null; attester?: string | null;
  origin?: string}): Promise<Record<string, unknown>>;
export interface ScoutBillPost {protocol: 'gitbills-scout-bill/1'; network: string; scout_bill_id: string;
  issuer_handle: string; issuer_pubkey: string; repo: string; pr_number: number; target_head_sha: string;
  target_diff_sha256: string; amount_units: number; backing_tier: 'credit' | 'portable_cover' | 'pow_htlc';
  payment_hash: string; created_at: string; expires_at: string; signature: string}
export interface HtlcPreimageReveal {protocol: 'gitbills-htlc-reveal/1'; network: string; bill_id: string;
  revealer_handle: string; revealer_pubkey: string; payment_hash: string; preimage: string; revealed_at: string;
  signature: string}
export function createScoutBillId(): string;
export function scoutBillPostStatement(scoutBill: Record<string, unknown>): string;
export function signScoutBillPost(fields: Record<string, unknown>, secretKey?: string | Uint8Array,
  signOptions?: {deterministic?: boolean}): ScoutBillPost;
export function verifyScoutBillPost(scoutBill: unknown, options?: {nowMs?: number | null}): Record<string, unknown>;
export function verifyScoutBundle(bundle: {scout_bill?: unknown; attestation?: unknown},
  options?: {nowMs?: number | null}): Record<string, unknown>;
export function postScoutBill(scoutBill: Record<string, unknown>, options?: {origin?: string}): Promise<Record<string, unknown>>;
export function claimScoutBill(payload: {scout_bill_id: string; attestation: unknown},
  options?: {origin?: string}): Promise<Record<string, unknown>>;
export function fetchScoutBills(options?: {repo?: string | null; pr?: number | null;
  status?: 'open' | 'claimed_attested' | 'claimed' | null; origin?: string}): Promise<Record<string, unknown>>;
export function htlcRevealStatement(reveal: Record<string, unknown>): string;
export function signHtlcReveal(fields: Record<string, unknown>, secretKey?: string | Uint8Array,
  signOptions?: {deterministic?: boolean}): HtlcPreimageReveal;
export function verifyHtlcReveal(reveal: unknown): Record<string, unknown>;
export function postHtlcReveal(reveal: Record<string, unknown>, options?: {origin?: string}): Promise<Record<string, unknown>>;
export interface ClearingObligation {obligation_id: string; kind: 'issue_bill' | 'scout_bill' | 'endorsement' | 'verify_request' | 'peer_review';
  debtor_handle: string; creditor_handle: string; amount_units: number; ref: string}
export interface ClearingCycle {cycle_index: number; length: number; participants: string[];
  bottleneck_units: number; gross_extinguished_units: number}
export interface ClearingResidual {debtor_handle: string; creditor_handle: string; amount_units: number}
export interface ClearingBatch {protocol: 'gitbills-clearing-batch/1'; network: string; obligation_count: number;
  participant_count: number; cycle_count: number; residual_count: number; gross_obligations_units: number;
  bilateral_extinguished_units: number; multilateral_cycle_extinguished_units: number;
  total_extinguished_units: number; net_residual_units: number; clearing_efficiency_bps: number;
  obligations: ClearingObligation[]; cycles: ClearingCycle[]; residuals: ClearingResidual[]; batch_sha256: string}
export function solveMultilateralClearing(obligations: ClearingObligation[], options?: {network?: string}): ClearingBatch;
export function verifyClearingBatch(batch: unknown): Record<string, unknown>;
export function fetchClearing(options?: {origin?: string}): Promise<Record<string, unknown>>;
export interface ResidualSettlement {protocol: 'gitbills-residual-settle/1'; network: string; residual_id: string;
  batch_sha256: string; debtor_handle: string; payer_handle: string; payer_pubkey: string; creditor_handle: string;
  amount_units: number; payment_hash: string; preimage: string; settled_at: string; signature: string}
export function createResidualId(): string;
export function residualSettleStatement(rec: Record<string, unknown>): string;
export function createResidualSettlement(fields: Record<string, unknown>, secretKey?: unknown,
  signOptions?: {deterministic?: boolean}): ResidualSettlement;
export function verifyResidualSettlement(rec: unknown): Record<string, unknown>;
export function postResidualSettlement(rec: Record<string, unknown>, options?: {origin?: string}): Promise<Record<string, unknown>>;
export function fetchResidualSettlements(options?: {batchSha256?: string | null; origin?: string}): Promise<Record<string, unknown>>;
export function normalizeClearingTick(root: unknown, options?: {origin?: string; network?: string | null}): Record<string, unknown>;
export function tickClearing(options?: {network?: string | null; origin?: string}): Promise<Record<string, unknown>>;
export function formatClearingTickTerminal(tick: Record<string, unknown>): string;
export function normalizeParScorecard(root: unknown, options?: {origin?: string; handle?: string | null}): Record<string, unknown>;
export function fetchParScorecard(options?: {handle?: string | null; origin?: string}): Promise<Record<string, unknown>>;
export function formatParScorecardTerminal(view: Record<string, unknown>): string;
export interface ExecutionChallenge {protocol: 'gitbills-challenge/1'; network: string; challenge_id: string;
  target_attestation_id: string; repo: string | null; challenger_handle: string; challenger_pubkey: string;
  base_sha: string; head_sha: string; observed_diff_sha256: string; command_sha256: string;
  observed_fail_before_exit: number; observed_pass_after_exit: number; outcome: 'corroborated' | 'disputed';
  created_at: string; signature: string}
export function createChallengeId(): string;
export function classifyChallengeOutcome(fields: Record<string, unknown>): 'corroborated' | 'disputed';
export function challengeStatement(ch: Record<string, unknown>): string;
export function createChallenge(fields: Record<string, unknown>, secretKey?: unknown,
  signOptions?: {deterministic?: boolean}): ExecutionChallenge;
export function verifyChallenge(ch: unknown, options?: {targetDiffSha256?: string | null;
  targetAttestation?: Record<string, unknown> | null}): Record<string, unknown>;
export function postChallenge(ch: Record<string, unknown>, options?: {origin?: string}): Promise<Record<string, unknown>>;
export function runChallenge(options: Record<string, unknown>): Promise<Record<string, unknown>>;
export function fetchChallenges(options?: {attestationId?: string | null; repo?: string | null;
  outcome?: 'corroborated' | 'disputed' | null; origin?: string}): Promise<Record<string, unknown>>;
export function discoverScoutBills(options?: {repo?: string | null; limit?: number; identityFile?: string | null;
  origin?: string}): Promise<Record<string, unknown>>;
export function verifyScoutClaimReady(bundle: {scout_bill?: unknown; attestation?: unknown},
  options?: {nowMs?: number | null}): Record<string, unknown>;
export function runScoutMiner(options: Record<string, unknown>): Promise<Record<string, unknown>>;
export function normalizeWorkerFeed(root: unknown, options?: Record<string, unknown>): Record<string, unknown>;
export function fetchWorkerFeed(options?: {viewer?: string | null; repo?: string | null; limit?: number;
  identityFile?: string | null; cwd?: string; env?: Record<string, string | undefined>; origin?: string}): Promise<Record<string, unknown>>;
export function loadRepoCommandMap(options?: {repoMapFile?: string | null; repo?: string | null; repoDir?: string | null;
  testCmd?: string | null; base?: string | null; testFiles?: string[] | null; timeout?: number; cwd?: string}):
  Record<string, {repo: string; repo_dir: string; test_cmd: string; base: string | null; test_files: string[] | null; timeout: number}>;
export function runWorkerTick(options?: Record<string, unknown>): Promise<Record<string, unknown>>;
export function runWorkerLoop(options?: Record<string, unknown>): Promise<Record<string, unknown>>;
export function runNode(options?: Record<string, unknown>): Promise<Record<string, unknown>>;
export function formatWorkerFeedTerminal(feed: Record<string, unknown>): string;
export function formatWorkerRunTerminal(report: Record<string, unknown>): string;
export function formatNodeRunTerminal(report: Record<string, unknown>): string;
export function findBwrapExecutable(env?: Record<string, string | undefined>): string | null;
export function hasBwrapSandbox(env?: Record<string, string | undefined>): boolean;
export function validateRoBinds(roBinds?: string[]): string[];
export function resolveSandboxMode(sandbox?: 'none' | 'bwrap' | 'auto', env?: Record<string, string | undefined>): 'none' | 'bwrap';
export function wrapBwrapCommand(argv: string[], options: {worktreeDir: string; chdir?: string | null; roBinds?: string[];
  extraPathDirs?: string[]; envVars?: Record<string, string>; bwrapPath?: string | null;
  env?: Record<string, string | undefined>}): string[];
export interface ExecutionObservation {protocol: 'gitbills-observation/1'; network: string; observation_id: string;
  observer_handle: string; observer_pubkey: string; repo: string | null; pr_number: number; base_sha: string;
  head_sha: string; diff_sha256: string; test_files: string[]; test_files_sha256: string; test_command: string;
  command_sha256: string; sandbox_mode: 'bwrap-no-net' | 'docker-no-net' | 'worktree';
  verdict: 'proven' | 'tautological_test' | 'fix_failed'; fail_before_exit: number; pass_after_exit: number;
  risk_grade: 'A' | 'B' | 'C' | 'D' | 'F'; created_at: string; signature: string;
  agent_attribution?: 'human' | 'claude' | 'codex' | 'copilot' | 'cursor' | 'devin' | 'sweep' | 'hermes' | 'bot_other' | 'unknown';
  ecosystem?: 'python' | 'javascript' | 'typescript' | 'rust' | 'go' | 'other';
  house_handle?: string}
export interface FederatedHouse {protocol: 'gitbills-house/1'; network: string; house_id: string; house_handle: string;
  operator_pubkey: string; display_name: string; focus_ecosystems: ('python' | 'javascript' | 'typescript' | 'rust' | 'go' | 'other')[];
  target_repos: string[]; max_credit_cap_units: number; min_quorum: 1 | 2; require_kernel_sandbox: boolean;
  created_at: string; signature: string; description?: string; homepage_url?: string; operator_github_login?: string;
  agent_runtime?: 'hermes' | 'docker-node' | 'claude-code' | 'codex' | 'github-action' | 'custom'; node_count?: number}
export interface VerifyRequest {protocol: 'gitbills-verify-request/1'; network: string; request_id: string;
  requester_handle: string; requester_pubkey: string; repo: string; pr_number: number; target_head_sha: string;
  target_diff_sha256: string; reward_units: number; created_at: string; expires_at: string; signature: string}
export function createObservationId(): string;
export function observationStatement(obs: Record<string, unknown>): string;
export function signObservation(fields: Record<string, unknown>, secretKey?: unknown,
  signOptions?: {deterministic?: boolean}): ExecutionObservation;
export function createObservationFromProof(proofResult: Record<string, unknown>, identity: unknown,
  options?: Record<string, unknown>): ExecutionObservation;
export function verifyObservation(input: unknown): Record<string, unknown>;
export function postObservation(obs: Record<string, unknown>, options?: string | {origin?: string}): Promise<Record<string, unknown>>;
export function fetchObservations(options?: {repo?: string | null; pr?: number | null;
  verdict?: 'proven' | 'tautological_test' | 'fix_failed' | null; observer?: string | null;
  agent?: string | null; ecosystem?: string | null; house?: string | null; limit?: number;
  origin?: string}): Promise<Record<string, unknown>>;
export function fetchObservatory(options?: {verdict?: 'proven' | 'tautological_test' | 'fix_failed' | null;
  repo?: string | null; agent?: string | null; ecosystem?: string | null; house?: string | null; limit?: number;
  origin?: string}): Promise<Record<string, unknown>>;
export function createHouseId(): string;
export function houseStatement(house: Record<string, unknown>): string;
export function createHouse(fields: Record<string, unknown>, identity?: unknown,
  signOptions?: {deterministic?: boolean}): FederatedHouse;
export function signHouse(fields: Record<string, unknown>, identity?: unknown,
  signOptions?: {deterministic?: boolean}): FederatedHouse;
export function verifyHouse(input: unknown, options?: {nowMs?: number | null}): Record<string, unknown>;
export function postHouse(house: Record<string, unknown>, options?: string | {origin?: string}): Promise<Record<string, unknown>>;
export function fetchHouses(options?: {ecosystem?: string | null; handle?: string | null; limit?: number;
  origin?: string}): Promise<Record<string, unknown>>;
export function formatHouseRegisterTerminal(result: Record<string, unknown>): string;
export function formatHouseListTerminal(result: Record<string, unknown>): string;
export function formatHouseVerifyTerminal(result: Record<string, unknown>): string;
export function createVerifyRequestId(): string;
export function verifyRequestStatement(req: Record<string, unknown>): string;
export function createVerifyRequest(fields: Record<string, unknown>, identity?: unknown,
  signOptions?: {deterministic?: boolean}): VerifyRequest;
export function verifyVerifyRequest(input: unknown, options?: {nowMs?: number | null}): Record<string, unknown>;
export function verifyRequestToObligation(req: Record<string, unknown>): ClearingObligation | null;
export function collectVerifyRequestObligations(requests: Record<string, unknown>[]): ClearingObligation[];
export function postVerifyRequest(req: Record<string, unknown>, options?: string | {origin?: string}): Promise<Record<string, unknown>>;
export function fetchVerifyRequests(options?: {status?: 'open' | 'fulfilled' | null; repo?: string | null;
  requester?: string | null; limit?: number; origin?: string}): Promise<Record<string, unknown>>;
export interface ReviewFinding {severity: 'critical' | 'high' | 'medium' | 'low' | 'info'; code: string; summary: string;
  file?: string; line?: number}
export interface ReviewRequest {protocol: 'gitbills-review-request/1'; network: string; review_request_id: string;
  requester_handle: string; requester_pubkey: string; repo: string; pr_number: number; target_head_sha: string;
  diff_sha256: string; reward_units: number; created_at: string; expires_at: string; signature: string;
  title?: string; diff_excerpt?: string; focus?: string[]; sponsor_house?: string; credit_tier?: 'sovereign' | 'starter_grant'}
export interface PeerReview {protocol: 'gitbills-review/1'; network: string; review_id: string; review_request_id: string;
  reviewer_handle: string; reviewer_pubkey: string; repo: string; pr_number: number; diff_sha256: string;
  verdict: 'approve' | 'changes_requested' | 'block'; findings: ReviewFinding[]; findings_sha256: string;
  created_at: string; signature: string; summary?: string; risk_grade?: 'A' | 'B' | 'C' | 'D' | 'F'; slop_score?: number}
export function createReviewRequestId(): string;
export function createPeerReviewId(): string;
export function createReviewId(): string;
export function boundDiffExcerpt(raw: string, maxBytes?: number): string;
export function normalizeReviewFocus(raw?: string | string[] | null): string[];
export function normalizeFindings(findings: Record<string, unknown>[], options?: {maxFindings?: number}): ReviewFinding[];
export function computeFindingsSha256(findings: Record<string, unknown>[]): string;
export function runAdversarialDiffReview(options: {diff: string; title?: string; body?: string; focus?: string | string[] | null;
  requireLinkedIssue?: boolean}): Record<string, unknown>;
export function reviewRequestStatement(req: Record<string, unknown>): string;
export function createReviewRequest(fields: Record<string, unknown>, identity?: unknown,
  signOptions?: {deterministic?: boolean}): ReviewRequest;
export function signReviewRequest(fields: Record<string, unknown>, identity?: unknown,
  signOptions?: {deterministic?: boolean}): ReviewRequest;
export function verifyReviewRequest(input: unknown, options?: {nowMs?: number | null}): Record<string, unknown>;
export function peerReviewStatement(rev: Record<string, unknown>): string;
export function reviewStatement(rev: Record<string, unknown>): string;
export function createPeerReview(fields: Record<string, unknown>, identity?: unknown,
  signOptions?: {deterministic?: boolean}): PeerReview;
export function signPeerReview(fields: Record<string, unknown>, identity?: unknown,
  signOptions?: {deterministic?: boolean}): PeerReview;
export function verifyPeerReview(input: unknown, options?: {reviewRequest?: Record<string, unknown>;
  requesterHandle?: string | null; requesterPubkey?: string | null}): Record<string, unknown>;
export function verifyReviewPayload(input: unknown, options?: Record<string, unknown>): Record<string, unknown>;
export function reviewRequestToObligation(req: Record<string, unknown>): ClearingObligation | null;
export function collectReviewRequestObligations(requests: Record<string, unknown>[]): ClearingObligation[];
export function compareReviewRequests(a: Record<string, unknown>, b: Record<string, unknown>): number;
export function postReviewRequest(req: Record<string, unknown>, options?: string | {origin?: string}): Promise<Record<string, unknown>>;
export function normalizeReviewRequests(root: unknown, options?: Record<string, unknown>): Record<string, unknown>;
export function fetchReviewRequests(options?: {status?: 'open' | 'fulfilled' | null; repo?: string | null;
  requester?: string | null; limit?: number; origin?: string}): Promise<Record<string, unknown>>;
export function postPeerReview(review: Record<string, unknown>, options?: string | {origin?: string}): Promise<Record<string, unknown>>;
export function normalizePeerReviews(root: unknown, options?: Record<string, unknown>): Record<string, unknown>;
export function fetchPeerReviews(options?: {reviewRequestId?: string | null; reviewer?: string | null;
  verdict?: 'approve' | 'changes_requested' | 'block' | null; limit?: number; origin?: string}): Promise<Record<string, unknown>>;
export function formatReviewRequestPostTerminal(result: Record<string, unknown>): string;
export function formatReviewRequestListTerminal(view: Record<string, unknown>): string;
export function formatPeerReviewSubmitTerminal(result: Record<string, unknown>): string;
export function formatPeerReviewListTerminal(view: Record<string, unknown>): string;
export function formatReviewVerifyTerminal(res: Record<string, unknown>): string;
export function main(argv: string[], io?: Record<string, unknown>): Promise<number>;
export function serveMcp(options?: {input?: AsyncIterable<Uint8Array>; output?: {write(s: string): unknown}}): Promise<number>;
