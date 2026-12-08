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
  origin?: string; allowEmpty?: boolean}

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
  repo?: string | null; prNumber?: number | null; policyFile?: string | null; noPolicy?: boolean}): PreflightReport;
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
export function proveCheckout(options: {cwd?: string; command?: string[]; shellCommand?: string; base?: string; testFiles?: string[];
  timeout?: number; repo?: string; env?: Record<string, string | undefined>}): Promise<Record<string, unknown>>;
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
export const BILL_BACKING_TIERS: readonly ['credit', 'portable_cover', 'pow_htlc'];
export const BILL_STATUSES: readonly ['open', 'claimed_merged'];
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
export function main(argv: string[], io?: Record<string, unknown>): Promise<number>;
export function serveMcp(options?: {input?: AsyncIterable<Uint8Array>; output?: {write(s: string): unknown}}): Promise<number>;
