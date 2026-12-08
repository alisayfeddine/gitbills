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
export function main(argv: string[], io?: Record<string, unknown>): Promise<number>;
export function serveMcp(options?: {input?: AsyncIterable<Uint8Array>; output?: {write(s: string): unknown}}): Promise<number>;
