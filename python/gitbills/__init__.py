"""gitbills: offline PR security X-Ray (14 rules), anti-slop and AGENTS.md policy preflight, queue triage and contributor
standing for GitHub pull requests. Standard library only; the same answers as the Node package, byte for byte."""
from .diff import MAX_DIFF_BYTES, is_unsafe_path, parse_diff
from .local import collect_git_diff, detect_github_repo, find_executable, preflight_checkout, safe_read_file
from .mcp import MCP_TOOLS, handle_mcp_message, serve_mcp
from .policy import (POLICY_BLOCK, POLICY_HEADING, POLICY_PROTOCOL, append_policy_block, evaluate_policy,
                     format_policy_terminal, matches_protected, parse_policy)
from .prove import PROOF_PROTOCOL, classify_proof_files, format_proof_terminal, prove_checkout
from .hook import (HOOK_MARKER, HOOK_PROTOCOL, HOOK_TYPES, format_hook_terminal, hook_status, install_hook,
                   render_hook_script, resolve_hooks_dir, uninstall_hook)
from .preflight import (DEFAULT_ORIGIN, PREFLIGHT_PROTOCOL, clean_origin, evaluate_preflight, format_preflight_terminal,
                        receipt_markdown, render_agent_rule)
from .remote import (breaker_health, fetch_receipt, fetch_remote_policy, fetch_standing, fetch_triage,
                     normalize_receipt, normalize_standing, normalize_triage, standing_tier)
from .scan import REMEDIATIONS, RULE_IDS, RULES, looks_fake_secret, scan_diff
from .slop import SLOP_POINTS, SLOP_THRESHOLD, evaluate_slop
from .text import GitBillsError, ascii_json, display_text, md_code
from .version import NPX_COMMAND, UVX_COMMAND, VERSION
from .vouch import (clean_login, clean_repo, clean_sha, lookup_vouched_td, parse_pr_ref, parse_vouch_comment,
                    parse_vouched_td, vouch_command)

__version__ = VERSION
__all__ = [
    'MAX_DIFF_BYTES', 'is_unsafe_path', 'parse_diff', 'collect_git_diff', 'detect_github_repo', 'find_executable',
    'preflight_checkout', 'safe_read_file', 'PROOF_PROTOCOL', 'classify_proof_files', 'format_proof_terminal', 'prove_checkout',
    'HOOK_MARKER', 'HOOK_PROTOCOL', 'HOOK_TYPES', 'format_hook_terminal', 'hook_status', 'install_hook',
    'render_hook_script', 'resolve_hooks_dir', 'uninstall_hook',
    'MCP_TOOLS', 'handle_mcp_message', 'serve_mcp', 'POLICY_BLOCK', 'POLICY_HEADING', 'POLICY_PROTOCOL', 'append_policy_block',
    'evaluate_policy', 'format_policy_terminal', 'matches_protected', 'parse_policy', 'DEFAULT_ORIGIN', 'NPX_COMMAND',
    'PREFLIGHT_PROTOCOL', 'UVX_COMMAND', 'clean_origin', 'evaluate_preflight', 'format_preflight_terminal',
    'receipt_markdown', 'render_agent_rule', 'VERSION', 'breaker_health', 'fetch_receipt', 'fetch_remote_policy',
    'fetch_standing', 'fetch_triage', 'normalize_receipt', 'normalize_standing', 'normalize_triage', 'standing_tier', 'REMEDIATIONS',
    'RULE_IDS', 'RULES', 'looks_fake_secret', 'scan_diff', 'SLOP_POINTS', 'SLOP_THRESHOLD', 'evaluate_slop',
    'GitBillsError', 'ascii_json', 'display_text', 'md_code', 'clean_login', 'clean_repo', 'clean_sha',
    'lookup_vouched_td', 'parse_pr_ref', 'parse_vouch_comment', 'parse_vouched_td', 'vouch_command', '__version__',
]
