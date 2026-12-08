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
from .schnorr import (blake2b256, derive_public_key, generate_secret_bytes, generate_secret_key, is_valid_public_key,
                      public_key_bytes, schnorr_sign, schnorr_sign_bytes, schnorr_verify, schnorr_verify_bytes)
from .identity import (DEFAULT_LOCAL_HANDLE, GH_GIST_CREATE_ARGS, GITHUB_BIND_PROTOCOL, IDENTITY_PROTOCOL,
                       SIGNATURE_PROTOCOL, bind_github_identity, clean_github_login, enroll_statement,
                       format_github_bind_terminal, format_github_verify_terminal, format_identity_terminal,
                       format_signature_terminal, format_verify_signature_terminal, github_bind_statement,
                       init_identity, load_identity, parse_gist_ref, post_github_binding, public_identity_view,
                       resolve_identity_path, show_identity, sign_github_binding, sign_identity_message,
                       verify_github_binding, verify_identity_signature)

githubBindStatement = github_bind_statement
signGithubBinding = sign_github_binding
verifyGithubBinding = verify_github_binding
from .endorse import (ENDORSE_ID_RE, ENDORSE_PROTOCOL, ENDORSE_PURPOSES, ZERO_HASH, create_endorse_chain_id,
                      endorse_hop_digest, endorse_statement, extract_endorsement_hops, format_endorse_verify_terminal,
                      format_endorsement_terminal, post_endorsement_hop, sign_endorsement_hop,
                      verify_endorsement_chain, verify_endorsement_hop)
from .credit import (CREDIT_PROTOCOL, SCORECARD_GROUPS, clean_credit_handle, fetch_credit, format_credit_terminal,
                     normalize_credit)
from .bill import (BILL_BACKING_TIERS, BILL_CLAIM_PROTOCOL, BILL_ID_RE, BILL_POST_STATEMENT_PROTOCOL, BILL_PROTOCOL,
                   BILL_STATUSES, bill_claim_statement, bill_post_statement, clean_bill_repo, clean_bill_status,
                   create_bill_id, fetch_bills, format_bill_claim_terminal, format_bill_post_terminal,
                   format_bill_verify_terminal, format_bills_list_terminal, is_valid_bill_repo, normalize_bills,
                   parse_bill_pr_option, post_bill, post_bill_claim, sign_bill_claim, sign_bill_post,
                   verify_bill_claim, verify_bill_payload, verify_bill_post)

billPostStatement = bill_post_statement
billClaimStatement = bill_claim_statement
signBillPost = sign_bill_post
signBillClaim = sign_bill_claim
verifyBillPost = verify_bill_post
verifyBillClaim = verify_bill_claim
verifyBillPayload = verify_bill_payload
fetchBills = fetch_bills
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
    'blake2b256', 'derive_public_key', 'generate_secret_bytes', 'generate_secret_key', 'is_valid_public_key',
    'public_key_bytes', 'schnorr_sign', 'schnorr_sign_bytes', 'schnorr_verify', 'schnorr_verify_bytes',
    'DEFAULT_LOCAL_HANDLE', 'GH_GIST_CREATE_ARGS', 'GITHUB_BIND_PROTOCOL', 'IDENTITY_PROTOCOL', 'SIGNATURE_PROTOCOL',
    'bind_github_identity', 'clean_github_login', 'enroll_statement', 'format_github_bind_terminal',
    'format_github_verify_terminal', 'format_identity_terminal', 'format_signature_terminal',
    'format_verify_signature_terminal', 'github_bind_statement', 'githubBindStatement', 'init_identity',
    'load_identity', 'parse_gist_ref', 'post_github_binding', 'public_identity_view', 'resolve_identity_path',
    'show_identity', 'sign_github_binding', 'signGithubBinding', 'sign_identity_message',
    'verify_github_binding', 'verifyGithubBinding', 'verify_identity_signature',
    'ENDORSE_ID_RE', 'ENDORSE_PROTOCOL', 'ENDORSE_PURPOSES', 'ZERO_HASH',
    'create_endorse_chain_id', 'endorse_hop_digest', 'endorse_statement', 'extract_endorsement_hops',
    'format_endorse_verify_terminal', 'format_endorsement_terminal', 'post_endorsement_hop', 'sign_endorsement_hop',
    'verify_endorsement_chain', 'verify_endorsement_hop', 'CREDIT_PROTOCOL', 'SCORECARD_GROUPS',
    'clean_credit_handle', 'fetch_credit', 'format_credit_terminal', 'normalize_credit',
    'BILL_BACKING_TIERS', 'BILL_CLAIM_PROTOCOL', 'BILL_ID_RE', 'BILL_POST_STATEMENT_PROTOCOL', 'BILL_PROTOCOL',
    'BILL_STATUSES', 'bill_claim_statement', 'billClaimStatement', 'bill_post_statement', 'billPostStatement',
    'clean_bill_repo', 'clean_bill_status', 'create_bill_id', 'fetch_bills', 'fetchBills',
    'format_bill_claim_terminal', 'format_bill_post_terminal', 'format_bill_verify_terminal',
    'format_bills_list_terminal', 'is_valid_bill_repo', 'normalize_bills', 'parse_bill_pr_option',
    'post_bill', 'post_bill_claim', 'sign_bill_claim', 'signBillClaim', 'sign_bill_post', 'signBillPost',
    'verify_bill_claim', 'verifyBillClaim', 'verify_bill_payload', 'verifyBillPayload', 'verify_bill_post',
    'verifyBillPost',
    'MCP_TOOLS', 'handle_mcp_message', 'serve_mcp', 'POLICY_BLOCK', 'POLICY_HEADING', 'POLICY_PROTOCOL', 'append_policy_block',
    'evaluate_policy', 'format_policy_terminal', 'matches_protected', 'parse_policy', 'DEFAULT_ORIGIN', 'NPX_COMMAND',
    'PREFLIGHT_PROTOCOL', 'UVX_COMMAND', 'clean_origin', 'evaluate_preflight', 'format_preflight_terminal',
    'receipt_markdown', 'render_agent_rule', 'VERSION', 'breaker_health', 'fetch_receipt', 'fetch_remote_policy',
    'fetch_standing', 'fetch_triage', 'normalize_receipt', 'normalize_standing', 'normalize_triage', 'standing_tier', 'REMEDIATIONS',
    'RULE_IDS', 'RULES', 'looks_fake_secret', 'scan_diff', 'SLOP_POINTS', 'SLOP_THRESHOLD', 'evaluate_slop',
    'GitBillsError', 'ascii_json', 'display_text', 'md_code', 'clean_login', 'clean_repo', 'clean_sha',
    'lookup_vouched_td', 'parse_pr_ref', 'parse_vouch_comment', 'parse_vouched_td', 'vouch_command', '__version__',
]
