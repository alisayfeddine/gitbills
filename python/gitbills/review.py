"""Independent Adversarial Peer Reviews (gitbills-review-request/1 & gitbills-review/1, src/review.js):
12-line secp256k1 Basis Schnorr statements, deterministic local adversarial diff review,
canonical findings_sha256, REST helpers, and Suffolk multilateral clearing obligation emitters.
"""
from __future__ import annotations

import datetime
import json
import re
import secrets
import time
from urllib.parse import quote, urlsplit

from .attest import ATTESTATION_RISK_GRADES
from .bill import clean_bill_repo, is_valid_bill_repo
from .diff import MAX_DIFF_BYTES, parse_diff
from .policy import POLICY_REMEDIATIONS, has_linked_issue
from .preflight import DEFAULT_ORIGIN, MAX_BODY_CHARS, MAX_TITLE_CHARS, clean_origin
from .remote import request_json
from .scan import scan_diff
from .schnorr import derive_public_key, is_valid_public_key, schnorr_sign, schnorr_verify
from .slop import SLOP_POINTS, SLOP_REMEDIATIONS, evaluate_slop, is_code_file, is_test_file
from .text import ascii_json, display_text, fail, has_lone_surrogate, js_len, js_trim, sha256_hex
from .vouch import clean_sha

REVIEW_REQUEST_PROTOCOL = 'gitbills-review-request/1'
PEER_REVIEW_PROTOCOL = 'gitbills-review/1'
REVIEW_PROTOCOL = PEER_REVIEW_PROTOCOL
REVIEW_REQUEST_ID_RE = re.compile(r'^gbrv_[0-9a-f]{16}\Z', re.ASCII)
PEER_REVIEW_ID_RE = re.compile(r'^gbrr_[0-9a-f]{16}\Z', re.ASCII)
REVIEW_ID_RE = PEER_REVIEW_ID_RE
REVIEW_VERDICTS = ('approve', 'changes_requested', 'block')
REVIEW_REQUEST_STATUSES = ('open', 'fulfilled')
REVIEW_CREDIT_TIERS = ('sovereign', 'starter_grant')
REVIEW_RECIPROCITY_TIERS = ('reciprocal_peer', 'cold_start')
REVIEW_FINDING_SEVERITIES = ('critical', 'high', 'medium', 'low', 'info')
REVIEW_SEVERITY_RANK = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3, 'info': 4}
DEFAULT_REVIEW_REWARD_UNITS = 40_000
MAX_REVIEW_DIFF_EXCERPT_BYTES = 16_384
MAX_REVIEW_TITLE_CHARS = 160
MAX_REVIEW_FOCUS_TAGS = 8
MAX_REVIEW_FINDINGS = 64
OVERSIZED_DIFF_MAX_FILES = 25
OVERSIZED_DIFF_MAX_LINES = 800

_NET_RE = re.compile(r'^[A-Za-z0-9._-]{2,48}\Z', re.ASCII)
_HANDLE_RE = re.compile(r'^[a-z][a-z0-9_-]{2,23}\Z', re.ASCII)
_PUBKEY_RE = re.compile(r'^0[23][0-9a-f]{64}\Z', re.ASCII)
_SIG_RE = re.compile(r'^0[23][0-9a-f]{128}\Z', re.ASCII)
_SHA40_LOWER_RE = re.compile(r'^[0-9a-f]{40}\Z', re.ASCII)
_HEX64_RE = re.compile(r'^[0-9a-f]{64}\Z', re.ASCII)
_HEX64_ANY_RE = re.compile(r'^[0-9a-fA-F]{64}\Z', re.ASCII)
_ISO_UTC_RE = re.compile(r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z\Z', re.ASCII)
_FOCUS_TAG_RE = re.compile(r'^[a-z0-9][a-z0-9_-]{0,31}\Z', re.ASCII)
_FINDING_CODE_RE = re.compile(r'^[a-z][a-z0-9_]{0,63}\Z', re.ASCII)
_ASCII_160_RE = re.compile(r'^[\x20-\x7e]{1,160}\Z', re.ASCII)
_ASCII_200_RE = re.compile(r'^[\x20-\x7e]{1,200}\Z', re.ASCII)
_ASCII_240_RE = re.compile(r'^[\x20-\x7e]{1,240}\Z', re.ASCII)
_NON_PRINTABLE_ASCII_RE = re.compile(r'[^\x20-\x7e]')
_REVIEW_PROTO_RE = re.compile(r'(?:review|pilot|gitbills)', re.I)

_MAX_PR_NUMBER = 10_000_000
_MAX_REWARD_UNITS = 1_000_000_000_000
_MAX_EXPIRES_MS = 90 * 86_400_000
_MAX_VERIFY_FINDINGS = 256
_EPOCH_UTC = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)


def _is_obj(v) -> bool:
    return isinstance(v, dict)


def _is_safe_int(v, minimum: int, maximum: int) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and minimum <= v <= maximum


def _bounded_int(v, minimum: int, maximum: int):
    return v if _is_safe_int(v, minimum, maximum) else None


def _first_not_none(*vals):
    for v in vals:
        if v is not None:
            return v
    return None


def _slop_severity(pts: int) -> str:
    return 'critical' if pts >= 90 else 'high' if pts >= 50 else 'medium' if pts >= 30 else 'low'


def _now_iso_utc(now_ms=None) -> str:
    ms = int(time.time() * 1000) if now_ms is None else now_ms
    dt = _EPOCH_UTC + datetime.timedelta(milliseconds=ms)
    return dt.strftime('%Y-%m-%dT%H:%M:%S.') + '%03dZ' % (dt.microsecond // 1000)


def _parse_iso_ms(value):
    if not isinstance(value, str) or not _ISO_UTC_RE.match(value):
        return None
    fmt = '%Y-%m-%dT%H:%M:%S.%fZ' if '.' in value else '%Y-%m-%dT%H:%M:%SZ'
    try:
        dt = datetime.datetime.strptime(value, fmt).replace(tzinfo=datetime.timezone.utc)
    except ValueError:
        return None
    iso = dt.strftime('%Y-%m-%dT%H:%M:%S.') + '%03dZ' % (dt.microsecond // 1000)
    if iso != value and iso.replace('.000Z', 'Z') != value:
        return None
    delta = dt - _EPOCH_UTC
    return (delta.days * 86400 + delta.seconds) * 1000 + (delta.microseconds // 1000)


def _is_valid_iso_utc(value) -> bool:
    return _parse_iso_ms(value) is not None


def create_review_request_id() -> str:
    return 'gbrv_' + secrets.token_hex(8)


def create_peer_review_id() -> str:
    return 'gbrr_' + secrets.token_hex(8)


create_review_id = create_peer_review_id


def _resolve_identity_and_key(identity, fields=None, opts=None):
    f = fields if _is_obj(fields) else {}
    o = opts if _is_obj(opts) else {}
    raw_obj = identity if _is_obj(identity) else (f['identity'] if _is_obj(f.get('identity')) else None)
    rec = raw_obj['record'] if _is_obj(raw_obj) and _is_obj(raw_obj.get('record')) else raw_obj
    if isinstance(identity, (str, bytes, bytearray)):
        sk = identity
    else:
        sk = _first_not_none(
            rec.get('secret_key') if _is_obj(rec) else None,
            rec.get('secretKey') if _is_obj(rec) else None,
            o.get('secret_key'),
            o.get('secretKey'),
            f.get('secret_key'),
            f.get('secretKey'),
        )
    return rec, sk


def _clean_ascii_summary(value, max_len: int = 200) -> str:
    s = js_trim(_NON_PRINTABLE_ASCII_RE.sub('?', display_text(value, max_len + 4)))
    if len(s) > max_len:
        s = s[:max_len - 3].rstrip() + '...'
    return s or 'finding'


def bound_diff_excerpt(raw: str, max_bytes: int = MAX_REVIEW_DIFF_EXCERPT_BYTES) -> str:
    if not isinstance(raw, str):
        fail('invalid_field', 'diff_excerpt must be a string')
    if has_lone_surrogate(raw):
        fail('invalid_field', 'diff_excerpt is not valid Unicode (a lone surrogate)')
    norm = raw.replace('\r\n', '\n')
    if len(norm.encode('utf-8')) <= max_bytes:
        return norm
    used = 0
    parts = []
    for ch in norm:
        n = len(ch.encode('utf-8'))
        if used + n > max_bytes:
            break
        parts.append(ch)
        used += n
    return ''.join(parts)


def normalize_review_focus(raw) -> list[str]:
    if raw is None:
        return []
    if isinstance(raw, str):
        items = [s.strip() for s in raw.split(',') if s.strip()]
    elif isinstance(raw, (list, tuple)):
        items = list(raw)
    else:
        fail('invalid_field', 'focus must be an array of up to 8 short ASCII tags')
    if len(items) > MAX_REVIEW_FOCUS_TAGS:
        fail('invalid_field', 'focus allows at most %d tags' % MAX_REVIEW_FOCUS_TAGS)
    seen = set()
    out = []
    for item in items:
        if not isinstance(item, str):
            fail('invalid_field', 'each focus tag must be a short ASCII string')
        tag = js_trim(item).lower()
        if not _FOCUS_TAG_RE.match(tag):
            fail('invalid_field', 'focus tags must match ^[a-z0-9][a-z0-9_-]{0,31}$')
        if tag not in seen:
            seen.add(tag)
            out.append(tag)
    return out


def _normalize_one_finding(f) -> dict:
    if not _is_obj(f):
        fail('invalid_field', 'each finding must be an object')
    sev = f.get('severity')
    if not isinstance(sev, str) or sev not in REVIEW_FINDING_SEVERITIES:
        fail('invalid_field', 'finding severity must be one of %s' % ', '.join(REVIEW_FINDING_SEVERITIES))
    code = f.get('code')
    if not isinstance(code, str) or not _FINDING_CODE_RE.match(code):
        fail('invalid_field', 'finding code must be snake_case (^[a-z][a-z0-9_]{0,63}$)')
    raw_sum = f.get('summary')
    summary = js_trim(raw_sum) if isinstance(raw_sum, str) else ''
    if not _ASCII_200_RE.match(summary):
        fail('invalid_field', 'finding summary must be 1 to 200 printable ASCII characters')
    file_val = None
    if f.get('file') is not None:
        if not isinstance(f['file'], str):
            fail('invalid_field', 'finding file must be a string')
        trimmed = js_trim(f['file'])
        if not _ASCII_200_RE.match(trimmed):
            fail('invalid_field', 'finding file must be 1 to 200 printable ASCII characters')
        file_val = trimmed
    line_val = None
    if f.get('line') is not None:
        if not _is_safe_int(f['line'], 1, _MAX_PR_NUMBER):
            fail('invalid_field', 'finding line must be a positive integer')
        line_val = f['line']
    out = {'severity': sev, 'code': code, 'summary': summary}
    if file_val is not None:
        out['file'] = file_val
    if line_val is not None:
        out['line'] = line_val
    return out


def normalize_findings(findings, max_findings: int = _MAX_VERIFY_FINDINGS) -> list[dict]:
    if not isinstance(findings, list) or len(findings) > max_findings:
        fail('invalid_field', 'findings must be an array of at most %d finding objects' % max_findings)
    items = [_normalize_one_finding(f) for f in findings]
    items.sort(key=lambda x: (
        REVIEW_SEVERITY_RANK[x['severity']],
        x['code'],
        x.get('file', ''),
        x.get('line', 0),
        x['summary'],
    ))
    return items


def compute_findings_sha256(findings) -> str:
    normalized = normalize_findings(findings)
    return sha256_hex(ascii_json(normalized, 0))


def run_adversarial_diff_review(diff=None, *, title='', body='', focus=None, require_linked_issue: bool = False) -> dict:
    if _is_obj(diff):
        opts = diff
        diff = opts.get('diff')
        title = opts.get('title', '')
        body = opts.get('body', '')
        focus = opts.get('focus', None)
        require_linked_issue = bool(opts.get('require_linked_issue', opts.get('requireLinkedIssue', False)))
    if not isinstance(diff, str):
        fail('invalid_diff', 'Provide the unified diff as a string.')
    if js_len(diff) > MAX_DIFF_BYTES or len(diff.encode('utf-8', 'surrogatepass')) > MAX_DIFF_BYTES:
        fail('diff_too_large', 'The diff is over %d bytes (UTF-8): check it in smaller parts.' % MAX_DIFF_BYTES)
    if has_lone_surrogate(diff):
        fail('invalid_diff', 'The diff is not valid Unicode (a lone surrogate).')
    title_str = '' if title is None else title
    if not isinstance(title_str, str) or js_len(title_str) > MAX_TITLE_CHARS or has_lone_surrogate(title_str):
        fail('invalid_field', 'title must be a valid string of at most %d characters.' % MAX_TITLE_CHARS)
    body_str = '' if body is None else body
    if not isinstance(body_str, str) or js_len(body_str) > MAX_BODY_CHARS or has_lone_surrogate(body_str):
        fail('invalid_field', 'body must be a valid string of at most %d characters.' % MAX_BODY_CHARS)
    clean_focus = normalize_review_focus(focus)
    diff_sha256 = sha256_hex(diff.replace('\r\n', '\n'))
    parsed = parse_diff(diff)
    scan = scan_diff(parsed)
    slop = evaluate_slop(parsed, title=title_str, body=body_str)

    raw = []
    seen = set()

    def push_finding(severity: str, code: str, summary: str, file_path=None, line_no=None):
        item = {'severity': severity, 'code': code, 'summary': _clean_ascii_summary(summary, 200)}
        if isinstance(file_path, str) and js_trim(file_path):
            f_clean = _clean_ascii_summary(file_path, 200)
            if f_clean:
                item['file'] = f_clean
        if _is_safe_int(line_no, 1, _MAX_PR_NUMBER):
            item['line'] = line_no
        key = '%s|%s|%s|%d|%s' % (item['severity'], item['code'], item.get('file', ''), item.get('line', 0), item['summary'])
        if key not in seen:
            seen.add(key)
            raw.append(item)

    for s in scan['signals']:
        detail = s.get('detail')
        rule = s['rule']
        rem = s['remediation']
        desc = '%s (%s): %s' % (rule, detail, rem) if detail and detail != rule else '%s: %s' % (rule, rem)
        push_finding(s['severity'], rule, desc, s.get('path'), s.get('line'))

    slop_details = slop.get('details') if _is_obj(slop.get('details')) else {}
    for code in slop['reasons']:
        pts = SLOP_POINTS.get(code, 50)
        detail = slop_details.get(code)
        rem = SLOP_REMEDIATIONS.get(code, code)
        desc = '%s (%s): %s' % (code, detail, rem) if detail else '%s: %s' % (code, rem)
        push_finding(_slop_severity(pts), code, desc)

    if require_linked_issue is True and not has_linked_issue('%s\n%s' % (title_str, body_str)):
        push_finding('high', 'missing_linked_issue', POLICY_REMEDIATIONS['missing_linked_issue'])

    has_code_change = any(
        f.get('path') and not f.get('isDeleted') and is_code_file(f['path']) and not is_test_file(f['path'])
        for f in parsed['files']
    )
    if has_code_change and not any(is_test_file(p) for p in parsed['paths']):
        push_finding('medium', 'missing_regression_tests',
                     'Code files changed without any added or updated test files in this diff.')

    files_changed = len(parsed['paths'])
    lines_changed = parsed['linesAdded'] + parsed['linesRemoved']
    if files_changed > OVERSIZED_DIFF_MAX_FILES or lines_changed > OVERSIZED_DIFF_MAX_LINES:
        push_finding(
            'medium',
            'oversized_diff',
            'Diff changes %d file(s) and %d line(s) (recommended <= %d files and <= %d lines); split for safer review.'
            % (files_changed, lines_changed, OVERSIZED_DIFF_MAX_FILES, OVERSIZED_DIFF_MAX_LINES),
        )

    findings = normalize_findings(raw)[:MAX_REVIEW_FINDINGS]
    findings_sha256 = compute_findings_sha256(findings)
    has_block = bool(slop['slop_detected']) or any(f['severity'] in ('critical', 'high') for f in findings)
    has_changes = any(f['severity'] in ('medium', 'low') for f in findings)
    verdict = 'block' if has_block else ('changes_requested' if has_changes else 'approve')
    return {
        'protocol': PEER_REVIEW_PROTOCOL,
        'verdict': verdict,
        'diff_sha256': diff_sha256,
        'risk_grade': scan['risk_grade'],
        'risk_score': scan['risk_score'],
        'slop_score': slop['score'],
        'rules_checked': scan['rules_checked'],
        'files_changed': files_changed,
        'lines_added': parsed['linesAdded'],
        'lines_removed': parsed['linesRemoved'],
        'focus': clean_focus,
        'finding_count': len(findings),
        'findings': findings,
        'findings_sha256': findings_sha256,
    }


def _clean_optional_repo(raw) -> str:
    if raw is None:
        return '-'
    if not isinstance(raw, str):
        fail('invalid_repo', 'repo must be OWNER/REPO or "-"')
    t = js_trim(raw)
    if t in ('', '-'):
        return '-'
    return clean_bill_repo(t).lower()


def _clean_optional_head_sha(raw) -> str:
    if raw is None:
        return '-'
    if not isinstance(raw, str):
        fail('invalid_sha', 'target_head_sha must be a 40-hex commit SHA or "-"')
    t = js_trim(raw)
    if t in ('', '-'):
        return '-'
    return clean_sha(t)


def review_request_statement(req) -> str:
    if not _is_obj(req):
        fail('invalid_field', 'invalid review request')
    if not isinstance(req.get('network'), str) or not _NET_RE.match(req['network']):
        fail('invalid_field', 'invalid network')
    if not isinstance(req.get('review_request_id'), str) or not REVIEW_REQUEST_ID_RE.match(req['review_request_id']):
        fail('invalid_field', 'invalid review_request_id')
    if not isinstance(req.get('requester_handle'), str) or not _HANDLE_RE.match(req['requester_handle']):
        fail('invalid_field', 'invalid requester_handle')
    if not isinstance(req.get('requester_pubkey'), str) or not _PUBKEY_RE.match(req['requester_pubkey']):
        fail('invalid_field', 'invalid requester_pubkey')
    repo = req.get('repo')
    if repo != '-' and not is_valid_bill_repo(repo):
        fail('invalid_repo', 'invalid repo')
    if not _is_safe_int(req.get('pr_number'), 0, _MAX_PR_NUMBER):
        fail('invalid_field', 'invalid pr_number')
    head = req.get('target_head_sha')
    if head != '-' and (not isinstance(head, str) or not _SHA40_LOWER_RE.match(head)):
        fail('invalid_sha', 'invalid target_head_sha')
    if not isinstance(req.get('diff_sha256'), str) or not _HEX64_RE.match(req['diff_sha256']):
        fail('invalid_field', 'invalid diff_sha256')
    if not _is_safe_int(req.get('reward_units'), 1, _MAX_REWARD_UNITS):
        fail('invalid_field', 'invalid reward_units')
    created_ms = _parse_iso_ms(req.get('created_at'))
    expires_ms = _parse_iso_ms(req.get('expires_at'))
    if created_ms is None:
        fail('invalid_field', 'invalid created_at')
    if expires_ms is None:
        fail('invalid_field', 'invalid expires_at')
    if expires_ms <= created_ms or expires_ms - created_ms > _MAX_EXPIRES_MS:
        fail('invalid_field', 'expires_at must be after created_at and within 90 days')
    return '\n'.join([
        REVIEW_REQUEST_PROTOCOL,
        req['network'],
        req['review_request_id'],
        req['requester_handle'],
        req['requester_pubkey'].lower(),
        '-' if repo == '-' else repo.lower(),
        str(req['pr_number']),
        '-' if head == '-' else head.lower(),
        req['diff_sha256'].lower(),
        str(req['reward_units']),
        req['created_at'],
        req['expires_at'],
    ])


def create_review_request(fields: dict, identity=None, sign_options=None, *, deterministic: bool = False) -> dict:
    if not _is_obj(fields):
        fail('invalid_field', 'createReviewRequest requires a fields object')
    det = (bool(sign_options.get('deterministic')) if _is_obj(sign_options) and 'deterministic' in sign_options
           else bool(fields.get('deterministic')) if 'deterministic' in fields else deterministic)
    rec, sk = _resolve_identity_and_key(identity, fields, sign_options)
    requester_pubkey = derive_public_key(sk)
    if fields.get('requester_pubkey') is not None and fields.get('requester_pubkey') != requester_pubkey:
        fail('invalid_field', 'requester_pubkey does not match secret_key')
    network = _first_not_none(
        fields.get('network'),
        rec.get('network') if _is_obj(rec) and rec.get('network') else None,
        'valun-testnet-1',
    )
    if not isinstance(network, str) or not _NET_RE.match(network):
        fail('invalid_field', 'network must be 2 to 48 ASCII letters, digits, ., _ or -')
    review_request_id = _first_not_none(fields.get('review_request_id'), fields.get('reviewRequestId'), create_review_request_id())
    if not isinstance(review_request_id, str) or not REVIEW_REQUEST_ID_RE.match(review_request_id):
        fail('invalid_field', 'review_request_id must match gbrv_<16 lowercase hex>')
    requester_handle = _first_not_none(
        fields.get('requester_handle'),
        fields.get('requesterHandle'),
        rec.get('handle') if _is_obj(rec) else None,
        fields.get('handle'),
    )
    if not isinstance(requester_handle, str) or not _HANDLE_RE.match(requester_handle):
        fail('invalid_field', 'requester_handle must be 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter')
    repo = _clean_optional_repo(fields.get('repo'))
    pr_number = _first_not_none(fields.get('pr_number'), fields.get('prNumber'), 0)
    if not _is_safe_int(pr_number, 0, _MAX_PR_NUMBER):
        fail('invalid_pr', 'pr_number must be 0 or a whole number from 1 to 10000000')
    target_head_sha = _clean_optional_head_sha(_first_not_none(
        fields.get('target_head_sha'), fields.get('targetHeadSha'),
        fields.get('head_sha'), fields.get('headSha'),
    ))
    diff_sha256 = None
    auto_excerpt = None
    if fields.get('diff') is not None:
        raw_diff_text = fields['diff']
        if not isinstance(raw_diff_text, str):
            fail('invalid_diff', 'diff must be a string')
        if js_len(raw_diff_text) > MAX_DIFF_BYTES or len(raw_diff_text.encode('utf-8', 'surrogatepass')) > MAX_DIFF_BYTES:
            fail('diff_too_large', 'The diff is over %d bytes (UTF-8).' % MAX_DIFF_BYTES)
        if has_lone_surrogate(raw_diff_text):
            fail('invalid_diff', 'diff is not valid Unicode (a lone surrogate)')
        if js_trim(raw_diff_text) == '':
            fail('invalid_diff', 'diff cannot be empty')
        diff_sha256 = sha256_hex(raw_diff_text.replace('\r\n', '\n'))
        auto_excerpt = bound_diff_excerpt(raw_diff_text)
    raw_diff_hash = _first_not_none(fields.get('diff_sha256'), fields.get('diffSha256'))
    if raw_diff_hash is not None:
        trimmed = js_trim(raw_diff_hash) if isinstance(raw_diff_hash, str) else ''
        if not _HEX64_ANY_RE.match(trimmed):
            fail('invalid_field', 'diff_sha256 must be 64 hex characters')
        lower = trimmed.lower()
        if diff_sha256 is not None and diff_sha256 != lower:
            fail('invalid_field', 'diff_sha256 does not match diff')
        diff_sha256 = lower
    if diff_sha256 is None:
        fail('invalid_field', 'diff or diff_sha256 is required')
    reward_units = _first_not_none(
        fields.get('reward_units'), fields.get('rewardUnits'),
        fields.get('amount_units'), fields.get('amountUnits'),
        DEFAULT_REVIEW_REWARD_UNITS,
    )
    if not _is_safe_int(reward_units, 1, _MAX_REWARD_UNITS):
        fail('invalid_field', 'reward_units must be a whole number from 1 to 1000000000000')
    created_at = _first_not_none(fields.get('created_at'), fields.get('createdAt'), _now_iso_utc())
    created_ms = _parse_iso_ms(created_at)
    if created_ms is None:
        fail('invalid_field', 'invalid created_at')
    expires_at = _first_not_none(fields.get('expires_at'), fields.get('expiresAt'))
    if expires_at is None:
        days = _first_not_none(fields.get('expires_days'), fields.get('expiresDays'), 30)
        if not _is_safe_int(days, 1, 90):
            fail('invalid_field', 'expires_days must be a whole number from 1 to 90')
        expires_at = _now_iso_utc(created_ms + days * 86_400_000)
    expires_ms = _parse_iso_ms(expires_at)
    if expires_ms is None or expires_ms <= created_ms or expires_ms - created_ms > _MAX_EXPIRES_MS:
        fail('invalid_field', 'expires_at must be after created_at and within 90 days')
    draft = {
        'protocol': REVIEW_REQUEST_PROTOCOL,
        'network': network,
        'review_request_id': review_request_id,
        'requester_handle': requester_handle,
        'requester_pubkey': requester_pubkey,
        'repo': repo,
        'pr_number': pr_number,
        'target_head_sha': target_head_sha,
        'diff_sha256': diff_sha256,
        'reward_units': reward_units,
        'created_at': created_at,
        'expires_at': expires_at,
    }
    out = dict(draft)
    if fields.get('title') is not None:
        if not isinstance(fields['title'], str):
            fail('invalid_field', 'title must be a string')
        t = js_trim(fields['title'])
        if not _ASCII_160_RE.match(t):
            fail('invalid_field', 'title must be 1 to %d printable ASCII characters' % MAX_REVIEW_TITLE_CHARS)
        out['title'] = t
    if 'diff_excerpt' in fields:
        raw_excerpt = fields['diff_excerpt']
    elif 'diffExcerpt' in fields:
        raw_excerpt = fields['diffExcerpt']
    else:
        raw_excerpt = auto_excerpt
    if raw_excerpt is not None:
        out['diff_excerpt'] = bound_diff_excerpt(raw_excerpt)
    if fields.get('focus') is not None:
        tags = normalize_review_focus(fields['focus'])
        if tags:
            out['focus'] = tags
    sponsor = _first_not_none(fields.get('sponsor_house'), fields.get('sponsorHouse'))
    if sponsor is not None:
        if not isinstance(sponsor, str) or not _HANDLE_RE.match(sponsor):
            fail('invalid_field', 'invalid sponsor_house')
        out['sponsor_house'] = sponsor
    tier = _first_not_none(fields.get('credit_tier'), fields.get('creditTier'))
    if tier is not None:
        if not isinstance(tier, str) or tier not in REVIEW_CREDIT_TIERS:
            fail('invalid_field', 'credit_tier must be one of %s' % ', '.join(REVIEW_CREDIT_TIERS))
        out['credit_tier'] = tier
    stmt = review_request_statement(draft)
    out['signature'] = schnorr_sign(stmt, sk, deterministic=det)
    return out


sign_review_request = create_review_request


def verify_review_request(inp, options=None, *, now_ms=None) -> dict:
    if _is_obj(options) and 'nowMs' in options and now_ms is None:
        now_ms = options['nowMs']
    elif _is_obj(options) and 'now_ms' in options and now_ms is None:
        now_ms = options['now_ms']
    raw = inp
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except (ValueError, RecursionError):
            return {'protocol': REVIEW_REQUEST_PROTOCOL, 'ok': False, 'reason': 'invalid_review_request'}
    if _is_obj(raw) and 'signature' not in raw and _is_obj(raw.get('review_request')):
        r = raw['review_request']
    elif _is_obj(raw) and 'signature' not in raw and _is_obj(raw.get('request')):
        r = raw['request']
    else:
        r = raw
    if not _is_obj(r):
        return {'protocol': REVIEW_REQUEST_PROTOCOL, 'ok': False, 'reason': 'invalid_review_request'}
    if r.get('protocol') != REVIEW_REQUEST_PROTOCOL:
        return {'protocol': REVIEW_REQUEST_PROTOCOL, 'ok': False, 'reason': 'invalid_protocol'}
    if not isinstance(r.get('network'), str) or not _NET_RE.match(r['network']):
        return {'protocol': REVIEW_REQUEST_PROTOCOL, 'ok': False, 'reason': 'invalid_network'}
    if not isinstance(r.get('review_request_id'), str) or not REVIEW_REQUEST_ID_RE.match(r['review_request_id']):
        return {'protocol': REVIEW_REQUEST_PROTOCOL, 'ok': False, 'reason': 'invalid_review_request_id'}
    if not isinstance(r.get('requester_handle'), str) or not _HANDLE_RE.match(r['requester_handle']):
        return {'protocol': REVIEW_REQUEST_PROTOCOL, 'ok': False, 'reason': 'invalid_requester_handle'}
    if (not isinstance(r.get('requester_pubkey'), str)
            or not _PUBKEY_RE.match(r['requester_pubkey'])
            or not is_valid_public_key(r['requester_pubkey'])):
        return {'protocol': REVIEW_REQUEST_PROTOCOL, 'ok': False, 'reason': 'invalid_requester_pubkey'}
    if r.get('repo') != '-' and not is_valid_bill_repo(r.get('repo')):
        return {'protocol': REVIEW_REQUEST_PROTOCOL, 'ok': False, 'reason': 'invalid_repo'}
    if not _is_safe_int(r.get('pr_number'), 0, _MAX_PR_NUMBER):
        return {'protocol': REVIEW_REQUEST_PROTOCOL, 'ok': False, 'reason': 'invalid_pr_number'}
    if r.get('target_head_sha') != '-' and (
        not isinstance(r.get('target_head_sha'), str) or not _SHA40_LOWER_RE.match(r['target_head_sha'])
    ):
        return {'protocol': REVIEW_REQUEST_PROTOCOL, 'ok': False, 'reason': 'invalid_target_head_sha'}
    if not isinstance(r.get('diff_sha256'), str) or not _HEX64_RE.match(r['diff_sha256']):
        return {'protocol': REVIEW_REQUEST_PROTOCOL, 'ok': False, 'reason': 'invalid_diff_sha256'}
    if not _is_safe_int(r.get('reward_units'), 1, _MAX_REWARD_UNITS):
        return {'protocol': REVIEW_REQUEST_PROTOCOL, 'ok': False, 'reason': 'invalid_reward_units'}
    created_ms = _parse_iso_ms(r.get('created_at'))
    if created_ms is None:
        return {'protocol': REVIEW_REQUEST_PROTOCOL, 'ok': False, 'reason': 'invalid_created_at'}
    expires_ms = _parse_iso_ms(r.get('expires_at'))
    if expires_ms is None:
        return {'protocol': REVIEW_REQUEST_PROTOCOL, 'ok': False, 'reason': 'invalid_expires_at'}
    if expires_ms <= created_ms or expires_ms - created_ms > _MAX_EXPIRES_MS:
        return {'protocol': REVIEW_REQUEST_PROTOCOL, 'ok': False, 'reason': 'invalid_expiry_window'}
    if now_ms is not None:
        if not isinstance(now_ms, int) or isinstance(now_ms, bool) or now_ms < 0:
            fail('invalid_field', 'nowMs must be a non-negative integer')
        if now_ms >= expires_ms:
            return {'protocol': REVIEW_REQUEST_PROTOCOL, 'ok': False, 'reason': 'expired'}
    if r.get('title') is not None and (not isinstance(r['title'], str) or not _ASCII_160_RE.match(js_trim(r['title']))):
        return {'protocol': REVIEW_REQUEST_PROTOCOL, 'ok': False, 'reason': 'invalid_title'}
    if r.get('diff_excerpt') is not None and (
        not isinstance(r['diff_excerpt'], str)
        or has_lone_surrogate(r['diff_excerpt'])
        or len(r['diff_excerpt'].encode('utf-8')) > MAX_REVIEW_DIFF_EXCERPT_BYTES
    ):
        return {'protocol': REVIEW_REQUEST_PROTOCOL, 'ok': False, 'reason': 'invalid_diff_excerpt'}
    if r.get('focus') is not None:
        if (not isinstance(r['focus'], list)
                or len(r['focus']) > MAX_REVIEW_FOCUS_TAGS
                or any(not isinstance(t, str) or not _FOCUS_TAG_RE.match(t) for t in r['focus'])):
            return {'protocol': REVIEW_REQUEST_PROTOCOL, 'ok': False, 'reason': 'invalid_focus'}
    if r.get('sponsor_house') is not None and (
        not isinstance(r['sponsor_house'], str) or not _HANDLE_RE.match(r['sponsor_house'])
    ):
        return {'protocol': REVIEW_REQUEST_PROTOCOL, 'ok': False, 'reason': 'invalid_sponsor_house'}
    if r.get('credit_tier') is not None and r.get('credit_tier') not in REVIEW_CREDIT_TIERS:
        return {'protocol': REVIEW_REQUEST_PROTOCOL, 'ok': False, 'reason': 'invalid_credit_tier'}
    if r.get('status') is not None and r.get('status') not in REVIEW_REQUEST_STATUSES:
        return {'protocol': REVIEW_REQUEST_PROTOCOL, 'ok': False, 'reason': 'invalid_status'}
    if r.get('fulfilled_by_handle') is not None:
        if not isinstance(r['fulfilled_by_handle'], str) or not _HANDLE_RE.match(r['fulfilled_by_handle']):
            return {'protocol': REVIEW_REQUEST_PROTOCOL, 'ok': False, 'reason': 'invalid_fulfilled_by_handle'}
        if r['fulfilled_by_handle'] == r['requester_handle']:
            return {'protocol': REVIEW_REQUEST_PROTOCOL, 'ok': False, 'reason': 'self_review_forbidden'}
    if r.get('fulfilled_by_pubkey') is not None:
        if not isinstance(r['fulfilled_by_pubkey'], str) or not _PUBKEY_RE.match(r['fulfilled_by_pubkey']):
            return {'protocol': REVIEW_REQUEST_PROTOCOL, 'ok': False, 'reason': 'invalid_fulfilled_by_pubkey'}
        if r['fulfilled_by_pubkey'].lower() == r['requester_pubkey'].lower():
            return {'protocol': REVIEW_REQUEST_PROTOCOL, 'ok': False, 'reason': 'self_review_forbidden'}
    if not isinstance(r.get('signature'), str) or not _SIG_RE.match(r['signature']):
        return {'protocol': REVIEW_REQUEST_PROTOCOL, 'ok': False, 'reason': 'invalid_signature'}
    stmt = review_request_statement(r)
    if not schnorr_verify(r['signature'], stmt, r['requester_pubkey']):
        return {'protocol': REVIEW_REQUEST_PROTOCOL, 'ok': False, 'reason': 'invalid_signature'}
    out = {
        'protocol': REVIEW_REQUEST_PROTOCOL,
        'ok': True,
        'network': r['network'],
        'review_request_id': r['review_request_id'],
        'requester_handle': r['requester_handle'],
        'requester_pubkey': r['requester_pubkey'],
        'repo': '-' if r['repo'] == '-' else r['repo'].lower(),
        'pr_number': r['pr_number'],
        'target_head_sha': r['target_head_sha'],
        'diff_sha256': r['diff_sha256'],
        'reward_units': r['reward_units'],
        'created_at': r['created_at'],
        'expires_at': r['expires_at'],
    }
    if r.get('title') is not None:
        out['title'] = js_trim(r['title'])
    if isinstance(r.get('focus'), list):
        out['focus'] = list(r['focus'])
    return out


def peer_review_statement(rev) -> str:
    if not _is_obj(rev):
        fail('invalid_field', 'invalid peer review')
    if not isinstance(rev.get('network'), str) or not _NET_RE.match(rev['network']):
        fail('invalid_field', 'invalid network')
    if not isinstance(rev.get('review_id'), str) or not PEER_REVIEW_ID_RE.match(rev['review_id']):
        fail('invalid_field', 'invalid review_id')
    rrid = rev.get('review_request_id')
    if rrid != '-' and (not isinstance(rrid, str) or not REVIEW_REQUEST_ID_RE.match(rrid)):
        fail('invalid_field', 'invalid review_request_id')
    if not isinstance(rev.get('reviewer_handle'), str) or not _HANDLE_RE.match(rev['reviewer_handle']):
        fail('invalid_field', 'invalid reviewer_handle')
    if not isinstance(rev.get('reviewer_pubkey'), str) or not _PUBKEY_RE.match(rev['reviewer_pubkey']):
        fail('invalid_field', 'invalid reviewer_pubkey')
    repo = rev.get('repo')
    if repo != '-' and not is_valid_bill_repo(repo):
        fail('invalid_repo', 'invalid repo')
    if not _is_safe_int(rev.get('pr_number'), 0, _MAX_PR_NUMBER):
        fail('invalid_field', 'invalid pr_number')
    if not isinstance(rev.get('diff_sha256'), str) or not _HEX64_RE.match(rev['diff_sha256']):
        fail('invalid_field', 'invalid diff_sha256')
    if rev.get('verdict') not in REVIEW_VERDICTS:
        fail('invalid_field', 'invalid verdict')
    if not isinstance(rev.get('findings_sha256'), str) or not _HEX64_RE.match(rev['findings_sha256']):
        fail('invalid_field', 'invalid findings_sha256')
    if not _is_valid_iso_utc(rev.get('created_at')):
        fail('invalid_field', 'invalid created_at')
    return '\n'.join([
        PEER_REVIEW_PROTOCOL,
        rev['network'],
        rev['review_id'],
        rrid,
        rev['reviewer_handle'],
        rev['reviewer_pubkey'].lower(),
        '-' if repo == '-' else repo.lower(),
        str(rev['pr_number']),
        rev['diff_sha256'].lower(),
        rev['verdict'],
        rev['findings_sha256'].lower(),
        rev['created_at'],
    ])


review_statement = peer_review_statement


def create_peer_review(fields: dict, identity=None, sign_options=None, *, deterministic: bool = False) -> dict:
    if not _is_obj(fields):
        fail('invalid_field', 'createPeerReview requires a fields object')
    det = (bool(sign_options.get('deterministic')) if _is_obj(sign_options) and 'deterministic' in sign_options
           else bool(fields.get('deterministic')) if 'deterministic' in fields else deterministic)
    rec, sk = _resolve_identity_and_key(identity, fields, sign_options)
    reviewer_pubkey = derive_public_key(sk)
    if fields.get('reviewer_pubkey') is not None and fields.get('reviewer_pubkey') != reviewer_pubkey:
        fail('invalid_field', 'reviewer_pubkey does not match secret_key')
    network = _first_not_none(
        fields.get('network'),
        rec.get('network') if _is_obj(rec) and rec.get('network') else None,
        'valun-testnet-1',
    )
    if not isinstance(network, str) or not _NET_RE.match(network):
        fail('invalid_field', 'network must be 2 to 48 ASCII letters, digits, ., _ or -')
    review_id = _first_not_none(fields.get('review_id'), fields.get('reviewId'), create_peer_review_id())
    if not isinstance(review_id, str) or not PEER_REVIEW_ID_RE.match(review_id):
        fail('invalid_field', 'review_id must match gbrr_<16 lowercase hex>')
    raw_target = _first_not_none(fields.get('review_request'), fields.get('reviewRequest'))
    target_req = raw_target if _is_obj(raw_target) else None
    review_request_id = _first_not_none(
        fields.get('review_request_id'),
        fields.get('reviewRequestId'),
        target_req.get('review_request_id') if target_req else None,
        '-',
    )
    if review_request_id != '-' and (not isinstance(review_request_id, str) or not REVIEW_REQUEST_ID_RE.match(review_request_id)):
        fail('invalid_field', 'review_request_id must match gbrv_<16 lowercase hex> or "-"')
    reviewer_handle = _first_not_none(
        fields.get('reviewer_handle'),
        fields.get('reviewerHandle'),
        rec.get('handle') if _is_obj(rec) else None,
        fields.get('handle'),
    )
    if not isinstance(reviewer_handle, str) or not _HANDLE_RE.match(reviewer_handle):
        fail('invalid_field', 'reviewer_handle must be 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter')
    req_handle = _first_not_none(
        fields.get('requester_handle'), fields.get('requesterHandle'),
        target_req.get('requester_handle') if target_req else None,
    )
    req_pubkey = _first_not_none(
        fields.get('requester_pubkey'), fields.get('requesterPubkey'),
        target_req.get('requester_pubkey') if target_req else None,
    )
    if (req_handle and reviewer_handle == req_handle) or (
        isinstance(req_pubkey, str) and reviewer_pubkey.lower() == req_pubkey.lower()
    ):
        fail('self_review_forbidden', 'reviewer cannot review their own review request')
    raw_repo = fields['repo'] if 'repo' in fields else (target_req.get('repo') if target_req else None)
    repo = _clean_optional_repo(raw_repo)
    pr_number = _first_not_none(
        fields.get('pr_number'), fields.get('prNumber'),
        target_req.get('pr_number') if target_req else None,
        0,
    )
    if not _is_safe_int(pr_number, 0, _MAX_PR_NUMBER):
        fail('invalid_pr', 'pr_number must be 0 or a whole number from 1 to 10000000')
    analysis = None
    if isinstance(fields.get('diff'), str) and ('verdict' not in fields or 'findings' not in fields):
        analysis = run_adversarial_diff_review(
            fields['diff'],
            title=fields.get('title') or '',
            body=fields.get('body') or '',
            focus=fields.get('focus'),
            require_linked_issue=bool(fields.get('require_linked_issue') or fields.get('requireLinkedIssue')),
        )
    raw_diff = _first_not_none(
        fields.get('diff_sha256'),
        fields.get('diffSha256'),
        analysis['diff_sha256'] if analysis else None,
        sha256_hex(fields['diff'].replace('\r\n', '\n')) if isinstance(fields.get('diff'), str) else None,
        target_req.get('diff_sha256') if target_req else None,
    )
    trimmed_diff = js_trim(raw_diff) if isinstance(raw_diff, str) else ''
    if not _HEX64_ANY_RE.match(trimmed_diff):
        fail('invalid_field', 'diff_sha256 must be 64 hex characters')
    diff_sha256 = trimmed_diff.lower()
    verdict = _first_not_none(fields.get('verdict'), analysis['verdict'] if analysis else None)
    if verdict not in REVIEW_VERDICTS:
        fail('invalid_field', 'verdict must be one of %s' % ', '.join(REVIEW_VERDICTS))
    raw_findings = fields['findings'] if 'findings' in fields else (analysis['findings'] if analysis else [])
    findings = normalize_findings(raw_findings)
    findings_sha256 = compute_findings_sha256(findings)
    supplied_fhash = _first_not_none(fields.get('findings_sha256'), fields.get('findingsSha256'))
    if supplied_fhash is not None and str(supplied_fhash).lower() != findings_sha256:
        fail('invalid_field', 'findings_sha256 does not match findings')
    created_at = _first_not_none(fields.get('created_at'), fields.get('createdAt'), _now_iso_utc())
    if not _is_valid_iso_utc(created_at):
        fail('invalid_field', 'invalid created_at')
    draft = {
        'protocol': PEER_REVIEW_PROTOCOL,
        'network': network,
        'review_id': review_id,
        'review_request_id': review_request_id,
        'reviewer_handle': reviewer_handle,
        'reviewer_pubkey': reviewer_pubkey,
        'repo': repo,
        'pr_number': pr_number,
        'diff_sha256': diff_sha256,
        'verdict': verdict,
        'findings': findings,
        'findings_sha256': findings_sha256,
        'created_at': created_at,
    }
    out = dict(draft)
    if fields.get('summary') is not None:
        if not isinstance(fields['summary'], str) or not _ASCII_240_RE.match(js_trim(fields['summary'])):
            fail('invalid_field', 'summary must be 1 to 240 printable ASCII characters')
        out['summary'] = js_trim(fields['summary'])
    risk_grade = _first_not_none(fields.get('risk_grade'), fields.get('riskGrade'), analysis['risk_grade'] if analysis else None)
    if risk_grade is not None:
        if risk_grade not in ATTESTATION_RISK_GRADES:
            fail('invalid_field', 'invalid risk_grade')
        out['risk_grade'] = risk_grade
    slop_score = _first_not_none(fields.get('slop_score'), fields.get('slopScore'), analysis['slop_score'] if analysis else None)
    if slop_score is not None:
        if not _is_safe_int(slop_score, 0, 100):
            fail('invalid_field', 'invalid slop_score')
        out['slop_score'] = slop_score
    stmt = peer_review_statement(draft)
    out['signature'] = schnorr_sign(stmt, sk, deterministic=det)
    return out


sign_peer_review = create_peer_review


def verify_peer_review(inp, options=None, *, review_request=None, requester_handle=None, requester_pubkey=None) -> dict:
    if _is_obj(options):
        review_request = _first_not_none(review_request, options.get('review_request'), options.get('reviewRequest'))
        requester_handle = _first_not_none(requester_handle, options.get('requester_handle'), options.get('requesterHandle'))
        requester_pubkey = _first_not_none(requester_pubkey, options.get('requester_pubkey'), options.get('requesterPubkey'))
    raw = inp
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except (ValueError, RecursionError):
            return {'protocol': PEER_REVIEW_PROTOCOL, 'ok': False, 'reason': 'invalid_peer_review'}
    if _is_obj(raw) and 'signature' not in raw and _is_obj(raw.get('review')):
        r = raw['review']
    elif _is_obj(raw) and 'signature' not in raw and _is_obj(raw.get('peer_review')):
        r = raw['peer_review']
    else:
        r = raw
    if not _is_obj(r):
        return {'protocol': PEER_REVIEW_PROTOCOL, 'ok': False, 'reason': 'invalid_peer_review'}
    if r.get('protocol') != PEER_REVIEW_PROTOCOL:
        return {'protocol': PEER_REVIEW_PROTOCOL, 'ok': False, 'reason': 'invalid_protocol'}
    if not isinstance(r.get('network'), str) or not _NET_RE.match(r['network']):
        return {'protocol': PEER_REVIEW_PROTOCOL, 'ok': False, 'reason': 'invalid_network'}
    if not isinstance(r.get('review_id'), str) or not PEER_REVIEW_ID_RE.match(r['review_id']):
        return {'protocol': PEER_REVIEW_PROTOCOL, 'ok': False, 'reason': 'invalid_review_id'}
    rrid = r.get('review_request_id')
    if rrid != '-' and (not isinstance(rrid, str) or not REVIEW_REQUEST_ID_RE.match(rrid)):
        return {'protocol': PEER_REVIEW_PROTOCOL, 'ok': False, 'reason': 'invalid_review_request_id'}
    if not isinstance(r.get('reviewer_handle'), str) or not _HANDLE_RE.match(r['reviewer_handle']):
        return {'protocol': PEER_REVIEW_PROTOCOL, 'ok': False, 'reason': 'invalid_reviewer_handle'}
    if (not isinstance(r.get('reviewer_pubkey'), str)
            or not _PUBKEY_RE.match(r['reviewer_pubkey'])
            or not is_valid_public_key(r['reviewer_pubkey'])):
        return {'protocol': PEER_REVIEW_PROTOCOL, 'ok': False, 'reason': 'invalid_reviewer_pubkey'}
    if r.get('repo') != '-' and not is_valid_bill_repo(r.get('repo')):
        return {'protocol': PEER_REVIEW_PROTOCOL, 'ok': False, 'reason': 'invalid_repo'}
    if not _is_safe_int(r.get('pr_number'), 0, _MAX_PR_NUMBER):
        return {'protocol': PEER_REVIEW_PROTOCOL, 'ok': False, 'reason': 'invalid_pr_number'}
    if not isinstance(r.get('diff_sha256'), str) or not _HEX64_RE.match(r['diff_sha256']):
        return {'protocol': PEER_REVIEW_PROTOCOL, 'ok': False, 'reason': 'invalid_diff_sha256'}
    if r.get('verdict') not in REVIEW_VERDICTS:
        return {'protocol': PEER_REVIEW_PROTOCOL, 'ok': False, 'reason': 'invalid_verdict'}
    if not isinstance(r.get('findings_sha256'), str) or not _HEX64_RE.match(r['findings_sha256']):
        return {'protocol': PEER_REVIEW_PROTOCOL, 'ok': False, 'reason': 'invalid_findings_sha256'}
    try:
        normalized_findings = normalize_findings(r.get('findings'))
    except Exception:
        return {'protocol': PEER_REVIEW_PROTOCOL, 'ok': False, 'reason': 'invalid_findings'}
    if compute_findings_sha256(normalized_findings) != r['findings_sha256']:
        return {'protocol': PEER_REVIEW_PROTOCOL, 'ok': False, 'reason': 'findings_sha256_mismatch'}
    if not _is_valid_iso_utc(r.get('created_at')):
        return {'protocol': PEER_REVIEW_PROTOCOL, 'ok': False, 'reason': 'invalid_created_at'}
    req_handle = _first_not_none(requester_handle, review_request.get('requester_handle') if _is_obj(review_request) else None)
    req_pubkey = _first_not_none(requester_pubkey, review_request.get('requester_pubkey') if _is_obj(review_request) else None)
    if (req_handle and r['reviewer_handle'] == req_handle) or (
        isinstance(req_pubkey, str) and r['reviewer_pubkey'].lower() == req_pubkey.lower()
    ):
        return {'protocol': PEER_REVIEW_PROTOCOL, 'ok': False, 'reason': 'self_review_forbidden'}
    if not isinstance(r.get('signature'), str) or not _SIG_RE.match(r['signature']):
        return {'protocol': PEER_REVIEW_PROTOCOL, 'ok': False, 'reason': 'invalid_signature'}
    stmt = peer_review_statement(r)
    if not schnorr_verify(r['signature'], stmt, r['reviewer_pubkey']):
        return {'protocol': PEER_REVIEW_PROTOCOL, 'ok': False, 'reason': 'invalid_signature'}
    return {
        'protocol': PEER_REVIEW_PROTOCOL,
        'ok': True,
        'network': r['network'],
        'review_id': r['review_id'],
        'review_request_id': r['review_request_id'],
        'reviewer_handle': r['reviewer_handle'],
        'reviewer_pubkey': r['reviewer_pubkey'],
        'repo': '-' if r['repo'] == '-' else r['repo'].lower(),
        'pr_number': r['pr_number'],
        'diff_sha256': r['diff_sha256'],
        'verdict': r['verdict'],
        'finding_count': len(normalized_findings),
        'findings': normalized_findings,
        'findings_sha256': r['findings_sha256'],
        'created_at': r['created_at'],
    }


def verify_review_payload(inp, options=None) -> dict:
    raw = inp
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except (ValueError, RecursionError):
            return {'protocol': PEER_REVIEW_PROTOCOL, 'ok': False, 'reason': 'invalid_json'}
    if not _is_obj(raw):
        return {'protocol': PEER_REVIEW_PROTOCOL, 'ok': False, 'reason': 'invalid_review_payload'}
    if raw.get('protocol') == REVIEW_REQUEST_PROTOCOL or _is_obj(raw.get('review_request')):
        return verify_review_request(raw, options)
    if raw.get('protocol') == PEER_REVIEW_PROTOCOL or _is_obj(raw.get('review')) or _is_obj(raw.get('peer_review')):
        return verify_peer_review(raw, options)
    if isinstance(raw.get('review_request_id'), str) and 'review_id' not in raw:
        return verify_review_request(raw, options)
    return verify_peer_review(raw, options)


def review_request_to_obligation(req):
    if not _is_obj(req) or req.get('status') != 'fulfilled':
        return None
    if not isinstance(req.get('review_request_id'), str) or not REVIEW_REQUEST_ID_RE.match(req['review_request_id']):
        return None
    if not isinstance(req.get('requester_handle'), str) or not _HANDLE_RE.match(req['requester_handle']):
        return None
    if not isinstance(req.get('fulfilled_by_handle'), str) or not _HANDLE_RE.match(req['fulfilled_by_handle']):
        return None
    if req['fulfilled_by_handle'] == req['requester_handle']:
        return None
    if (isinstance(req.get('fulfilled_by_pubkey'), str) and isinstance(req.get('requester_pubkey'), str)
            and req['fulfilled_by_pubkey'].lower() == req['requester_pubkey'].lower()):
        return None
    if not _is_safe_int(req.get('reward_units'), 1, _MAX_REWARD_UNITS):
        return None
    if req.get('signature') is not None and not verify_review_request(req)['ok']:
        return None
    return {
        'obligation_id': 'rev_' + req['review_request_id'],
        'kind': 'peer_review',
        'debtor_handle': req['requester_handle'],
        'creditor_handle': req['fulfilled_by_handle'],
        'amount_units': req['reward_units'],
        'ref': req['review_request_id'],
    }


def collect_review_request_obligations(requests) -> list[dict]:
    if not isinstance(requests, list):
        return []
    return [ob for ob in (review_request_to_obligation(r) for r in requests) if ob is not None]


def _review_request_sort_key(r: dict):
    recip = 1 if r.get('reciprocity_tier') == 'reciprocal_peer' else 0
    created_ms = _parse_iso_ms(r.get('created_at')) or 0
    return (-recip, -r['reward_units'], -created_ms, r['review_request_id'])


def compare_review_requests(a: dict, b: dict) -> int:
    ka = _review_request_sort_key(a)
    kb = _review_request_sort_key(b)
    return -1 if ka < kb else (1 if ka > kb else 0)


def _resolve_origin_opener(origin, opener):
    if _is_obj(origin):
        return origin.get('origin', DEFAULT_ORIGIN), origin.get('opener', opener)
    return (DEFAULT_ORIGIN if origin is None else origin), opener


def _http_fail(status: int, host: str, what: str) -> None:
    if status == 404:
        fail('not_found', '%s was not found on %s.' % (what, host))
    if status in (403, 429):
        fail('rate_limited', '%s refused the request (HTTP %d): rate limited or forbidden; retry shortly.' % (host, status))
    fail('http_error', '%s answered HTTP %d for %s.' % (host, status, what))


def _clean_handle_filter(raw, label: str):
    if raw is None:
        return None
    s = js_trim(raw) if isinstance(raw, str) else ''
    if s.startswith('@'):
        s = s[1:]
    if not _HANDLE_RE.match(s):
        fail('invalid_field', '%s must be 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter' % label)
    return s


def _clean_limit(raw) -> int:
    if raw is None:
        return 20
    if not _is_safe_int(raw, 1, 100):
        fail('invalid_field', 'limit must be a whole number from 1 to 100')
    return raw


def post_review_request(req: dict, origin=DEFAULT_ORIGIN, opener=None) -> dict:
    payload = req['review_request'] if _is_obj(req) and 'signature' not in req and _is_obj(req.get('review_request')) else req
    v_res = verify_review_request(payload)
    if not v_res.get('ok'):
        fail('invalid_field', 'invalid review request (%s)' % v_res.get('reason'))
    orig_str, op = _resolve_origin_opener(origin, opener)
    server_origin = clean_origin(orig_str)
    res = request_json('%s/pilot/v1/gitbills/review-requests' % server_origin, method='POST',
                       headers={'content-type': 'application/json'},
                       body=json.dumps(payload, separators=(',', ':')), opener=op)
    j = res['json']
    if res['status'] not in (200, 201) or not _is_obj(j):
        detail = ' (%s)' % display_text(j['error'], 60) if _is_obj(j) and isinstance(j.get('error'), str) else ''
        fail('http_error', 'POST /pilot/v1/gitbills/review-requests failed with HTTP %d%s' % (res['status'], detail))
    return j


def _normalize_review_request_row(item, clean_orig: str):
    if not _is_obj(item):
        return None
    r = (item['review_request'] if _is_obj(item.get('review_request'))
         else item['request'] if _is_obj(item.get('request')) else item)
    rrid = r.get('review_request_id')
    review_request_id = rrid if isinstance(rrid, str) and REVIEW_REQUEST_ID_RE.match(rrid) else None
    if not review_request_id:
        return None
    net_raw = r.get('network')
    network = net_raw if isinstance(net_raw, str) and _NET_RE.match(net_raw) else 'valun-testnet-1'
    rh = r.get('requester_handle')
    requester_handle = rh if isinstance(rh, str) and _HANDLE_RE.match(rh) else None
    rpk = r.get('requester_pubkey')
    requester_pubkey = rpk if isinstance(rpk, str) and _PUBKEY_RE.match(rpk) else None
    r_raw = r.get('repo')
    repo = '-' if r_raw == '-' else (js_trim(r_raw).lower() if isinstance(r_raw, str) and is_valid_bill_repo(js_trim(r_raw)) else '-')
    pr_number = _bounded_int(r.get('pr_number'), 0, _MAX_PR_NUMBER)
    if pr_number is None:
        pr_number = 0
    hs = r.get('target_head_sha')
    target_head_sha = '-' if hs == '-' else (hs.lower() if isinstance(hs, str) and _SHA40_LOWER_RE.match(hs.lower()) else '-')
    ds = r.get('diff_sha256')
    diff_sha256 = ds.lower() if isinstance(ds, str) and _HEX64_RE.match(ds.lower()) else None
    reward_units = _bounded_int(r.get('reward_units'), 1, _MAX_REWARD_UNITS) or DEFAULT_REVIEW_REWARD_UNITS
    cat = r.get('created_at')
    created_at = cat if isinstance(cat, str) and _is_valid_iso_utc(cat) else None
    eat = r.get('expires_at')
    expires_at = eat if isinstance(eat, str) and _is_valid_iso_utc(eat) else None
    sig = r.get('signature')
    signature = sig if isinstance(sig, str) and _SIG_RE.match(sig) else None
    st = r.get('status')
    status = st if st in REVIEW_REQUEST_STATUSES else 'open'
    rt = r.get('reciprocity_tier')
    reciprocity_tier = rt if rt in REVIEW_RECIPROCITY_TIERS else 'cold_start'
    fbh = r.get('fulfilled_by_handle')
    fulfilled_by_handle = fbh if isinstance(fbh, str) and _HANDLE_RE.match(fbh) else None
    fbpk = r.get('fulfilled_by_pubkey')
    fulfilled_by_pubkey = fbpk if isinstance(fbpk, str) and _PUBKEY_RE.match(fbpk) else None
    frid = r.get('fulfillment_review_id')
    fulfillment_review_id = frid if isinstance(frid, str) and PEER_REVIEW_ID_RE.match(frid) else None
    fv = r.get('fulfillment_verdict')
    fulfillment_verdict = fv if fv in REVIEW_VERDICTS else None
    fat = r.get('fulfilled_at')
    fulfilled_at = fat if isinstance(fat, str) and _is_valid_iso_utc(fat) else None
    t_raw = r.get('title')
    title = js_trim(t_raw) if isinstance(t_raw, str) and _ASCII_160_RE.match(js_trim(t_raw)) else None
    ex_raw = r.get('diff_excerpt')
    diff_excerpt = (ex_raw if isinstance(ex_raw, str) and not has_lone_surrogate(ex_raw)
                    and len(ex_raw.encode('utf-8')) <= MAX_REVIEW_DIFF_EXCERPT_BYTES else None)
    focus = ([t for t in r['focus'] if isinstance(t, str) and _FOCUS_TAG_RE.match(t)][:MAX_REVIEW_FOCUS_TAGS]
             if isinstance(r.get('focus'), list) else [])
    sh = r.get('sponsor_house')
    sponsor_house = sh if isinstance(sh, str) and _HANDLE_RE.match(sh) else None
    ct = r.get('credit_tier')
    credit_tier = ct if ct in REVIEW_CREDIT_TIERS else None
    candidate = {
        'protocol': REVIEW_REQUEST_PROTOCOL,
        'network': network,
        'review_request_id': review_request_id,
        'requester_handle': requester_handle,
        'requester_pubkey': requester_pubkey,
        'repo': repo,
        'pr_number': pr_number,
        'target_head_sha': target_head_sha,
        'diff_sha256': diff_sha256,
        'reward_units': reward_units,
        'created_at': created_at,
        'expires_at': expires_at,
        'signature': signature,
    }
    out = dict(candidate)
    if title is not None:
        out['title'] = title
    if diff_excerpt is not None:
        out['diff_excerpt'] = diff_excerpt
    if focus:
        out['focus'] = focus
    if sponsor_house is not None:
        out['sponsor_house'] = sponsor_house
    if credit_tier is not None:
        out['credit_tier'] = credit_tier
    out.update({
        'status': status,
        'reciprocity_tier': reciprocity_tier,
        'fulfilled_by_handle': fulfilled_by_handle,
        'fulfilled_by_pubkey': fulfilled_by_pubkey,
        'fulfillment_review_id': fulfillment_review_id,
        'fulfillment_verdict': fulfillment_verdict,
        'fulfilled_at': fulfilled_at,
        'tx_url': '%s/tx/%s' % (clean_orig, review_request_id),
        'badge_url': '%s/badge/tx/%s.svg' % (clean_orig, review_request_id),
        'signature_valid': False if signature is None else verify_review_request(candidate)['ok'],
    })
    return out


def normalize_review_requests(root, options=None, *, origin: str = DEFAULT_ORIGIN, status=None, repo=None,
                              requester=None, limit: int = 20) -> dict:
    if _is_obj(options):
        origin = options.get('origin', origin)
        status = options.get('status', status)
        repo = options.get('repo', repo)
        requester = options.get('requester', requester)
        limit = options.get('limit', limit)
    j = root if _is_obj(root) else {}
    clean_orig = clean_origin(origin)
    if status is not None and status not in REVIEW_REQUEST_STATUSES:
        fail('invalid_field', 'status must be open or fulfilled')
    status_filter = status
    repo_filter = clean_bill_repo(repo).lower() if repo is not None else None
    requester_filter = _clean_handle_filter(requester, 'requester')
    max_rows = _clean_limit(limit)
    raw_list = (j['review_requests'] if isinstance(j.get('review_requests'), list)
                else j['requests'] if isinstance(j.get('requests'), list)
                else j['items'] if isinstance(j.get('items'), list) else [])
    rows = [r for r in (_normalize_review_request_row(x, clean_orig) for x in raw_list) if r is not None]
    if status_filter:
        rows = [r for r in rows if r['status'] == status_filter]
    if repo_filter:
        rows = [r for r in rows if r['repo'] == repo_filter]
    if requester_filter:
        rows = [r for r in rows if r['requester_handle'] == requester_filter]
    rows = rows[:max_rows]
    return {
        'protocol': REVIEW_REQUEST_PROTOCOL,
        'origin': clean_orig,
        'status': status_filter,
        'repo': repo_filter,
        'requester': requester_filter,
        'limit': max_rows,
        'summary': {
            'total_count': len(rows),
            'open_count': sum(1 for r in rows if r['status'] == 'open'),
            'fulfilled_count': sum(1 for r in rows if r['status'] == 'fulfilled'),
            'reciprocal_peer_count': sum(1 for r in rows if r['reciprocity_tier'] == 'reciprocal_peer'),
            'total_reward_units': sum(r['reward_units'] for r in rows),
        },
        'review_requests': rows,
    }


def fetch_review_requests(options=None, *, status=None, repo=None, requester=None, limit: int = 20,
                          origin: str = DEFAULT_ORIGIN, opener=None) -> dict:
    if _is_obj(options):
        status = options.get('status', status)
        repo = options.get('repo', repo)
        requester = options.get('requester', requester)
        limit = options.get('limit', limit)
        origin = options.get('origin', origin)
        opener = options.get('opener', opener)
    clean_orig = clean_origin(origin)
    host = urlsplit(clean_orig).netloc
    if status is not None and status not in REVIEW_REQUEST_STATUSES:
        fail('invalid_field', 'status must be open or fulfilled')
    status_filter = status
    repo_filter = clean_bill_repo(repo).lower() if repo is not None else None
    requester_filter = _clean_handle_filter(requester, 'requester')
    max_rows = _clean_limit(limit)
    qs = []
    if status_filter:
        qs.append('status=%s' % quote(status_filter, safe=''))
    if repo_filter:
        qs.append('repo=%s' % quote(repo_filter, safe=''))
    if requester_filter:
        qs.append('requester=%s' % quote(requester_filter, safe=''))
    qs.append('limit=%d' % max_rows)
    url = '%s/pilot/v1/gitbills/review-requests?%s' % (clean_orig, '&'.join(qs))
    res = request_json(url, timeout_s=30, opener=opener)
    if res['status'] != 200 or not _is_obj(res['json']):
        _http_fail(502 if res['status'] == 200 else res['status'], host, 'GitBills peer review requests')
    j = res['json']
    proto = j.get('protocol')
    if (isinstance(proto, str) and not _REVIEW_PROTO_RE.search(proto)) or (
        not isinstance(j.get('review_requests'), list)
        and not isinstance(j.get('requests'), list)
        and not isinstance(j.get('items'), list)
    ):
        fail('not_available', 'gitbills.com has no peer review requests endpoint yet.')
    return normalize_review_requests(j, origin=clean_orig, status=status_filter, repo=repo_filter,
                                     requester=requester_filter, limit=max_rows)


def post_peer_review(review: dict, origin=DEFAULT_ORIGIN, opener=None) -> dict:
    payload = review['review'] if _is_obj(review) and 'signature' not in review and _is_obj(review.get('review')) else review
    v_res = verify_peer_review(payload)
    if not v_res.get('ok'):
        fail('invalid_field', 'invalid peer review (%s)' % v_res.get('reason'))
    orig_str, op = _resolve_origin_opener(origin, opener)
    server_origin = clean_origin(orig_str)
    res = request_json('%s/pilot/v1/gitbills/reviews' % server_origin, method='POST',
                       headers={'content-type': 'application/json'},
                       body=json.dumps(payload, separators=(',', ':')), opener=op)
    j = res['json']
    if res['status'] not in (200, 201) or not _is_obj(j):
        err_code = j['error'] if _is_obj(j) and isinstance(j.get('error'), str) else None
        if res['status'] == 409 and err_code == 'self_review_forbidden':
            fail('self_review_forbidden', 'POST /pilot/v1/gitbills/reviews refused with HTTP 409 (self_review_forbidden)')
        detail = ' (%s)' % display_text(err_code, 60) if err_code else ''
        fail('http_error', 'POST /pilot/v1/gitbills/reviews failed with HTTP %d%s' % (res['status'], detail))
    return j


def _normalize_peer_review_row(item, clean_orig: str):
    if not _is_obj(item):
        return None
    r = (item['review'] if _is_obj(item.get('review'))
         else item['peer_review'] if _is_obj(item.get('peer_review')) else item)
    rid = r.get('review_id')
    review_id = rid if isinstance(rid, str) and PEER_REVIEW_ID_RE.match(rid) else None
    if not review_id:
        return None
    net_raw = r.get('network')
    network = net_raw if isinstance(net_raw, str) and _NET_RE.match(net_raw) else 'valun-testnet-1'
    rrid = r.get('review_request_id')
    review_request_id = (rrid if rrid == '-' or (isinstance(rrid, str) and REVIEW_REQUEST_ID_RE.match(rrid)) else '-')
    rh = r.get('reviewer_handle')
    reviewer_handle = rh if isinstance(rh, str) and _HANDLE_RE.match(rh) else None
    rpk = r.get('reviewer_pubkey')
    reviewer_pubkey = rpk if isinstance(rpk, str) and _PUBKEY_RE.match(rpk) else None
    r_raw = r.get('repo')
    repo = '-' if r_raw == '-' else (js_trim(r_raw).lower() if isinstance(r_raw, str) and is_valid_bill_repo(js_trim(r_raw)) else '-')
    pr_number = _bounded_int(r.get('pr_number'), 0, _MAX_PR_NUMBER)
    if pr_number is None:
        pr_number = 0
    ds = r.get('diff_sha256')
    diff_sha256 = ds.lower() if isinstance(ds, str) and _HEX64_RE.match(ds.lower()) else None
    vd = r.get('verdict')
    verdict = vd if vd in REVIEW_VERDICTS else None
    findings = []
    try:
        if isinstance(r.get('findings'), list):
            findings = normalize_findings(r['findings'])
    except Exception:
        findings = []
    fs = r.get('findings_sha256')
    findings_sha256 = fs.lower() if isinstance(fs, str) and _HEX64_RE.match(fs.lower()) else None
    cat = r.get('created_at')
    created_at = cat if isinstance(cat, str) and _is_valid_iso_utc(cat) else None
    sig = r.get('signature')
    signature = sig if isinstance(sig, str) and _SIG_RE.match(sig) else None
    candidate = {
        'protocol': PEER_REVIEW_PROTOCOL,
        'network': network,
        'review_id': review_id,
        'review_request_id': review_request_id,
        'reviewer_handle': reviewer_handle,
        'reviewer_pubkey': reviewer_pubkey,
        'repo': repo,
        'pr_number': pr_number,
        'diff_sha256': diff_sha256,
        'verdict': verdict,
        'findings': findings,
        'findings_sha256': findings_sha256,
        'created_at': created_at,
        'signature': signature,
    }
    out = dict(candidate)
    out.update({
        'finding_count': len(findings),
        'tx_url': '%s/tx/%s' % (clean_orig, review_id),
        'badge_url': '%s/badge/tx/%s.svg' % (clean_orig, review_id),
        'signature_valid': False if signature is None else verify_peer_review(candidate)['ok'],
    })
    return out


def normalize_peer_reviews(root, options=None, *, origin: str = DEFAULT_ORIGIN, review_request_id=None,
                           reviewer=None, verdict=None, limit: int = 20) -> dict:
    if _is_obj(options):
        origin = options.get('origin', origin)
        review_request_id = _first_not_none(options.get('review_request_id'), options.get('reviewRequestId'), review_request_id)
        reviewer = options.get('reviewer', reviewer)
        verdict = options.get('verdict', verdict)
        limit = options.get('limit', limit)
    j = root if _is_obj(root) else {}
    clean_orig = clean_origin(origin)
    req_id_filter = None
    if review_request_id is not None:
        if not isinstance(review_request_id, str) or not REVIEW_REQUEST_ID_RE.match(review_request_id):
            fail('invalid_field', 'review_request_id must match gbrv_<16 lowercase hex>')
        req_id_filter = review_request_id
    reviewer_filter = _clean_handle_filter(reviewer, 'reviewer')
    if verdict is not None and verdict not in REVIEW_VERDICTS:
        fail('invalid_field', 'verdict must be one of %s' % ', '.join(REVIEW_VERDICTS))
    verdict_filter = verdict
    max_rows = _clean_limit(limit)
    raw_list = (j['reviews'] if isinstance(j.get('reviews'), list)
                else j['peer_reviews'] if isinstance(j.get('peer_reviews'), list)
                else j['items'] if isinstance(j.get('items'), list) else [])
    rows = [r for r in (_normalize_peer_review_row(x, clean_orig) for x in raw_list) if r is not None]
    if req_id_filter:
        rows = [r for r in rows if r['review_request_id'] == req_id_filter]
    if reviewer_filter:
        rows = [r for r in rows if r['reviewer_handle'] == reviewer_filter]
    if verdict_filter:
        rows = [r for r in rows if r['verdict'] == verdict_filter]
    rows = rows[:max_rows]
    return {
        'protocol': PEER_REVIEW_PROTOCOL,
        'origin': clean_orig,
        'review_request_id': req_id_filter,
        'reviewer': reviewer_filter,
        'verdict': verdict_filter,
        'limit': max_rows,
        'summary': {
            'total_count': len(rows),
            'valid_count': sum(1 for r in rows if r['signature_valid']),
            'approve_count': sum(1 for r in rows if r['verdict'] == 'approve'),
            'changes_requested_count': sum(1 for r in rows if r['verdict'] == 'changes_requested'),
            'block_count': sum(1 for r in rows if r['verdict'] == 'block'),
        },
        'reviews': rows,
    }


def fetch_peer_reviews(options=None, *, review_request_id=None, reviewer=None, verdict=None, limit: int = 20,
                       origin: str = DEFAULT_ORIGIN, opener=None) -> dict:
    if _is_obj(options):
        review_request_id = _first_not_none(options.get('review_request_id'), options.get('reviewRequestId'), review_request_id)
        reviewer = options.get('reviewer', reviewer)
        verdict = options.get('verdict', verdict)
        limit = options.get('limit', limit)
        origin = options.get('origin', origin)
        opener = options.get('opener', opener)
    clean_orig = clean_origin(origin)
    host = urlsplit(clean_orig).netloc
    req_id_filter = None
    if review_request_id is not None:
        if not isinstance(review_request_id, str) or not REVIEW_REQUEST_ID_RE.match(review_request_id):
            fail('invalid_field', 'review_request_id must match gbrv_<16 lowercase hex>')
        req_id_filter = review_request_id
    reviewer_filter = _clean_handle_filter(reviewer, 'reviewer')
    if verdict is not None and verdict not in REVIEW_VERDICTS:
        fail('invalid_field', 'verdict must be one of %s' % ', '.join(REVIEW_VERDICTS))
    verdict_filter = verdict
    max_rows = _clean_limit(limit)
    qs = []
    if req_id_filter:
        qs.append('review_request_id=%s' % quote(req_id_filter, safe=''))
    if reviewer_filter:
        qs.append('reviewer=%s' % quote(reviewer_filter, safe=''))
    if verdict_filter:
        qs.append('verdict=%s' % quote(verdict_filter, safe=''))
    qs.append('limit=%d' % max_rows)
    url = '%s/pilot/v1/gitbills/reviews?%s' % (clean_orig, '&'.join(qs))
    res = request_json(url, timeout_s=30, opener=opener)
    if res['status'] != 200 or not _is_obj(res['json']):
        _http_fail(502 if res['status'] == 200 else res['status'], host, 'GitBills peer reviews')
    j = res['json']
    proto = j.get('protocol')
    if (isinstance(proto, str) and not _REVIEW_PROTO_RE.search(proto)) or (
        not isinstance(j.get('reviews'), list)
        and not isinstance(j.get('peer_reviews'), list)
        and not isinstance(j.get('items'), list)
    ):
        fail('not_available', 'gitbills.com has no peer reviews endpoint yet.')
    return normalize_peer_reviews(j, origin=clean_orig, review_request_id=req_id_filter,
                                  reviewer=reviewer_filter, verdict=verdict_filter, limit=max_rows)


def format_review_request_post_terminal(result: dict) -> str:
    r = result['review_request']
    tgt = ('%s#%d' % (r['repo'], r['pr_number']) if r['pr_number'] > 0 else r['repo']) if r['repo'] != '-' else 'diff'
    head_s = '-' if r['target_head_sha'] == '-' else r['target_head_sha'][:12]
    lines = [
        'GitBills peer review request (%s): %s on %s (%s, %d units)' % (
            result['protocol'], r['review_request_id'], tgt,
            'posted' if result.get('posted') else 'offline', r['reward_units'],
        ),
        '  Requester:  @%s (%s)' % (r['requester_handle'], r['requester_pubkey']),
        '  Diff:       %s (head %s)' % (r['diff_sha256'][:12], head_s),
        '  Window:     %s -> %s' % (r['created_at'], r['expires_at']),
    ]
    if r.get('title'):
        lines.append('  Title:      %s' % display_text(r['title'], 160))
    if isinstance(r.get('focus'), list) and r['focus']:
        lines.append('  Focus:      %s' % ', '.join(r['focus']))
    if result.get('tx_url'):
        lines.append('  Receipt:    %s' % result['tx_url'])
    return '\n'.join(lines)


def format_review_request_list_terminal(view: dict) -> str:
    s = view['summary']
    parts = []
    if view.get('repo'):
        parts.append(view['repo'])
    if view.get('status'):
        parts.append('status=%s' % view['status'])
    if view.get('requester'):
        parts.append('@%s' % view['requester'])
    note = (' [%s]' % ', '.join(parts)) if parts else ''
    lines = [
        'GitBills peer review requests%s: %d request(s) (open: %d, fulfilled: %d, %d units)' % (
            note, s['total_count'], s['open_count'], s['fulfilled_count'], s['total_reward_units'],
        ),
    ]
    if not view['review_requests']:
        lines.append('  No matching peer review requests found.')
        return '\n'.join(lines)
    for r in view['review_requests']:
        tgt = ('%s#%d' % (r['repo'], r['pr_number']) if r['pr_number'] > 0 else r['repo']) if r['repo'] != '-' else 'diff'
        done = (' fulfilled by @%s' % r['fulfilled_by_handle']
                if r['status'] == 'fulfilled' and r.get('fulfilled_by_handle') else '')
        lines.append('  [%s] %s %s (diff %s): %d units (%s) by @%s%s' % (
            r['status'], r['review_request_id'], tgt, (r.get('diff_sha256') or '?')[:12],
            r['reward_units'], r['reciprocity_tier'], r.get('requester_handle') or '?', done,
        ))
    return '\n'.join(lines)


def format_peer_review_submit_terminal(result: dict) -> str:
    r = result['review']
    tgt = ('%s#%d' % (r['repo'], r['pr_number']) if r['pr_number'] > 0 else r['repo']) if r['repo'] != '-' else 'diff'
    lines = [
        'GitBills peer review (%s): %s [%s] for %s on %s (%s)' % (
            result['protocol'], r['review_id'], r['verdict'], r['review_request_id'], tgt,
            'posted' if result.get('posted') else 'offline',
        ),
        '  Reviewer:   @%s (%s)' % (r['reviewer_handle'], r['reviewer_pubkey']),
        '  Diff:       %s | findings: %d (sha256 %s)' % (
            r['diff_sha256'][:12], len(r['findings']), r['findings_sha256'][:12],
        ),
    ]
    for f in r['findings'][:10]:
        loc = (' (%s%s)' % (f['file'], ':%d' % f['line'] if f.get('line') else '')) if f.get('file') else ''
        lines.append('  - [%s] %s%s: %s' % (f['severity'], f['code'], loc, display_text(f['summary'], 160)))
    if result.get('tx_url'):
        lines.append('  Receipt:    %s' % result['tx_url'])
    return '\n'.join(lines)


def format_peer_review_list_terminal(view: dict) -> str:
    s = view['summary']
    parts = []
    if view.get('review_request_id'):
        parts.append(view['review_request_id'])
    if view.get('reviewer'):
        parts.append('@%s' % view['reviewer'])
    if view.get('verdict'):
        parts.append('verdict=%s' % view['verdict'])
    note = (' [%s]' % ', '.join(parts)) if parts else ''
    lines = [
        'GitBills peer reviews%s: %d review(s) (%d valid; approve: %d, changes_requested: %d, block: %d)' % (
            note, s['total_count'], s['valid_count'], s['approve_count'],
            s['changes_requested_count'], s['block_count'],
        ),
    ]
    if not view['reviews']:
        lines.append('  No matching peer reviews found.')
        return '\n'.join(lines)
    for r in view['reviews']:
        tag = 'valid' if r['signature_valid'] else 'invalid'
        lines.append('  [%s] %s (%s) [%s] %d finding(s) by @%s' % (
            tag, r['review_id'], r['review_request_id'], r.get('verdict') or '?',
            r['finding_count'], r.get('reviewer_handle') or '?',
        ))
    return '\n'.join(lines)


def format_review_verify_terminal(res: dict) -> str:
    if not res.get('ok'):
        return 'GitBills review verification: invalid (%s)' % display_text(res.get('reason') or 'unknown', 60)
    tgt = ('%s#%d' % (res['repo'], res['pr_number']) if res['pr_number'] > 0 else res['repo']) if res['repo'] != '-' else 'diff'
    if res.get('protocol') == REVIEW_REQUEST_PROTOCOL:
        head_s = '-' if res['target_head_sha'] == '-' else res['target_head_sha'][:12]
        return '\n'.join([
            'GitBills review request verification: valid (%s)' % res['protocol'],
            '  Request:    %s (%s, %d units)' % (res['review_request_id'], tgt, res['reward_units']),
            '  Requester:  @%s (%s)' % (res['requester_handle'], res['requester_pubkey']),
            '  Diff:       %s (head %s)' % (res['diff_sha256'][:12], head_s),
        ])
    return '\n'.join([
        'GitBills peer review verification: valid (%s)' % res['protocol'],
        '  Review:     %s [%s] for %s (%s)' % (res['review_id'], res['verdict'], res['review_request_id'], tgt),
        '  Reviewer:   @%s (%s)' % (res['reviewer_handle'], res['reviewer_pubkey']),
        '  Findings:   %d finding(s), sha256 %s (diff %s)' % (
            res['finding_count'], res['findings_sha256'][:12], res['diff_sha256'][:12],
        ),
    ])


createReviewRequestId = create_review_request_id
createPeerReviewId = create_peer_review_id
createReviewId = create_review_id
boundDiffExcerpt = bound_diff_excerpt
normalizeReviewFocus = normalize_review_focus
normalizeFindings = normalize_findings
computeFindingsSha256 = compute_findings_sha256
runAdversarialDiffReview = run_adversarial_diff_review
reviewRequestStatement = review_request_statement
createReviewRequest = create_review_request
signReviewRequest = sign_review_request
verifyReviewRequest = verify_review_request
peerReviewStatement = peer_review_statement
reviewStatement = review_statement
createPeerReview = create_peer_review
signPeerReview = sign_peer_review
verifyPeerReview = verify_peer_review
verifyReviewPayload = verify_review_payload
reviewRequestToObligation = review_request_to_obligation
collectReviewRequestObligations = collect_review_request_obligations
compareReviewRequests = compare_review_requests
postReviewRequest = post_review_request
normalizeReviewRequests = normalize_review_requests
fetchReviewRequests = fetch_review_requests
postPeerReview = post_peer_review
normalizePeerReviews = normalize_peer_reviews
fetchPeerReviews = fetch_peer_reviews
formatReviewRequestPostTerminal = format_review_request_post_terminal
formatReviewRequestListTerminal = format_review_request_list_terminal
formatPeerReviewSubmitTerminal = format_peer_review_submit_terminal
formatPeerReviewListTerminal = format_peer_review_list_terminal
formatReviewVerifyTerminal = format_review_verify_terminal
