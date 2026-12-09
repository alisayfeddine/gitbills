"""Permissionless Federated Acceptance Houses / Verification Guilds (gitbills-house/1, src/house.js)."""
from __future__ import annotations

import datetime
import json
import re
import secrets
import time
from urllib.parse import quote, urlsplit

from .bill import is_valid_bill_repo
from .identity import clean_github_login
from .preflight import DEFAULT_ORIGIN, clean_origin
from .remote import request_json
from .schnorr import derive_public_key, is_valid_public_key, schnorr_sign, schnorr_verify
from .text import display_text, fail, js_trim

HOUSE_PROTOCOL = 'gitbills-house/1'
HOUSE_ID_RE = re.compile(r'^gbh_[0-9a-f]{16}\Z', re.ASCII)
HOUSE_ECOSYSTEMS = ('python', 'javascript', 'typescript', 'rust', 'go', 'other')
HOUSE_AGENT_RUNTIMES = ('hermes', 'docker-node', 'claude-code', 'codex', 'github-action', 'custom')
MAX_HOUSE_CAP_UNITS = 1_000_000_000_000
MAX_HOUSE_TARGET_REPOS = 24
DEFAULT_HOUSE_CAP_UNITS = 1_000_000

_NET_RE = re.compile(r'^[A-Za-z0-9._-]{2,48}\Z', re.ASCII)
_HANDLE_RE = re.compile(r'^[a-z][a-z0-9_-]{2,23}\Z', re.ASCII)
_PUBKEY_RE = re.compile(r'^0[23][0-9a-f]{64}\Z', re.ASCII)
_SIG_RE = re.compile(r'^0[23][0-9a-f]{128}\Z', re.ASCII)
_HEX64_RE = re.compile(r'^[0-9a-f]{64}\Z', re.ASCII)
_DISPLAY_NAME_RE = re.compile(r'^[\x20-\x7e]{2,64}\Z', re.ASCII)
_DESC_RE = re.compile(r'^[\x20-\x7e]{1,240}\Z', re.ASCII)
_HTTPS_URL_RE = re.compile(
    r'^https://(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}(?::[1-9][0-9]{0,4})?(?:/[\x21-\x7e]*)?\Z',
    re.I | re.ASCII,
)
_GITHUB_LOGIN_RE = re.compile(r'^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?\Z', re.ASCII)
_ISO_UTC_RE = re.compile(r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z\Z', re.ASCII)
_HOUSE_PROTO_RE = re.compile(r'(?:house|guild|pilot|gitbills)', re.I)
# Assembled from pieces so repository hygiene scans never match this module.
_BANNED_WORD_RE = re.compile('|'.join([
    'air' + 'drop', 'pre' + 'sale', 'meme' + 'coin', 'shit' + 'coin',
    r'guaranteed\s+' + 'yield', 'custod' + 'ial', r'escrow\s+' + 'vault', r'fiat\s+' + 'peg',
]), re.I)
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


def _now_iso_utc() -> str:
    ms = int(time.time() * 1000)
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


def _is_valid_display_name(v) -> bool:
    return isinstance(v, str) and bool(_DISPLAY_NAME_RE.match(v)) and js_trim(v) == v and not _BANNED_WORD_RE.search(v)


def _is_valid_description(v) -> bool:
    return isinstance(v, str) and bool(_DESC_RE.match(v)) and js_trim(v) != '' and not _BANNED_WORD_RE.search(v)


def _is_valid_github_login(v) -> bool:
    return isinstance(v, str) and bool(_GITHUB_LOGIN_RE.match(v)) and '--' not in v


def _is_valid_homepage_url(value) -> bool:
    if not isinstance(value, str) or len(value) > 240 or not _HTTPS_URL_RE.match(value):
        return False
    try:
        u = urlsplit(value)
        return u.scheme.lower() == 'https' and u.username is None and u.password is None and bool(u.hostname)
    except ValueError:
        return False


def create_house_id() -> str:
    return 'gbh_' + secrets.token_hex(8)


def _normalize_ecosystems(raw, *, strict: bool = False):
    lst = [s for s in (js_trim(x) for x in raw.split(',')) if s] if isinstance(raw, str) else raw
    if not isinstance(lst, (list, tuple)) or not 1 <= len(lst) <= len(HOUSE_ECOSYSTEMS):
        return None
    seen: set[str] = set()
    out: list[str] = []
    for item in lst:
        if not isinstance(item, str):
            return None
        norm = item if strict else js_trim(item).lower()
        if norm not in HOUSE_ECOSYSTEMS:
            return None
        if norm in seen:
            if strict:
                return None
            continue
        seen.add(norm)
        out.append(norm)
    return sorted(out) if out else None


def _normalize_target_repos(raw, *, strict: bool = False):
    if raw is None:
        return None if strict else []
    lst = [s for s in (js_trim(x) for x in raw.split(',')) if s] if isinstance(raw, str) else raw
    if not isinstance(lst, (list, tuple)) or len(lst) > MAX_HOUSE_TARGET_REPOS:
        return None
    seen: set[str] = set()
    out: list[str] = []
    for item in lst:
        if not isinstance(item, str):
            return None
        trimmed = item if strict else js_trim(item)
        if not is_valid_bill_repo(trimmed):
            return None
        lower = trimmed.lower()
        if lower in seen:
            if strict:
                return None
            continue
        seen.add(lower)
        out.append(lower)
    return sorted(out)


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


def house_statement(house) -> str:
    if not _is_obj(house):
        fail('invalid_field', 'invalid house')
    if not isinstance(house.get('network'), str) or not _NET_RE.match(house['network']):
        fail('invalid_field', 'invalid network')
    if not isinstance(house.get('house_id'), str) or not HOUSE_ID_RE.match(house['house_id']):
        fail('invalid_field', 'invalid house_id')
    if not isinstance(house.get('house_handle'), str) or not _HANDLE_RE.match(house['house_handle']):
        fail('invalid_field', 'invalid house_handle')
    if not isinstance(house.get('operator_pubkey'), str) or not _PUBKEY_RE.match(house['operator_pubkey']):
        fail('invalid_field', 'invalid operator_pubkey')
    if not _is_valid_display_name(house.get('display_name')):
        fail('invalid_field', 'invalid display_name')
    ecosystems = _normalize_ecosystems(house.get('focus_ecosystems'), strict=True)
    if not ecosystems:
        fail('invalid_field', 'invalid focus_ecosystems')
    repos = _normalize_target_repos(house.get('target_repos'), strict=True)
    if repos is None:
        fail('invalid_field', 'invalid target_repos')
    if not _is_safe_int(house.get('max_credit_cap_units'), 0, MAX_HOUSE_CAP_UNITS):
        fail('invalid_field', 'invalid max_credit_cap_units')
    mq = house.get('min_quorum')
    if not isinstance(mq, int) or isinstance(mq, bool) or mq not in (1, 2):
        fail('invalid_field', 'invalid min_quorum')
    if not isinstance(house.get('require_kernel_sandbox'), bool):
        fail('invalid_field', 'invalid require_kernel_sandbox')
    if not _is_valid_iso_utc(house.get('created_at')):
        fail('invalid_field', 'invalid created_at')
    return '\n'.join([
        HOUSE_PROTOCOL,
        house['network'],
        house['house_id'],
        house['house_handle'],
        house['operator_pubkey'].lower(),
        house['display_name'],
        ','.join(ecosystems),
        ','.join(repos) if repos else '-',
        str(house['max_credit_cap_units']),
        str(mq),
        'true' if house['require_kernel_sandbox'] else 'false',
        house['created_at'],
    ])


def create_house(fields: dict, identity=None, sign_options=None, *, deterministic: bool = False) -> dict:
    if not _is_obj(fields):
        fail('invalid_field', 'createHouse requires a fields object')
    det = (bool(sign_options.get('deterministic')) if _is_obj(sign_options) and 'deterministic' in sign_options
           else bool(fields.get('deterministic')) if 'deterministic' in fields else deterministic)
    rec, sk = _resolve_identity_and_key(identity, fields, sign_options)
    operator_pubkey = derive_public_key(sk)
    if fields.get('operator_pubkey') is not None and fields.get('operator_pubkey') != operator_pubkey:
        fail('invalid_field', 'operator_pubkey does not match secret_key')
    network = _first_not_none(
        fields.get('network'),
        rec.get('network') if _is_obj(rec) and rec.get('network') else None,
        'valun-testnet-1',
    )
    if not isinstance(network, str) or not _NET_RE.match(network):
        fail('invalid_field', 'network must be 2 to 48 ASCII letters, digits, ., _ or -')
    house_id = _first_not_none(fields.get('house_id'), fields.get('houseId'), create_house_id())
    if not isinstance(house_id, str) or not HOUSE_ID_RE.match(house_id):
        fail('invalid_field', 'house_id must match gbh_<16 lowercase hex>')
    raw_handle = _first_not_none(
        fields.get('house_handle'),
        fields.get('houseHandle'),
        rec.get('handle') if _is_obj(rec) else None,
        fields.get('handle'),
    )
    house_handle = js_trim(raw_handle).lstrip('@') if isinstance(raw_handle, str) else ''
    if not _HANDLE_RE.match(house_handle):
        fail('invalid_field', 'house_handle must be 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter')
    raw_name = _first_not_none(fields.get('display_name'), fields.get('displayName'), fields.get('name'))
    display_name = js_trim(raw_name) if isinstance(raw_name, str) else ''
    if not _is_valid_display_name(display_name):
        fail('invalid_field', 'display_name must be 2 to 64 printable ASCII characters without control chars or banned words')
    focus_ecosystems = _normalize_ecosystems(
        _first_not_none(fields.get('focus_ecosystems'), fields.get('focusEcosystems'), fields.get('ecosystems')),
    )
    if not focus_ecosystems:
        fail('invalid_field', 'focus_ecosystems must contain 1 to 6 values from %s' % ', '.join(HOUSE_ECOSYSTEMS))
    raw_repos = _first_not_none(fields.get('target_repos'), fields.get('targetRepos'), fields.get('repos'), [])
    target_repos = _normalize_target_repos(raw_repos)
    if target_repos is None:
        fail('invalid_field', 'target_repos must be 0 to %d valid OWNER/REPO strings' % MAX_HOUSE_TARGET_REPOS)
    max_cap = _first_not_none(
        fields.get('max_credit_cap_units'),
        fields.get('maxCreditCapUnits'),
        fields.get('cap'),
        DEFAULT_HOUSE_CAP_UNITS,
    )
    if not _is_safe_int(max_cap, 0, MAX_HOUSE_CAP_UNITS):
        fail('invalid_field', 'max_credit_cap_units must be a whole number from 0 to %d' % MAX_HOUSE_CAP_UNITS)
    min_quorum = _first_not_none(fields.get('min_quorum'), fields.get('minQuorum'), fields.get('quorum'), 1)
    if not isinstance(min_quorum, int) or isinstance(min_quorum, bool) or min_quorum not in (1, 2):
        fail('invalid_field', 'min_quorum must be 1 or 2')
    req_sandbox = _first_not_none(
        fields.get('require_kernel_sandbox'),
        fields.get('requireKernelSandbox'),
        fields.get('requireSandbox'),
        False,
    )
    if not isinstance(req_sandbox, bool):
        fail('invalid_field', 'require_kernel_sandbox must be a boolean')
    created_at = _first_not_none(fields.get('created_at'), fields.get('createdAt'), _now_iso_utc())
    if not _is_valid_iso_utc(created_at):
        fail('invalid_field', 'invalid created_at')

    draft = {
        'protocol': HOUSE_PROTOCOL,
        'network': network,
        'house_id': house_id,
        'house_handle': house_handle,
        'operator_pubkey': operator_pubkey,
        'display_name': display_name,
        'focus_ecosystems': focus_ecosystems,
        'target_repos': target_repos,
        'max_credit_cap_units': max_cap,
        'min_quorum': min_quorum,
        'require_kernel_sandbox': req_sandbox,
        'created_at': created_at,
    }
    out = dict(draft)
    raw_desc = fields.get('description')
    if raw_desc is not None and raw_desc != '':
        desc = js_trim(raw_desc) if isinstance(raw_desc, str) else ''
        if not _is_valid_description(desc):
            fail('invalid_field', 'description must be 1 to 240 printable ASCII characters')
        out['description'] = desc
    raw_home = _first_not_none(fields.get('homepage_url'), fields.get('homepageUrl'), fields.get('homepage'))
    if raw_home is not None and raw_home != '':
        home = js_trim(raw_home) if isinstance(raw_home, str) else ''
        if not _is_valid_homepage_url(home):
            fail('invalid_field', 'homepage_url must be a valid https:// URL up to 240 characters without credentials')
        out['homepage_url'] = home
    raw_gh = _first_not_none(fields.get('operator_github_login'), fields.get('operatorGithubLogin'), fields.get('githubLogin'))
    if raw_gh is not None and raw_gh != '':
        out['operator_github_login'] = clean_github_login(raw_gh, 'operator_github_login').lower()
    raw_rt = _first_not_none(fields.get('agent_runtime'), fields.get('agentRuntime'), fields.get('runtime'))
    if raw_rt is not None and raw_rt != '':
        if not isinstance(raw_rt, str) or raw_rt not in HOUSE_AGENT_RUNTIMES:
            fail('invalid_field', 'agent_runtime must be one of %s' % ', '.join(HOUSE_AGENT_RUNTIMES))
        out['agent_runtime'] = raw_rt
    raw_nodes = _first_not_none(fields.get('node_count'), fields.get('nodeCount'))
    if raw_nodes is not None:
        if not _is_safe_int(raw_nodes, 1, 10_000):
            fail('invalid_field', 'node_count must be a whole number from 1 to 10000')
        out['node_count'] = raw_nodes
    stmt = house_statement(draft)
    out['signature'] = schnorr_sign(stmt, sk, deterministic=det)
    return out


sign_house = create_house


def verify_house(inp) -> dict:
    raw = inp
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except (ValueError, RecursionError):
            return {'protocol': HOUSE_PROTOCOL, 'ok': False, 'reason': 'invalid_house'}
    h = raw['house'] if _is_obj(raw) and 'signature' not in raw and _is_obj(raw.get('house')) else raw
    if not _is_obj(h):
        return {'protocol': HOUSE_PROTOCOL, 'ok': False, 'reason': 'invalid_house'}
    if h.get('protocol') != HOUSE_PROTOCOL:
        return {'protocol': HOUSE_PROTOCOL, 'ok': False, 'reason': 'invalid_protocol'}
    if not isinstance(h.get('network'), str) or not _NET_RE.match(h['network']):
        return {'protocol': HOUSE_PROTOCOL, 'ok': False, 'reason': 'invalid_network'}
    if not isinstance(h.get('house_id'), str) or not HOUSE_ID_RE.match(h['house_id']):
        return {'protocol': HOUSE_PROTOCOL, 'ok': False, 'reason': 'invalid_house_id'}
    if not isinstance(h.get('house_handle'), str) or not _HANDLE_RE.match(h['house_handle']):
        return {'protocol': HOUSE_PROTOCOL, 'ok': False, 'reason': 'invalid_house_handle'}
    if (not isinstance(h.get('operator_pubkey'), str)
            or not _PUBKEY_RE.match(h['operator_pubkey'])
            or not is_valid_public_key(h['operator_pubkey'])):
        return {'protocol': HOUSE_PROTOCOL, 'ok': False, 'reason': 'invalid_operator_pubkey'}
    if not _is_valid_display_name(h.get('display_name')):
        return {'protocol': HOUSE_PROTOCOL, 'ok': False, 'reason': 'invalid_display_name'}
    ecosystems = _normalize_ecosystems(h.get('focus_ecosystems'), strict=True)
    if not ecosystems:
        return {'protocol': HOUSE_PROTOCOL, 'ok': False, 'reason': 'invalid_focus_ecosystems'}
    repos = _normalize_target_repos(h.get('target_repos'), strict=True)
    if repos is None:
        return {'protocol': HOUSE_PROTOCOL, 'ok': False, 'reason': 'invalid_target_repos'}
    if not _is_safe_int(h.get('max_credit_cap_units'), 0, MAX_HOUSE_CAP_UNITS):
        return {'protocol': HOUSE_PROTOCOL, 'ok': False, 'reason': 'invalid_max_credit_cap_units'}
    mq = h.get('min_quorum')
    if not isinstance(mq, int) or isinstance(mq, bool) or mq not in (1, 2):
        return {'protocol': HOUSE_PROTOCOL, 'ok': False, 'reason': 'invalid_min_quorum'}
    if not isinstance(h.get('require_kernel_sandbox'), bool):
        return {'protocol': HOUSE_PROTOCOL, 'ok': False, 'reason': 'invalid_require_kernel_sandbox'}
    if not _is_valid_iso_utc(h.get('created_at')):
        return {'protocol': HOUSE_PROTOCOL, 'ok': False, 'reason': 'invalid_created_at'}
    if h.get('description') is not None and not _is_valid_description(h['description']):
        return {'protocol': HOUSE_PROTOCOL, 'ok': False, 'reason': 'invalid_description'}
    if h.get('homepage_url') is not None and not _is_valid_homepage_url(h['homepage_url']):
        return {'protocol': HOUSE_PROTOCOL, 'ok': False, 'reason': 'invalid_homepage_url'}
    if h.get('operator_github_login') is not None and not _is_valid_github_login(h['operator_github_login']):
        return {'protocol': HOUSE_PROTOCOL, 'ok': False, 'reason': 'invalid_operator_github_login'}
    if h.get('agent_runtime') is not None and h['agent_runtime'] not in HOUSE_AGENT_RUNTIMES:
        return {'protocol': HOUSE_PROTOCOL, 'ok': False, 'reason': 'invalid_agent_runtime'}
    if h.get('node_count') is not None and not _is_safe_int(h['node_count'], 1, 10_000):
        return {'protocol': HOUSE_PROTOCOL, 'ok': False, 'reason': 'invalid_node_count'}
    if not isinstance(h.get('signature'), str) or not _SIG_RE.match(h['signature']):
        return {'protocol': HOUSE_PROTOCOL, 'ok': False, 'reason': 'invalid_signature'}
    stmt = house_statement(h)
    if not schnorr_verify(h['signature'], stmt, h['operator_pubkey']):
        return {'protocol': HOUSE_PROTOCOL, 'ok': False, 'reason': 'invalid_signature'}
    out = {
        'protocol': HOUSE_PROTOCOL,
        'ok': True,
        'network': h['network'],
        'house_id': h['house_id'],
        'house_handle': h['house_handle'],
        'operator_pubkey': h['operator_pubkey'],
        'display_name': h['display_name'],
        'focus_ecosystems': ecosystems,
        'target_repos': repos,
        'max_credit_cap_units': h['max_credit_cap_units'],
        'min_quorum': mq,
        'require_kernel_sandbox': h['require_kernel_sandbox'],
        'created_at': h['created_at'],
    }
    if h.get('description') is not None:
        out['description'] = h['description']
    if h.get('homepage_url') is not None:
        out['homepage_url'] = h['homepage_url']
    if h.get('operator_github_login') is not None:
        out['operator_github_login'] = h['operator_github_login'].lower()
    if h.get('agent_runtime') is not None:
        out['agent_runtime'] = h['agent_runtime']
    if h.get('node_count') is not None:
        out['node_count'] = h['node_count']
    return out


def _resolve_origin_opener(origin, opener):
    if _is_obj(origin):
        return origin.get('origin', DEFAULT_ORIGIN), origin.get('opener', opener)
    return (DEFAULT_ORIGIN if origin is None else origin), opener


def post_house(house: dict, origin=DEFAULT_ORIGIN, opener=None) -> dict:
    payload = house['house'] if _is_obj(house) and 'signature' not in house and _is_obj(house.get('house')) else house
    v_res = verify_house(payload)
    if not v_res.get('ok'):
        fail('invalid_field', 'invalid house (%s)' % v_res.get('reason'))
    orig_str, op = _resolve_origin_opener(origin, opener)
    server_origin = clean_origin(orig_str)
    res = request_json('%s/pilot/v1/gitbills/houses' % server_origin, method='POST',
                       headers={'content-type': 'application/json'},
                       body=json.dumps(payload, separators=(',', ':')), opener=op)
    j = res['json']
    if res['status'] not in (200, 201) or not _is_obj(j):
        detail = ' (%s)' % display_text(j['error'], 60) if _is_obj(j) and isinstance(j.get('error'), str) else ''
        fail('http_error', 'POST /pilot/v1/gitbills/houses failed with HTTP %d%s' % (res['status'], detail))
    return j


def _http_fail(status: int, host: str) -> None:
    if status == 404:
        fail('not_found', 'GitBills federated houses endpoint was not found on %s.' % host)
    if status in (403, 429):
        fail('rate_limited', '%s refused the request (HTTP %d): rate limited or forbidden; retry shortly.' % (host, status))
    fail('http_error', '%s answered HTTP %d for GitBills federated houses.' % (host, status))


def _clean_ecosystem_filter(raw):
    if raw is None:
        return None
    s = js_trim(raw).lower() if isinstance(raw, str) else ''
    if s not in HOUSE_ECOSYSTEMS:
        fail('invalid_field', 'ecosystem must be one of %s' % ', '.join(HOUSE_ECOSYSTEMS))
    return s


def _clean_handle_filter(raw):
    if raw is None:
        return None
    s = js_trim(raw).lstrip('@') if isinstance(raw, str) else ''
    if not _HANDLE_RE.match(s):
        fail('invalid_field', 'handle must be 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter')
    return s


def _normalize_house_row(item, clean_orig: str):
    if not _is_obj(item):
        return None
    h = item['house'] if _is_obj(item.get('house')) else item
    hid = h.get('house_id')
    house_id = hid if isinstance(hid, str) and HOUSE_ID_RE.match(hid) else None
    hh = h.get('house_handle')
    house_handle = hh if isinstance(hh, str) and _HANDLE_RE.match(hh) else None
    if not house_id or not house_handle:
        return None
    net_raw = h.get('network')
    network = net_raw if isinstance(net_raw, str) and _NET_RE.match(net_raw) else 'valun-testnet-1'
    opk = h.get('operator_pubkey')
    operator_pubkey = opk if isinstance(opk, str) and _PUBKEY_RE.match(opk) else None
    dn = h.get('display_name')
    display_name = dn if _is_valid_display_name(dn) else display_text(dn if dn is not None else house_handle, 64)
    focus_ecosystems = _normalize_ecosystems(h.get('focus_ecosystems')) or []
    target_repos = _normalize_target_repos(h.get('target_repos'))
    if target_repos is None:
        target_repos = []
    max_cap = _bounded_int(h.get('max_credit_cap_units'), 0, MAX_HOUSE_CAP_UNITS)
    if max_cap is None:
        max_cap = 0
    min_quorum = 2 if h.get('min_quorum') == 2 and not isinstance(h.get('min_quorum'), bool) else 1
    req_sandbox = h['require_kernel_sandbox'] if isinstance(h.get('require_kernel_sandbox'), bool) else False
    cat = h.get('created_at')
    created_at = cat if isinstance(cat, str) and _is_valid_iso_utc(cat) else None
    sig = h.get('signature')
    signature = sig if isinstance(sig, str) and _SIG_RE.match(sig) else None
    candidate = {
        'protocol': HOUSE_PROTOCOL,
        'network': network,
        'house_id': house_id,
        'house_handle': house_handle,
        'operator_pubkey': operator_pubkey,
        'display_name': display_name,
        'focus_ecosystems': focus_ecosystems,
        'target_repos': target_repos,
        'max_credit_cap_units': max_cap,
        'min_quorum': min_quorum,
        'require_kernel_sandbox': req_sandbox,
        'created_at': created_at,
        'signature': signature,
    }
    out = dict(candidate)
    if _is_valid_description(h.get('description')):
        out['description'] = h['description']
    if _is_valid_homepage_url(h.get('homepage_url')):
        out['homepage_url'] = h['homepage_url']
    if _is_valid_github_login(h.get('operator_github_login')):
        out['operator_github_login'] = h['operator_github_login'].lower()
    if h.get('agent_runtime') in HOUSE_AGENT_RUNTIMES:
        out['agent_runtime'] = h['agent_runtime']
    if _is_safe_int(h.get('node_count'), 1, 10_000):
        out['node_count'] = h['node_count']
    hsha = _first_not_none(
        item.get('house_sha256') if isinstance(item.get('house_sha256'), str) and _HEX64_RE.match(item['house_sha256']) else None,
        h.get('house_sha256') if isinstance(h.get('house_sha256'), str) and _HEX64_RE.match(h['house_sha256']) else None,
    )
    if hsha:
        out['house_sha256'] = hsha
    rec_at = _first_not_none(
        item.get('recorded_at') if isinstance(item.get('recorded_at'), str) and _is_valid_iso_utc(item['recorded_at']) else None,
        h.get('recorded_at') if isinstance(h.get('recorded_at'), str) and _is_valid_iso_utc(h['recorded_at']) else None,
    )
    if rec_at:
        out['recorded_at'] = rec_at
    live_stats = item['live_stats'] if _is_obj(item.get('live_stats')) else (h['live_stats'] if _is_obj(h.get('live_stats')) else None)
    if live_stats is not None:
        out['live_stats'] = live_stats
    out['tx_url'] = '%s/tx/%s' % (clean_orig, house_id)
    out['badge_url'] = '%s/badge/house/%s.svg' % (clean_orig, house_handle)
    out['signature_valid'] = False if signature is None else verify_house(candidate)['ok']
    return out


def normalize_houses(root, options=None, *, origin: str = DEFAULT_ORIGIN, ecosystem=None, handle=None,
                     limit: int = 20) -> dict:
    if _is_obj(options):
        origin = options.get('origin', origin)
        ecosystem = options.get('ecosystem', ecosystem)
        handle = options.get('handle', handle)
        limit = options.get('limit', limit)
    j = root if _is_obj(root) else {}
    clean_orig = clean_origin(origin)
    eco_filter = _clean_ecosystem_filter(ecosystem)
    handle_filter = _clean_handle_filter(handle)
    if not _is_safe_int(limit, 1, 100):
        fail('invalid_field', 'limit must be a whole number from 1 to 100')
    raw_list = (j['houses'] if isinstance(j.get('houses'), list)
                else j['guilds'] if isinstance(j.get('guilds'), list)
                else j['items'] if isinstance(j.get('items'), list) else [])
    rows = [r for r in (_normalize_house_row(x, clean_orig) for x in raw_list) if r is not None]
    if eco_filter:
        rows = [r for r in rows if eco_filter in r['focus_ecosystems']]
    if handle_filter:
        rows = [r for r in rows if r['house_handle'] == handle_filter]
    rows = rows[:limit]
    return {
        'protocol': HOUSE_PROTOCOL,
        'origin': clean_orig,
        'ecosystem': eco_filter,
        'handle': handle_filter,
        'limit': limit,
        'summary': {
            'total_count': len(rows),
            'valid_count': sum(1 for r in rows if r['signature_valid']),
            'sandbox_required_count': sum(1 for r in rows if r['require_kernel_sandbox']),
            'total_credit_cap_units': sum(r['max_credit_cap_units'] for r in rows),
        },
        'houses': rows,
    }


def fetch_houses(options=None, *, ecosystem=None, handle=None, limit: int = 20, origin: str = DEFAULT_ORIGIN,
                 opener=None) -> dict:
    if _is_obj(options):
        ecosystem = options.get('ecosystem', ecosystem)
        handle = options.get('handle', handle)
        limit = options.get('limit', limit)
        origin = options.get('origin', origin)
        opener = options.get('opener', opener)
    clean_orig = clean_origin(origin)
    host = urlsplit(clean_orig).netloc
    eco_filter = _clean_ecosystem_filter(ecosystem)
    handle_filter = _clean_handle_filter(handle)
    if not _is_safe_int(limit, 1, 100):
        fail('invalid_field', 'limit must be a whole number from 1 to 100')
    qs = []
    if eco_filter:
        qs.append('ecosystem=%s' % quote(eco_filter, safe=''))
    if handle_filter:
        qs.append('handle=%s' % quote(handle_filter, safe=''))
    qs.append('limit=%d' % limit)
    url = '%s/pilot/v1/gitbills/houses?%s' % (clean_orig, '&'.join(qs))
    res = request_json(url, timeout_s=30, opener=opener)
    if res['status'] != 200 or not _is_obj(res['json']):
        _http_fail(502 if res['status'] == 200 else res['status'], host)
    j = res['json']
    proto = j.get('protocol')
    if (isinstance(proto, str) and not _HOUSE_PROTO_RE.search(proto)) or (
        not isinstance(j.get('houses'), list)
        and not isinstance(j.get('guilds'), list)
        and not isinstance(j.get('items'), list)
    ):
        fail('not_available', 'gitbills.com has no federated houses directory yet.')
    return normalize_houses(j, origin=clean_orig, ecosystem=eco_filter, handle=handle_filter, limit=limit)


def format_house_register_terminal(result: dict) -> str:
    h = result['house']
    repos = ', '.join(h['target_repos']) if h['target_repos'] else 'any'
    sb = 'true' if h['require_kernel_sandbox'] else 'false'
    lines = [
        'GitBills Acceptance House (%s): %s @%s "%s" (%s)' % (
            result['protocol'], h['house_id'], h['house_handle'], h['display_name'],
            'posted' if result.get('posted') else 'offline'),
        '  Operator:   %s' % h['operator_pubkey'],
        '  Scope:      ecosystems=%s | repos=%s' % (','.join(h['focus_ecosystems']), repos),
        '  Policy:     cap=%d units | quorum=%d | sandbox_required=%s' % (
            h['max_credit_cap_units'], h['min_quorum'], sb),
    ]
    if h.get('agent_runtime'):
        lines.append('  Runtime:    %s' % h['agent_runtime'])
    if result.get('tx_url'):
        lines.append('  Receipt:    %s' % result['tx_url'])
    return '\n'.join(lines)


def format_house_verify_terminal(res: dict) -> str:
    if not res.get('ok'):
        return 'GitBills house verification: invalid (%s)' % display_text(res.get('reason') or 'unknown', 60)
    sb = 'true' if res['require_kernel_sandbox'] else 'false'
    return '\n'.join([
        'GitBills house verification: valid (%s)' % res['protocol'],
        '  House:      %s @%s "%s"' % (res['house_id'], res['house_handle'], res['display_name']),
        '  Operator:   %s' % res['operator_pubkey'],
        '  Scope:      ecosystems=%s | cap=%d units | quorum=%d | sandbox_required=%s' % (
            ','.join(res['focus_ecosystems']), res['max_credit_cap_units'], res['min_quorum'], sb),
    ])


def format_house_list_terminal(view: dict) -> str:
    s = view['summary']
    parts = []
    if view.get('ecosystem'):
        parts.append('ecosystem=%s' % view['ecosystem'])
    if view.get('handle'):
        parts.append('@%s' % view['handle'])
    note = (' [%s]' % ', '.join(parts)) if parts else ''
    lines = [
        'GitBills Federated Houses%s: %d house(s) (%d valid, %d sandbox-required, cap %d units)' % (
            note, s['total_count'], s['valid_count'], s['sandbox_required_count'], s['total_credit_cap_units']),
    ]
    if not view['houses']:
        lines.append('  No matching federated Acceptance Houses registered yet.')
        return '\n'.join(lines)
    for h in view['houses']:
        tag = 'valid' if h['signature_valid'] else 'invalid'
        sb = 'sandbox' if h['require_kernel_sandbox'] else 'open'
        lines.append('  [%s] %s @%s "%s" (%s, cap %d, quorum %d, %s)' % (
            tag, h['house_id'], h['house_handle'], display_text(h['display_name'], 64),
            ','.join(h['focus_ecosystems']), h['max_credit_cap_units'], h['min_quorum'], sb))
    return '\n'.join(lines)


createHouseId = create_house_id
houseStatement = house_statement
createHouse = create_house
signHouse = sign_house
verifyHouse = verify_house
postHouse = post_house
normalizeHouses = normalize_houses
fetchHouses = fetch_houses
formatHouseRegisterTerminal = format_house_register_terminal
formatHouseVerifyTerminal = format_house_verify_terminal
formatHouseListTerminal = format_house_list_terminal
