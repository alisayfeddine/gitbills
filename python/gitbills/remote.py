"""The online commands (src/remote.js): bounded JSON requests to gitbills.com and the GitHub API, and their views.

Redirects are refused, every request times out, every answer is read up to a byte cap, and nothing from the network
is echoed without being checked or shown as display text.
"""
from __future__ import annotations

import base64
import json
import math
import re
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit

from .preflight import DEFAULT_ORIGIN
from .text import GitBillsError, decode_utf8, display_text, fail, js_num, md_code
from .vouch import clean_login, clean_repo, vouch_command

VERSION = '0.1.0'
DEFAULT_GITHUB_API = 'https://api.github.com'
USER_AGENT = 'gitbills-cli/%s' % VERSION
TIMEOUT_S = 8
_MAX_JSON_BYTES = 2_097_152
_A = re.ASCII
_SHA_RE = re.compile(r'^[0-9a-f]{40}$', _A)
_LOGIN_RE = re.compile(r'^[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}(?:\[bot\])?$', _A)
_API_RE = re.compile(r'^https://[A-Za-z0-9.-]+(?::[0-9]{1,5})?(?:/[A-Za-z0-9._~/-]*)?$'
                     r'|^http://(?:localhost|127\.0\.0\.1|\[::1\])(?::[0-9]{1,5})?(?:/[A-Za-z0-9._~/-]*)?$', _A)


def clean_api_base(value, fallback: str = DEFAULT_GITHUB_API) -> str:
    s = re.sub(r'/+$', '', value.strip()) if isinstance(value, str) else ''
    return s if s and _API_RE.search(s) else fallback


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise GitBillsError('network_error', 'Could not reach %s (redirects are refused).' % urlsplit(req.full_url).netloc)


_OPENER = urllib.request.build_opener(_NoRedirect)


def request_json(url, method='GET', body=None, headers=None, timeout_s=TIMEOUT_S, max_bytes=_MAX_JSON_BYTES, opener=None):
    """One bounded request: {'status', 'json', 'text'}. Raises GitBillsError (timeout, network_error, response_too_large)."""
    host = urlsplit(url).netloc
    h = {'User-Agent': USER_AGENT, 'Accept': 'application/json'}
    for k, v in (headers or {}).items():
        h[k.title() if k.lower() != 'x-github-api-version' else 'X-GitHub-Api-Version'] = v
    data = body.encode('utf-8') if isinstance(body, str) else body
    req = urllib.request.Request(url, data=data, headers=h, method=method)
    try:
        res = (opener or _OPENER).open(req, timeout=timeout_s)
    except urllib.error.HTTPError as e:
        res = e
    except GitBillsError:
        raise
    except TimeoutError:
        fail('timeout', 'No answer from %s within %d s.' % (host, timeout_s))
    except (urllib.error.URLError, OSError) as e:
        if 'timed out' in str(e):
            fail('timeout', 'No answer from %s within %d s.' % (host, timeout_s))
        fail('network_error', 'Could not reach %s (redirects are refused).' % host)
    try:
        raw = res.read(max_bytes + 1)
    except (TimeoutError, OSError):
        fail('timeout', 'The answer from %s could not be read.' % host)
    finally:
        try:
            res.close()
        except Exception:  # pragma: no cover
            pass
    if len(raw) > max_bytes:
        fail('response_too_large', 'The answer is over %d bytes.' % max_bytes)
    text = decode_utf8(raw)
    try:
        parsed = json.loads(text)
    except ValueError:
        parsed = None
    return {'status': getattr(res, 'status', None) or res.getcode(), 'json': parsed, 'text': text}


def _is_obj(v):
    return isinstance(v, dict)


def _expect_shape(j, protocol_re, fields, what):
    proto = j.get('protocol')
    if (isinstance(proto, str) and not re.search(protocol_re, proto)) or not any(k in j for k in fields):
        fail('not_available', 'gitbills.com has no %s yet.' % what)


def _github_headers(token):
    h = {'accept': 'application/vnd.github+json', 'x-github-api-version': '2022-11-28'}
    if token:
        h['authorization'] = 'Bearer %s' % token
    return h


def _http_fail(status, host, what):
    if status == 404:
        fail('not_found', '%s was not found on %s (or it is private).' % (what, host))
    if status in (403, 429):
        fail('rate_limited', '%s refused the request (HTTP %s): rate limited or forbidden; retry shortly.' % (host, status))
    fail('http_error', '%s answered HTTP %s for %s.' % (host, status, what))


def fetch_remote_policy(repo, origin=DEFAULT_ORIGIN, github_api=DEFAULT_GITHUB_API, token=None, opener=None) -> dict:
    """gitbills.com's copy of the repository's AGENTS.md, else the default branch's through the GitHub API."""
    slug = clean_repo(repo)
    url = '%s/api/v1/policy/%s' % (origin, slug)
    try:
        r = request_json(url, max_bytes=524_288, opener=opener)
        j = r['json']
        if r['status'] == 200 and _is_obj(j) and isinstance(j.get('agents_md'), str) and len(j['agents_md']) <= 262_144:
            return {'repo': slug, 'source': url, 'text': j['agents_md']}
    except GitBillsError:
        pass
    api = '%s/repos/%s/contents/AGENTS.md' % (github_api, slug)
    g = request_json(api, headers=_github_headers(token), max_bytes=524_288, opener=opener)
    if g['status'] == 404:
        return {'repo': slug, 'source': 'https://github.com/%s' % slug, 'text': None}
    if g['status'] != 200:
        _http_fail(g['status'], urlsplit(api).netloc, '%s AGENTS.md' % slug)
    j = g['json']
    if not _is_obj(j) or j.get('type') != 'file' or j.get('encoding') != 'base64' or not isinstance(j.get('content'), str):
        fail('invalid_response', '%s AGENTS.md is not a regular file on the default branch.' % slug)
    data = base64.b64decode(re.sub(r'\s+', '', j['content']))
    if len(data) > 262_144:
        fail('response_too_large', '%s AGENTS.md is over 262144 bytes.' % slug)
    return {'repo': slug, 'source': 'https://github.com/%s/blob/HEAD/AGENTS.md' % slug, 'text': decode_utf8(data)}


TRIAGE_BUCKETS = (
    ('ready_for_review', 'Ready for review'),
    ('needs_vouch', 'Needs vouch'),
    ('batch_or_defer', 'Batch / defer'),
    ('attention_required', 'Attention required'),
)
_BUCKET_ALIASES = {
    'ready_for_review': 'ready_for_review', 'attention_required': 'attention_required',
    'newcomers_awaiting_vouch': 'needs_vouch', 'needs_vouch_or_bond': 'needs_vouch', 'needs_vouch': 'needs_vouch',
    'batch_triage_bursts_and_vendors': 'batch_or_defer', 'batch_or_defer': 'batch_or_defer',
}
_CODE_RE = re.compile(r'^[a-z0-9_]{1,64}$', _A)
_SAFE_INT_MAX = 9007199254740991


def _pr_number(v):
    return v if isinstance(v, int) and not isinstance(v, bool) and 0 < v <= _SAFE_INT_MAX else None


def _login_of(v):
    s = v if isinstance(v, str) else v.get('login') if _is_obj(v) and isinstance(v.get('login'), str) else ''
    return s if _LOGIN_RE.search(s) else None


def _code_list(v):
    return [x for x in v if isinstance(x, str) and _CODE_RE.search(x)][:8] if isinstance(v, list) else []


def _sha_of(v):
    return v.lower() if isinstance(v, str) and _SHA_RE.search(v.lower()) else None


def _first(d, *keys):
    for k in keys:
        if d.get(k) is not None:
            return d.get(k)
    return None


def normalize_triage(j, repo, source_url) -> dict:
    """A triage answer as gitbills-triage/1: four buckets of checked rows."""
    j = j if _is_obj(j) else {}
    buckets = {b: [] for b, _ in TRIAGE_BUCKETS}
    by_number = {}
    if _is_obj(j.get('buckets')):
        for bid, lst in j['buckets'].items():
            b = _BUCKET_ALIASES.get(bid)
            if b and isinstance(lst, list):
                for n in lst:
                    if _pr_number(n):
                        by_number[n] = b
    rows = j['prs'] if isinstance(j.get('prs'), list) else []
    seen = set()
    for row in rows[:100]:
        if not _is_obj(row):
            continue
        number = _pr_number(_first(row, 'pr_number', 'number'))
        if number is None or number in seen:
            continue
        bucket = _BUCKET_ALIASES.get(row.get('bucket')) if isinstance(row.get('bucket'), str) else None
        bucket = bucket or by_number.get(number)
        if not bucket:
            continue
        seen.add(number)
        head = _sha_of(row.get('head_sha') if row.get('head_sha') is not None else (row['head'].get('sha') if _is_obj(row.get('head')) else None))
        reasons = []
        for x in _code_list(_first(row, 'bucket_reasons', 'reasons', 'attention_reasons')) + _code_list(row.get('queue_flags')):
            if x not in reasons:
                reasons.append(x)
        buckets[bucket].append({
            'number': number,
            'title': display_text(row['title'] if isinstance(row.get('title'), str) else '', 120),
            'author': _login_of(_first(row, 'author', 'user')),
            'reasons': reasons,
            'head_sha': head,
            'vouch_command': vouch_command(head) if bucket == 'needs_vouch' and head else None,
        })
    for n, b in by_number.items():
        if n not in seen:
            buckets[b].append({'number': n, 'title': '', 'author': None, 'reasons': [], 'head_sha': None, 'vouch_command': None})
    skipped = []
    for s in (j['skipped_too_large'] if isinstance(j.get('skipped_too_large'), list) else []):
        n = _pr_number(_first(s, 'pr_number', 'number') if _is_obj(s) else s)
        if n is not None:
            skipped.append(n)
    summary = j['summary'] if _is_obj(j.get('summary')) else {}
    scanned = _pr_number(summary.get('total_scanned'))
    if scanned is None:
        scanned = sum(len(v) for v in buckets.values())
    return {'protocol': 'gitbills-triage/1', 'repo': repo, 'source_url': source_url, 'scanned': scanned,
            'buckets': buckets, 'skipped_too_large': skipped[:50]}


def fetch_triage(repo, origin=DEFAULT_ORIGIN, limit=12, opener=None) -> dict:
    slug = clean_repo(repo)
    r = request_json('%s/pilot/v1/gate/triage-repo' % origin, method='POST', timeout_s=60, opener=opener,
                     headers={'content-type': 'application/json'}, body=json.dumps({'repo': slug, 'limit': limit}, separators=(',', ':')))
    if r['status'] in (404, 405):
        r = request_json('%s/%s?format=json&limit=%d' % (origin, slug, limit), timeout_s=60, opener=opener)
    if r['status'] != 200 or not _is_obj(r['json']):
        _http_fail(502 if r['status'] == 200 else r['status'], urlsplit(origin).netloc, 'the %s triage' % slug)
    _expect_shape(r['json'], 'triage', ('prs', 'buckets'), 'triage of %s' % slug)
    return normalize_triage(r['json'], slug, '%s/%s' % (origin, slug))


def fetch_pr_head(repo, number, github_api=DEFAULT_GITHUB_API, token=None, opener=None) -> str:
    url = '%s/repos/%s/pulls/%d' % (github_api, clean_repo(repo), number)
    r = request_json(url, headers=_github_headers(token), opener=opener)
    if r['status'] != 200:
        _http_fail(r['status'], urlsplit(url).netloc, '%s#%d' % (repo, number))
    j = r['json']
    sha = _sha_of(j['head'].get('sha') if _is_obj(j) and _is_obj(j.get('head')) else None)
    if not sha:
        fail('invalid_response', '%s#%d came without a head commit.' % (repo, number))
    return sha


def fill_head_shas(triage, github_api=DEFAULT_GITHUB_API, token=None, opener=None, max_rows=10) -> dict:
    """Head commits for the Needs vouch rows that came without one (GitHub's pull request API)."""
    missing = [r for r in triage['buckets']['needs_vouch'] if not r['head_sha']][:max_rows]

    def one(row):
        try:
            row['head_sha'] = fetch_pr_head(triage['repo'], row['number'], github_api, token, opener)
            row['vouch_command'] = vouch_command(row['head_sha'])
        except GitBillsError:
            pass

    if missing:
        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(one, missing))
    return triage


def _gh_pull(repo, n):
    return 'https://github.com/%s/pull/%d' % (repo, n)


def format_triage_terminal(t) -> str:
    lines = ['GitBills triage: %s, %d open pull request(s) scanned' % (t['repo'], t['scanned'])]
    for bid, label in TRIAGE_BUCKETS:
        rows = t['buckets'][bid]
        lines.append('  %s (%d)' % (label, len(rows)))
        for r in rows:
            by = ' by @%s' % r['author'] if r['author'] else ''
            why = ' (%s)' % ', '.join(r['reasons']) if r['reasons'] else ''
            lines.append('    #%d%s%s%s' % (r['number'], ' %s' % r['title'] if r['title'] else '', by, why))
            if bid == 'needs_vouch':
                lines.append('      %s' % r['vouch_command'] if r['vouch_command']
                             else '      gitbills receipt %s#%d (names the head commit to vouch for)' % (t['repo'], r['number']))
    if t['skipped_too_large']:
        lines.append('  Too large to scan: %s' % ', '.join('#%d' % n for n in t['skipped_too_large']))
    lines.append('  Live queue: %s' % t['source_url'])
    return '\n'.join(lines)


def format_triage_markdown(t) -> str:
    out = ['### GitBills triage: %s' % md_code(t['repo']), '', '%d open pull request(s) scanned.' % t['scanned'], '',
           '| Bucket | Pull requests |', '|---|---|']
    for bid, label in TRIAGE_BUCKETS:
        rows = t['buckets'][bid]
        links = ', '.join('[#%d](%s)' % (r['number'], _gh_pull(t['repo'], r['number'])) for r in rows) or '-'
        out.append('| %s (%d) | %s |' % (label, len(rows), links))
    vouch = [r for r in t['buckets']['needs_vouch'] if r['vouch_command']]
    if vouch:
        out += ['', 'Vouch commands (a maintainer comments one after reviewing that exact commit):', '']
        for r in vouch:
            out.append('- [#%d](%s) %s: `%s`' % (r['number'], _gh_pull(t['repo'], r['number']), md_code(r['title'] or '?', 80), r['vouch_command']))
    attention = t['buckets']['attention_required']
    if attention:
        out += ['', 'Attention required:', '']
        for r in attention:
            out.append('- [#%d](%s) %s: %s' % (r['number'], _gh_pull(t['repo'], r['number']), md_code(r['title'] or '?', 80),
                                               ', '.join(md_code(x) for x in r['reasons']) or 'see the receipt'))
    if t['skipped_too_large']:
        out += ['', 'Too large to scan: %s' % ', '.join('[#%d](%s)' % (n, _gh_pull(t['repo'], n)) for n in t['skipped_too_large'])]
    out += ['', '[Live queue on GitBills](%s)' % t['source_url']]
    return '\n'.join(out)


_VERDICT_RE = re.compile(r'^[a-z_]{1,48}$', _A)
_URLISH_RE = re.compile(r'^[A-Za-z0-9:/._~%?=&-]{1,400}$', _A)


def _same_origin(url, origin):
    return isinstance(url, str) and url.startswith(origin + '/') and bool(_URLISH_RE.search(url))


def normalize_receipt(j, repo, number, origin) -> dict:
    """A receipt answer as gitbills-receipt/1: checked fields only, URLs rebuilt from the repository and number."""
    j = j if _is_obj(j) else {}
    sec = j['security'] if _is_obj(j.get('security')) else {}
    l1 = j['layer1'] if _is_obj(j.get('layer1')) else j['slop'] if _is_obj(j.get('slop')) else {}
    standing = j['standing'] if _is_obj(j.get('standing')) else {}
    head = _sha_of(j.get('head_sha'))
    verdict = j['verdict'] if isinstance(j.get('verdict'), str) and _VERDICT_RE.search(j['verdict']) else 'unknown'
    is_open = j.get('state') == 'open' and j.get('merged') is not True
    state = ('merged' if j.get('merged') is True else j['state'] if isinstance(j.get('state'), str)
             and j['state'] in ('open', 'closed') else 'unknown')
    grade = sec.get('risk_grade')
    score = l1.get('score')
    label = standing.get('label') if isinstance(standing.get('label'), str) else j['standing'] if isinstance(j.get('standing'), str) else ''
    png = j.get('og_png_url') if _same_origin(j.get('og_png_url'), origin) else j.get('badge_png_url') if _same_origin(j.get('badge_png_url'), origin) else None
    return {
        'protocol': 'gitbills-receipt/1',
        'repo': repo,
        'pr_number': number,
        'receipt_url': '%s/%s/pull/%d' % (origin, repo, number),
        'pr_url': _gh_pull(repo, number),
        'verdict': verdict,
        'verdict_label': display_text(j['verdict_label'] if isinstance(j.get('verdict_label'), str) else '', 80),
        'reasons': _code_list(j.get('attention_reasons')),
        'state': state,
        'title': display_text(j['title'] if isinstance(j.get('title'), str) else '', 120),
        'author': _login_of(j.get('author')),
        'head_sha': head,
        'risk_grade': grade if isinstance(grade, str) and re.search(r'^[A-F]$', grade, _A) else '?',
        'signal_count': _pr_number(sec.get('signal_count')) or 0,
        'slop_score': score if isinstance(score, int) and not isinstance(score, bool) else None,
        'standing': display_text(label, 60),
        'vouch_command': vouch_command(head) if is_open and head and verdict == 'awaiting_maintainer_vouch' else None,
        'badge_svg_url': '%s/og/pr/%s/%d.svg' % (origin, repo, number),
        'badge_png_url': png,
    }


def fetch_receipt(repo, number, origin=DEFAULT_ORIGIN, opener=None) -> dict:
    slug = clean_repo(repo)
    r = request_json('%s/%s/pull/%d?format=json' % (origin, slug, number), timeout_s=30, opener=opener)
    if r['status'] != 200 or not _is_obj(r['json']):
        _http_fail(502 if r['status'] == 200 else r['status'], urlsplit(origin).netloc, '%s#%d' % (slug, number))
    _expect_shape(r['json'], 'receipt', ('verdict',), 'receipt for %s#%d' % (slug, number))
    return normalize_receipt(r['json'], slug, number, origin)


def _badges(r):
    out = ['[![GitBills receipt](%s)](%s)' % (r['badge_svg_url'], r['receipt_url'])]
    if r['badge_png_url']:
        out.append('[![GitBills receipt](%s)](%s)' % (r['badge_png_url'], r['receipt_url']))
    return out


def format_receipt_terminal(r) -> str:
    slop = '?' if r['slop_score'] is None else r['slop_score']
    lines = [
        'GitBills receipt: %s#%d (%s)%s' % (r['repo'], r['pr_number'], r['state'], ' %s' % r['title'] if r['title'] else ''),
        '  Verdict: %s%s%s' % (r['verdict'], ' (%s)' % r['verdict_label'] if r['verdict_label'] else '',
                               ': %s' % ', '.join(r['reasons']) if r['reasons'] else ''),
        '  Head commit: %s%s' % (r['head_sha'] or 'unknown', ', author @%s' % r['author'] if r['author'] else ''),
        '  Security grade %s (%d signal(s)); slop %s/100%s' % (r['risk_grade'], r['signal_count'], slop,
                                                              '; standing: %s' % r['standing'] if r['standing'] else ''),
    ]
    if r['vouch_command']:
        lines.append('  Vouch (maintainers, after reviewing this commit): %s' % r['vouch_command'])
    lines.append('  Receipt: %s' % r['receipt_url'])
    lines += ['  Badge: %s' % b for b in _badges(r)]
    return '\n'.join(lines)


def format_receipt_markdown(r) -> str:
    at = ' at commit `%s`' % r['head_sha'][:12] if r['head_sha'] else ''
    slop = '?' if r['slop_score'] is None else r['slop_score']
    first = '**GitBills receipt:** [%s#%d](%s) `%s`%s, security grade `%s`, slop %s/100' % (
        r['repo'], r['pr_number'], r['receipt_url'], r['verdict'], at, r['risk_grade'], slop)
    return '\n'.join([first] + _badges(r))


BREAKER = {'threshold_pct': 22, 'min_judged': 25}


def breaker_health(judged, faults) -> dict:
    """The Scout circuit breaker: suspended past 22% faults once 25 or more vouched outcomes are judged."""
    ok = all(isinstance(v, int) and not isinstance(v, bool) for v in (judged, faults))
    if not ok or judged < 0 or faults < 0 or faults > judged:
        return {'status': 'unknown', 'fault_pct': None}
    pct = math.floor(faults / judged * 1000 + 0.5) / 10 if judged else 0
    if isinstance(pct, float) and pct.is_integer():
        pct = int(pct)
    if judged < BREAKER['min_judged']:
        return {'status': 'warming_up', 'fault_pct': pct}
    return {'status': 'tripped' if pct > BREAKER['threshold_pct'] else 'healthy', 'fault_pct': pct}


def _count(v):
    if isinstance(v, list):
        return len(v)
    return v if isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= _SAFE_INT_MAX else None


def normalize_standing(j, login, origin) -> dict:
    j = j if _is_obj(j) else {}
    receipts = j['merge_receipts'] if isinstance(j.get('merge_receipts'), list) else []
    recent = []
    for x in receipts:
        if not _is_obj(x):
            continue
        n = _pr_number(_first(x, 'pr_number', 'number'))
        if not n:
            continue
        try:
            recent.append('%s#%d' % (clean_repo(x['repo'] if isinstance(x.get('repo'), str) else ''), n))
        except GitBillsError:
            continue
    scout = j['scout'] if _is_obj(j.get('scout')) else {}
    cosigned = _count(scout.get('cosigned'))
    merged = _count(scout.get('merged'))
    faults = _count(scout.get('faulted'))
    judged = _count(scout.get('judged'))
    if judged is None and merged is not None and faults is not None:
        judged = merged + faults
    cb = j['circuit_breaker'] if _is_obj(j.get('circuit_breaker')) else {}
    local = breaker_health(judged, faults)
    status = cb['status'] if isinstance(cb.get('status'), str) and re.search(r'^[a-z_]{1,32}$', cb['status'], _A) else local['status']
    total = _count(j.get('merge_receipts'))
    return {
        'protocol': 'gitbills-standing/1',
        'login': login,
        'profile_url': '%s/contributors/%s' % (origin, login),
        'merge_receipts': total or 0,
        'recent_receipts': recent[:5],
        'scout': {'cosigned': cosigned, 'merged': merged, 'faulted': faults, 'judged': judged},
        'circuit_breaker': {'status': status, 'fault_pct': local['fault_pct'], 'threshold_pct': BREAKER['threshold_pct'],
                            'min_judged': BREAKER['min_judged']},
    }


def fetch_standing(login, origin=DEFAULT_ORIGIN, opener=None) -> dict:
    who = clean_login(login)
    r = request_json('%s/contributors/%s?format=json' % (origin, who), timeout_s=30, opener=opener)
    if r['status'] != 200 or not _is_obj(r['json']):
        _http_fail(502 if r['status'] == 200 else r['status'], urlsplit(origin).netloc, '@%s' % who)
    _expect_shape(r['json'], 'standing|contributor', ('merge_receipts', 'scout', 'circuit_breaker'), 'contributor standing for @%s' % who)
    return normalize_standing(r['json'], who, origin)


def format_standing_terminal(s) -> str:
    def n(v):
        return '?' if v is None else str(v)

    cb = s['circuit_breaker']
    pct = 'fault rate unknown' if cb['fault_pct'] is None else '%s%% faults' % js_num(cb['fault_pct'])
    recent = ' (recent: %s)' % ', '.join(s['recent_receipts']) if s['recent_receipts'] else ''
    return '\n'.join([
        'GitBills standing: @%s' % s['login'],
        '  Verified merge receipts: %d%s' % (s['merge_receipts'], recent),
        '  Scout aval record: %s co-signed, %s merged, %s faulted (%s judged)' % (
            n(s['scout']['cosigned']), n(s['scout']['merged']), n(s['scout']['faulted']), n(s['scout']['judged'])),
        '  Circuit breaker: %s (%s; trips above %d%% once %d outcomes are judged)' % (
            cb['status'], pct, cb['threshold_pct'], cb['min_judged']),
        '  Profile: %s' % s['profile_url'],
    ])
