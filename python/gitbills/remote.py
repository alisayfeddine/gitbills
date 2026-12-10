"""The online commands (src/remote.js): bounded JSON requests to gitbills.com and the GitHub API, and their views.

Redirects are refused, every request has one total deadline (a watchdog shuts its connection, since urllib's timeout
only bounds each read), every answer is read up to a byte cap, and nothing from the network is echoed without being
checked or shown as display text.
"""
from __future__ import annotations

import base64
import http.client
import json
import math
import re
import socket
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from urllib.parse import quote, urlsplit

from .preflight import DEFAULT_ORIGIN, clean_origin
from .text import GitBillsError, decode_utf8, display_text, fail, js_num, md_code
from .version import VERSION
from .vouch import clean_login, clean_repo, vouch_command

DEFAULT_GITHUB_API = 'https://api.github.com'
USER_AGENT = 'gitbills-cli/%s' % VERSION
TIMEOUT_S = 8
_MAX_JSON_BYTES = 2_097_152
_A = re.ASCII
_SHA_RE = re.compile(r'^[0-9a-f]{40}\Z', _A)
_LOGIN_RE = re.compile(r'^[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}(?:\[bot\])?\Z', _A)
_API_RE = re.compile(r'^https://[A-Za-z0-9.-]+(?::[0-9]{1,5})?(?:/[A-Za-z0-9._~/-]*)?\Z'
                     r'|^http://(?:localhost|127\.0\.0\.1|\[::1\])(?::[0-9]{1,5})?(?:/[A-Za-z0-9._~/-]*)?\Z', _A)


def clean_api_base(value, fallback: str = DEFAULT_GITHUB_API) -> str:
    s = re.sub(r'/+\Z', '', value.strip()) if isinstance(value, str) else ''
    return s if s and _API_RE.search(s) else fallback


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise GitBillsError('network_error', 'Could not reach %s (redirects are refused).' % urlsplit(req.full_url).netloc)


def _shut(sock):
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


class _Watch:
    """One request's total deadline: when it passes, every connection the request opened is shut."""

    def __init__(self, seconds):
        self.socks, self.fired, self._lock = [], False, threading.Lock()
        self._timer = threading.Timer(seconds, self._fire)
        self._timer.daemon = True
        self._timer.start()

    def add(self, sock):
        with self._lock:
            self.socks.append(sock)
            fired = self.fired
        if fired:
            _shut(sock)

    def _fire(self):
        with self._lock:
            self.fired = True
            socks = list(self.socks)
        for s in socks:
            _shut(s)

    def cancel(self):
        self._timer.cancel()


def _opener(watch):
    """urllib with redirects refused and every socket it connects handed to the watch."""
    class Conn(http.client.HTTPConnection):
        def connect(self):
            super().connect()
            watch.add(self.sock)

    class SecureConn(http.client.HTTPSConnection):
        def connect(self):
            super().connect()
            watch.add(self.sock)

    class Plain(urllib.request.HTTPHandler):
        def http_open(self, req):
            return self.do_open(Conn, req)

    class Secure(urllib.request.HTTPSHandler):
        def https_open(self, req):
            return self.do_open(SecureConn, req, context=self._context)

    return urllib.request.build_opener(_NoRedirect, Plain, Secure)


def request_json(url, method='GET', body=None, headers=None, timeout_s=TIMEOUT_S, max_bytes=_MAX_JSON_BYTES, opener=None):
    """One bounded request: {'status', 'json', 'text'}. Raises GitBillsError (timeout, network_error, response_too_large)."""
    host = urlsplit(url).netloc
    h = {'User-Agent': USER_AGENT, 'Accept': 'application/json'}
    for k, v in (headers or {}).items():
        h[k.title() if k.lower() != 'x-github-api-version' else 'X-GitHub-Api-Version'] = v
    data = body.encode('utf-8') if isinstance(body, str) else body
    req = urllib.request.Request(url, data=data, headers=h, method=method)
    watch = _Watch(timeout_s)
    try:
        try:
            res = (opener or _opener(watch)).open(req, timeout=timeout_s)
        except urllib.error.HTTPError as e:
            res = e
        except GitBillsError:
            raise
        except (urllib.error.URLError, OSError, http.client.HTTPException, ValueError) as e:
            if watch.fired or isinstance(e, TimeoutError) or 'timed out' in str(e):
                fail('timeout', 'No answer from %s within %d s.' % (host, timeout_s))
            fail('network_error', 'Could not reach %s (redirects are refused).' % host)
        try:
            read1 = getattr(res, 'read1', None)
            if read1 is None:
                raw = res.read(max_bytes + 1)
            else:
                chunks, n = [], 0
                while n <= max_bytes:
                    b = read1(min(65_536, max_bytes + 1 - n))
                    if not b:
                        break
                    chunks.append(b)
                    n += len(b)
                raw = b''.join(chunks)
        except (OSError, http.client.HTTPException, ValueError) as e:
            fail('timeout' if watch.fired or isinstance(e, TimeoutError) else 'network_error',
                 'The answer from %s could not be read.' % host)
        finally:
            try:
                res.close()
            except Exception:  # pragma: no cover
                pass
    finally:
        watch.cancel()
    if watch.fired:
        fail('timeout', 'The answer from %s could not be read within %d s.' % (host, timeout_s))
    if len(raw) > max_bytes:
        fail('response_too_large', 'The answer is over %d bytes.' % max_bytes)
    text = decode_utf8(raw)
    try:
        parsed = json.loads(text)
    except (ValueError, RecursionError):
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


AGENTS_POLICY_PROTOCOL = 'gitbills-agents-policy/1'


def _is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


_SERVER_RULES = (
    ('agents', lambda v: isinstance(v, str) and v in ('welcome', 'allowed_with_preflight', 'vouch_required', 'maintainers_only')),
    ('max_open_prs_per_author', lambda v: v is None or (_is_int(v) and 1 <= v <= 20)),
    ('max_diff_lines', lambda v: v is None or (_is_int(v) and 10 <= v <= 10_000)),
    ('require_linked_issue', lambda v: isinstance(v, bool)),
    ('require_disclosure', lambda v: isinstance(v, bool)),
    ('require_tests_for_code', lambda v: isinstance(v, bool)),
    ('commercial_vendor_prs', lambda v: isinstance(v, str) and v in ('allow', 'require_vouch', 'require_bond')),
    ('scout_vouches', lambda v: isinstance(v, str) and v in ('allow', 'disabled')),
)
_SOURCE_RE = re.compile(r'^(?:default|prose_only|inferred_prose|explicit_section)\Z', _A)
_WARN_KEY_RE = re.compile(r'^[A-Za-z0-9_-]{1,64}\Z', _A)
_REASON_RE = re.compile(r'^[a-z_]{1,40}\Z', _A)


def normalize_server_policy(j, url):
    """gitbills.com's gitbills-agents-policy/1 answer, checked field by field; None for anything else."""
    p = j.get('policy') if _is_obj(j) and j.get('protocol') == AGENTS_POLICY_PROTOCOL else None
    if not _is_obj(p) or not _is_obj(p.get('rules')):
        return None
    rules = {k: p['rules'][k] for k, ok in _SERVER_RULES if k in p['rules'] and ok(p['rules'][k])}
    warnings = []
    for w in [w for w in (p['parse_warnings'] if isinstance(p.get('parse_warnings'), list) else []) if _is_obj(w)][:20]:
        line, key, reason = w.get('line'), w.get('key'), w.get('reason')
        warnings.append({'line': line if _is_int(line) and 0 < line <= _SAFE_INT_MAX else None,
                         'key': key if isinstance(key, str) and _WARN_KEY_RE.search(key) else None,
                         'reason': reason if isinstance(reason, str) and _REASON_RE.search(reason) else 'unknown'})
    return {
        'protocol': AGENTS_POLICY_PROTOCOL,
        'url': url,
        'source': p['source'] if isinstance(p.get('source'), str) and _SOURCE_RE.search(p['source']) else 'unknown',
        'rules': rules,
        'inferred_hints': _code_list(p.get('inferred_hints')),
        'parse_warnings': warnings,
    }


def _js_value(v):
    return 'null' if v is None else ('true' if v else 'false') if isinstance(v, bool) else str(v)


def format_server_policy(s) -> str:
    """The server's reading as terminal lines (rules in its own key: value form)."""
    if not s:
        return '  gitbills.com reading (gitbills-agents-policy/1): not available'
    lines = ['  gitbills.com reading (%s): %s' % (s['protocol'], s['source'])]
    rules = ['%s: %s' % (k, _js_value(v)) for k, v in s['rules'].items()]
    if rules:
        lines.append('    %s' % ', '.join(rules))
    if s['inferred_hints']:
        lines.append('    In prose (advice, never enforced): %s' % ', '.join(s['inferred_hints']))
    for w in s['parse_warnings']:
        lines.append('    Ignored%s%s: %s' % ('' if w['line'] is None else ' line %d' % w['line'],
                                            '' if w['key'] is None else ' (%s)' % w['key'], w['reason']))
    return '\n'.join(lines)


def fetch_remote_policy(repo, origin=DEFAULT_ORIGIN, github_api=DEFAULT_GITHUB_API, token=None, opener=None) -> dict:
    """AGENTS.md from the default branch through the GitHub API, with gitbills.com's reading of it when the server has
    one (a 404, a 5xx, a timeout or another shape leaves 'server' None)."""
    slug = clean_repo(repo)
    url = '%s/api/v1/policy/%s' % (origin, slug)
    server = None
    try:
        r = request_json(url, max_bytes=524_288, opener=opener)
        if r['status'] == 200:
            server = normalize_server_policy(r['json'], url)
    except GitBillsError:
        pass
    return dict(_fetch_github_agents_md(slug, github_api, token, opener), server=server)


def _fetch_github_agents_md(slug, github_api, token, opener):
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
_CODE_RE = re.compile(r'^[a-z0-9_]{1,64}\Z', _A)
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


def commit_url(repo, n, sha):
    """Where a maintainer reads the exact commit a vouch command names (the head can move after the triage was made)."""
    return 'https://github.com/%s/pull/%d/commits/%s' % (repo, n, sha)


_VOUCH_HINT = 'Read the commit first; gitbills vouch OWNER/REPO#N SHA --post posts only while that commit is still the head.'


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
            'commit_url': commit_url(repo, number, head) if head else None,
        })
    for n, b in by_number.items():
        if n not in seen:
            buckets[b].append({'number': n, 'title': '', 'author': None, 'reasons': [], 'head_sha': None, 'vouch_command': None,
                               'commit_url': None})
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
    # A scan has buckets of numbers and rows; the repository page's descriptor (buckets as a list of labels) is no scan.
    if not _is_obj(r['json'].get('buckets')) or not isinstance(r['json'].get('prs'), list):
        fail('not_available', 'gitbills.com has no triage of %s yet.' % slug)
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
            row['commit_url'] = commit_url(triage['repo'], row['number'], row['head_sha'])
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
                lines.append('      %s  (commit: %s)' % (r['vouch_command'], r['commit_url']) if r['vouch_command']
                             else '      gitbills receipt %s#%d (names the head commit to vouch for)' % (t['repo'], r['number']))
    if any(r['vouch_command'] for r in t['buckets']['needs_vouch']):
        lines.append('  ' + _VOUCH_HINT)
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
        out += ['', 'Vouch commands (a maintainer comments one after reading that exact commit). ' + _VOUCH_HINT, '']
        for r in vouch:
            out.append('- [#%d](%s) %s: `%s` ([commit](%s))' % (r['number'], _gh_pull(t['repo'], r['number']), md_code(r['title'] or '?', 80),
                                                              r['vouch_command'], r['commit_url']))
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


_VERDICT_RE = re.compile(r'^[a-z_]{1,48}\Z', _A)
_URLISH_RE = re.compile(r'^[A-Za-z0-9:/._~%?=&-]{1,400}\Z', _A)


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
    png = (j.get('og_png_url') if _same_origin(j.get('og_png_url'), origin)
           else j.get('badge_png_url') if _same_origin(j.get('badge_png_url'), origin)
           else j.get('og_image_url') if _same_origin(j.get('og_image_url'), origin) else None)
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
        'risk_grade': grade if isinstance(grade, str) and re.search(r'^[A-F]\Z', grade, _A) else '?',
        'signal_count': _pr_number(sec.get('signal_count')) or 0,
        'slop_score': score if isinstance(score, int) and not isinstance(score, bool) else None,
        'standing': display_text(label, 60),
        'vouch_command': vouch_command(head) if is_open and head and verdict == 'awaiting_maintainer_vouch' else None,
        'commit_url': commit_url(repo, number, head) if head else None,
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
        lines.append('  Vouch (maintainers, after reading %s): %s' % (r['commit_url'], r['vouch_command']))
        lines.append('  Or run gitbills vouch %s#%d %s --post: it posts only while that commit is still the head.' % (
            r['repo'], r['pr_number'], r['head_sha']))
    lines.append('  Receipt: %s' % r['receipt_url'])
    lines += ['  Badge: %s' % b for b in _badges(r)]
    return '\n'.join(lines)


def format_receipt_markdown(r) -> str:
    parts = []
    if r['head_sha']:
        parts.append('commit `%s`' % r['head_sha'][:12])
    parts.append('Security `%s` (%d signal%s)' % (r['risk_grade'], r['signal_count'], '' if r['signal_count'] == 1 else 's'))
    if r['slop_score'] is not None:
        parts.append('Tripwire `%d/100`' % r['slop_score'])
    if r['standing']:
        parts.append('Standing %s' % md_code(r['standing'], 60))
    parts.append('[%s#%d](%s)' % (r['repo'], r['pr_number'], r['receipt_url']))
    return '**GitBills PR Receipt (`%s`):** %s' % (r['verdict'], ' | '.join(parts))


STANDING_PROTOCOL = 'gitbills-standing/1'
# The Scout circuit breaker as gitbills.com runs it: tripped once 3 or more avals are judged (merged or rejected as
# slop) and more than 22% of them were rejected (rejected * 10,000 > judged * 2,200, in integers).
BREAKER = {'threshold_pct': 22, 'min_judged': 3}


def breaker_health(judged, rejected) -> dict:
    """The breaker from the counts: {status: tripped | clear | warming_up | unknown, adverse_pct}."""
    if not (_is_int(judged) and _is_int(rejected)) or judged < 0 or rejected < 0 or rejected > judged:
        return {'status': 'unknown', 'adverse_pct': None}
    pct = math.floor(rejected / judged * 1000 + 0.5) / 10 if judged else 0
    if isinstance(pct, float) and pct.is_integer():
        pct = int(pct)
    if judged < BREAKER['min_judged']:
        return {'status': 'warming_up', 'adverse_pct': pct}
    return {'status': 'tripped' if rejected * 10_000 > judged * BREAKER['threshold_pct'] * 100 else 'clear', 'adverse_pct': pct}


def _count(v):
    return v if _is_int(v) and 0 <= v <= _SAFE_INT_MAX else None


def _rate(v):
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v) and 0 <= v <= 1 else None


_STATUS_RE = re.compile(r'^[a-z_]{1,32}\Z', _A)


def _record_ref(x):
    n = _pr_number(x.get('pr_number'))
    if not n or not isinstance(x.get('repo'), str):
        return None
    try:
        return '%s#%d' % (clean_repo(x['repo']), n)
    except GitBillsError:
        return None


def _first_set(*values):
    return next((v for v in values if v is not None), None)


def normalize_standing(j, login, origin) -> dict:
    """A passport as the CLI's gitbills-standing/1 view: checked counts, and the breaker as gitbills.com and the counts see it."""
    j = j if _is_obj(j) else {}
    st = j['stats'] if _is_obj(j.get('stats')) else {}
    cb = j['circuit_breaker'] if _is_obj(j.get('circuit_breaker')) else {}

    def records(k):
        return [x for x in (j[k] if isinstance(j.get(k), list) else []) if _is_obj(x)]

    merged, rejected = _count(st.get('scouted_merged_prs')), _count(st.get('scouted_rejected_prs'))
    judged = merged + rejected if merged is not None and rejected is not None else None
    local = breaker_health(judged, rejected)
    avals = []
    for a in records('scout_avals'):
        ref, status = _record_ref(a), a.get('status')
        if ref:
            avals.append('%s %s' % (ref, status) if isinstance(status, str) and _STATUS_RE.search(status) else ref)
    tripped = cb.get('tripped')
    return {
        'protocol': STANDING_PROTOCOL,
        'login': login,
        'profile_url': '%s/contributors/%s' % (origin, login),
        'known': j['known'] if isinstance(j.get('known'), bool) else None,
        'merged_prs': _first_set(_count(st.get('merged_prs')), len(records('merge_receipts'))),
        'recent_receipts': [r for r in (_record_ref(x) for x in records('merge_receipts')) if r][:5],
        'scout': {'merged': merged, 'rejected': rejected, 'judged': judged},
        'recent_avals': avals[:5],
        'vouch_line_capacity': _count(j.get('vouch_line_capacity')),
        'circuit_breaker': dict({'server': ('tripped' if tripped else 'clear') if isinstance(tripped, bool) else None,
                                 'local': local['status'],
                                 'adverse_rate': _first_set(_rate(st.get('adverse_rate')), _rate(cb.get('adverse_rate'))),
                                 'adverse_pct': local['adverse_pct']}, **BREAKER),
    }


# The CLI's view: pull requests on GitHub outside the login's own repositories, beside the passport.
STANDING_VIEW = 'gitbills-standing/2'


def standing_tier(merged, closed_unmerged, recent_7d) -> dict:
    """Merge rate (half up, 4 places; None with none resolved), burst warning and tier from the counts (the first tier that
    holds: proven_contributor, high_volume_low_merge, emerging_contributor, newcomer)."""
    resolved = merged + closed_unmerged
    bp = (merged * 20_000 + resolved) // (resolved * 2) if resolved else None  # basis points, rounded half up
    burst = recent_7d >= 15 and (bp is None or bp < 2500)
    tier = ('proven_contributor' if merged >= 5 and bp >= 7000 and not burst
            else 'high_volume_low_merge' if burst or (resolved >= 5 and bp < 2500)
            else 'emerging_contributor' if merged >= 1 else 'newcomer')
    rate = None if bp is None else bp // 10_000 if bp % 10_000 == 0 else bp / 10_000  # 1, not 1.0, as JavaScript prints it
    return {'tier': tier, 'external_merge_rate': rate, 'burst_warning': burst}


def fetch_standing(login, origin=DEFAULT_ORIGIN, opener=None, github_api=DEFAULT_GITHUB_API, token=None, now=None) -> dict:
    """GitHub's public search (`now`, in seconds, ends the 7-day window) and the gitbills.com passport (None when it has
    none), as the gitbills-standing/2 view (src/remote.js fetchStanding)."""
    who = clean_login(login)
    ext = 'author:%s -user:%s' % (who, who)
    since = datetime.fromtimestamp((time.time() if now is None else now) - 604_800, timezone.utc).strftime('%Y-%m-%dT%H:%M:%S')

    def search(q, n=1):
        url = '%s/search/issues?q=%s&per_page=%d%s' % (github_api, quote('is:pr ' + q, safe=''), n, '&sort=created&order=desc' if n > 1 else '')
        r = request_json(url, headers=_github_headers(token), max_bytes=4_194_304, opener=opener)
        if r['status'] == 422:
            fail('not_found', '@%s was not found on GitHub.' % who)
        if r['status'] != 200:
            _http_fail(r['status'], urlsplit(url).netloc, 'the pull request search')
        if not _is_obj(r['json']) or _count(r['json'].get('total_count')) is None:
            fail('invalid_response', 'GitHub search answered without a total_count.')
        return r['json']

    def passport():
        # Only a passport counts: the same path once answered with the repository page's descriptor, which is no standing.
        try:
            r = request_json('%s/contributors/%s?format=json' % (origin, who), timeout_s=30, opener=opener)
        except GitBillsError:
            return None
        j = r['json']
        if r['status'] == 200 and _is_obj(j) and j.get('protocol') == STANDING_PROTOCOL and _is_obj(j.get('stats')):
            return normalize_standing(j, who, origin)
        return None

    with ThreadPoolExecutor(max_workers=4) as pool:
        jobs = [pool.submit(search, 'is:merged ' + ext, 50), pool.submit(search, 'is:closed is:unmerged ' + ext),
                pool.submit(search, '%s created:>=%s+00:00' % (ext, since)), pool.submit(passport)]
        m, c, w, card = [job.result() for job in jobs]  # the first failure in this order, as in Node
    tally = {}
    for it in (m['items'] if isinstance(m.get('items'), list) else [])[:50]:
        u = it.get('repository_url') if _is_obj(it) else None
        try:
            repo = clean_repo(u.split('/repos/')[-1] if isinstance(u, str) else '')
        except GitBillsError:
            continue
        tally[repo] = tally.get(repo, 0) + 1
    t = standing_tier(m['total_count'], c['total_count'], w['total_count'])
    return {
        'protocol': STANDING_VIEW,
        'login': who,
        'profile_url': '%s/contributors/%s' % (origin, who),
        'tier': t['tier'],
        'external_merged': m['total_count'],
        'external_closed_unmerged': c['total_count'],
        'external_merge_rate': t['external_merge_rate'],
        'recent_7d_prs': w['total_count'],
        'burst_warning': t['burst_warning'],
        'top_repos': [{'repo': r, 'merged': n} for r, n in sorted(tally.items(), key=lambda kv: (-kv[1], kv[0]))[:5]],
        'incomplete_results': any(j.get('incomplete_results') is True for j in (m, c, w)),
        'passport': card,
    }


def _counts(s):
    rate = 'no merge rate yet' if s['external_merge_rate'] is None else 'merge rate %s' % s['external_merge_rate']
    return '%d pull request(s) merged and %d closed unmerged outside their own repositories (%s), %d opened in 7 days' % (
        s['external_merged'], s['external_closed_unmerged'], rate, s['recent_7d_prs'])


def format_standing_terminal(s) -> str:
    lines = ['GitBills standing: @%s: %s' % (s['login'], s['tier']), '  GitHub: %s' % _counts(s)]
    if s['top_repos']:
        lines.append('  Merged into: %s' % ', '.join('%s (%d)' % (r['repo'], r['merged']) for r in s['top_repos']))
    if s['burst_warning']:
        lines.append('  Burst warning: 15 or more in 7 days at a merge rate under 0.25')
    p = s['passport']
    if not p:
        lines.append('  gitbills.com passport: not available yet')
    else:
        def n(v):
            return '?' if v is None else str(v)

        def recent(lst):
            return ' (recent: %s)' % ', '.join(lst) if lst else ''

        cb, sc = p['circuit_breaker'], p['scout']
        shown = cb['server'] or ('clear' if cb['local'] == 'warming_up' else cb['local'])
        differs = cb['server'] is not None and cb['local'] != 'unknown' and (cb['server'] == 'tripped') != (cb['local'] == 'tripped')
        pct = ('adverse rate unknown' if cb['adverse_pct'] is None
               else '%s%% of %s judged avals rejected as slop' % (js_num(cb['adverse_pct']), n(sc['judged'])))
        lines += [
            '  gitbills.com passport%s:' % (' (no record yet: every count starts at 0)' if p['known'] is False else ''),
            '  Verified merge receipts: %d%s' % (p['merged_prs'], recent(p['recent_receipts'])),
            '  Scout avals: %s merged, %s rejected as slop%s; vouch line %s' % (n(sc['merged']), n(sc['rejected']), recent(p['recent_avals']),
                                                                             n(p['vouch_line_capacity'])),
            '  Circuit breaker: %s%s%s (%s; trips above %d%% once %d are judged)' % (
                shown, ' (from the counts)' if cb['server'] is None else '', '; the counts here say %s' % cb['local'] if differs else '',
                pct, cb['threshold_pct'], cb['min_judged']),
        ]
    lines.append('  Profile: %s' % s['profile_url'])
    return '\n'.join(lines)


def format_standing_markdown(s) -> str:
    """Two Markdown lines for a pull request description (src/remote.js formatStandingMarkdown)."""
    top = ', '.join('`%s` (%d)' % (r['repo'], r['merged']) for r in s['top_repos'])
    return '**GitBills standing:** `%s` is `%s`%s: %s.\n%sFrom public GitHub data: [Contributor Passport](%s)' % (
        s['login'], s['tier'], ' (**burst warning**)' if s['burst_warning'] else '', _counts(s),
        'Merged into %s. ' % top if top else '', s['profile_url'])


PASSPORT_PROTOCOL = 'gitbills-passport/1'
_SAFE_BADGE_URL_RE = re.compile(r'^https?://[^\s<>()"\']{1,512}$')


def _safe_badge_url(v, fallback: str) -> str:
    return v if isinstance(v, str) and _SAFE_BADGE_URL_RE.match(v) else fallback


def normalize_passport(j, login: str, origin: str = DEFAULT_ORIGIN) -> dict:
    """Normalize gitbills.com's contributor passport JSON (src/remote.js normalizePassport)."""
    j = j if _is_obj(j) else {}
    st = j.get('stats') if _is_obj(j.get('stats')) else {}
    records = lambda k: [x for x in (j.get(k) if isinstance(j.get(k), list) else []) if _is_obj(x)]
    passport_url = '%s/%s' % (origin, login)
    badge_url = _safe_badge_url(j.get('passport_badge_url'), '%s/badge/contributor/%s.svg' % (origin, login))
    badge_md = '[![GitBills Credibility Passport](%s)](%s)' % (badge_url, passport_url)
    gb = j.get('github_binding')
    bound = j['github_bound'] if isinstance(j.get('github_bound'), bool) else bool(
        _is_obj(gb) and isinstance(gb.get('pubkey'), str) and len(gb['pubkey']) > 0
    )
    proofs = _count(j.get('verified_proofs_count'))
    if proofs is None:
        proofs = 0
    merged = _count(st.get('merged_prs'))
    if merged is None:
        merged = len(records('merge_receipts'))
    return {
        'protocol': PASSPORT_PROTOCOL,
        'login': login,
        'passport_url': passport_url,
        'json_url': '%s?format=json' % passport_url,
        'known': j['known'] if isinstance(j.get('known'), bool) else None,
        'github_bound': bound,
        'verified_proofs_count': proofs,
        'merged_prs': merged,
        'passport_badge_url': badge_url,
        'passport_badge_markdown': badge_md,
    }


def fetch_passport(login, origin: str = DEFAULT_ORIGIN, opener=None) -> dict:
    """Fetch a contributor's verified credibility passport from GET ${origin}/${login}?format=json."""
    who = clean_login(login)
    base = clean_origin(origin)
    url = '%s/contributors/%s?format=json' % (base, who)
    r = request_json(url, opener=opener)
    if r['status'] == 404:
        fail('not_found', 'No GitBills passport was found for @%s.' % who)
    if r['status'] != 200:
        _http_fail(r['status'], urllib.parse.urlparse(url).netloc, 'the contributor passport')
    if not _is_obj(r['json']):
        fail('invalid_response', 'gitbills.com answered without a JSON object.')
    return normalize_passport(r['json'], who, base)


def format_passport_terminal(p) -> str:
    """Terminal summary for a contributor credibility passport (src/remote.js formatPassportTerminal)."""
    return '\n'.join([
        'GitBills passport: @%s' % p['login'],
        '  GitHub bound: %s' % ('yes' if p['github_bound'] else 'no'),
        '  Verified proofs: %d' % p['verified_proofs_count'],
        '  Verified merge receipts: %d' % p['merged_prs'],
        '  Passport: %s' % p['passport_url'],
        '  Badge: %s' % p['passport_badge_url'],
    ])


def format_passport_markdown(p) -> str:
    """Ready-to-paste README shield Markdown plus bound/proof summary (src/remote.js formatPassportMarkdown)."""
    return '%s\nGitBills Credibility Passport for `%s`: GitHub bound (%s), %d verified proof(s), %d verified merge receipt(s).' % (
        p['passport_badge_markdown'],
        p['login'],
        'yes' if p['github_bound'] else 'no',
        p['verified_proofs_count'],
        p['merged_prs'],
    )


def remote_options(env) -> dict:
    """The online options from GITBILLS_ORIGIN, GITBILLS_GITHUB_API and GITHUB_TOKEN or GH_TOKEN (src/remote.js)."""
    return {'origin': clean_origin(env.get('GITBILLS_ORIGIN')), 'github_api': clean_api_base(env.get('GITBILLS_GITHUB_API')),
            'token': env.get('GITHUB_TOKEN') or env.get('GH_TOKEN') or None}
