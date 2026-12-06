"""Shared vector helpers (test/helpers.js mirrors them line for line)."""
from __future__ import annotations

import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'python'))

from gitbills import evaluate_preflight, format_preflight_terminal  # noqa: E402

VECTORS = json.loads((ROOT / 'test' / 'vectors' / 'preflight.json').read_text(encoding='utf-8'))['vectors']
GOLDEN = json.loads((ROOT / 'test' / 'vectors' / 'golden.json').read_text(encoding='utf-8'))


def _fragment(x):
    """A fragment is a string, or {"repeat": s, "times": n} for s n times (long lines)."""
    return x if isinstance(x, str) else x['repeat'] * x['times']


def _join(x):
    return ''.join(_fragment(f) for f in x) if isinstance(x, list) else x


def build_diff(v) -> str:
    if 'raw' in v:
        return '\n'.join(_join(x) for x in v['raw']) + '\n' if v['raw'] else ''
    out = []
    for f in v['files']:
        added = [_join(x) for x in f.get('added', [])]
        removed = [_join(x) for x in f.get('removed', [])]
        context = [_join(x) for x in f.get('context', [])]
        is_new = f.get('new', not removed and not context)
        out.append('diff --git a/%s b/%s' % (f['path'], f['path']))
        if is_new:
            out.append('new file mode %s' % f.get('mode', '100644'))
        elif f.get('mode'):
            out.append('index 1111111..2222222 %s' % f['mode'])
        out += ['--- /dev/null' if is_new else '--- a/%s' % f['path'], '+++ b/%s' % f['path']]
        old_count, new_count = len(context) + len(removed), len(context) + len(added)
        out.append('@@ -%d,%d +%d,%d @@' % (0 if is_new else 1, old_count, 1 if new_count else 0, new_count))
        out += [' ' + c for c in context] + ['-' + r for r in removed] + ['+' + a for a in added]
    return '\n'.join(out) + '\n'


def run_vector(v):
    report = evaluate_preflight(build_diff(v), title=v.get('title', ''), body=v.get('body', ''), policy=v.get('policy'),
                                repo=v.get('repo'), pr_number=v.get('pr'), known_ai_config_roots=v.get('roots', []),
                                allow_empty=True)
    terminal = format_preflight_terminal(dict(report, elapsed_ms=0))
    del report['elapsed_ms']
    return report, terminal


def signal_matches(s, pattern) -> bool:
    parts = pattern.split(':')
    if s['source'] != parts[0]:
        return False
    if len(parts) == 1:
        return True
    rule_detail = parts[1].split('/')
    if s['rule'] != rule_detail[0] or (len(rule_detail) > 1 and s['detail'] != rule_detail[1]):
        return False
    return len(parts) < 3 or s['severity'] == parts[2]


def check_expect(v, report):
    e = v.get('expect', {})
    problems = []
    if e.get('verdict') and report['verdict'] != e['verdict']:
        problems.append('verdict %s, expected %s' % (report['verdict'], e['verdict']))
    for p in e.get('has', []):
        if not any(signal_matches(s, p) for s in report['signals']):
            problems.append('missing ' + p)
    for p in e.get('lacks', []):
        hit = next((s for s in report['signals'] if signal_matches(s, p)), None)
        if hit:
            problems.append('unexpected %s:%s/%s:%s' % (hit['source'], hit['rule'], hit['detail'], hit['severity']))
    if e.get('receipt_url') and report['receipt_url'] != e['receipt_url']:
        problems.append('receipt_url %s' % report['receipt_url'])
    return problems
