"""SARIF 2.1.0 formatter for gitbills preflight reports (src/sarif.js)."""
from __future__ import annotations

from .text import ascii_json, display_text
from .version import VERSION

SARIF_SCHEMA = 'https://json.schemastore.org/sarif-2.1.0.json'
SARIF_VERSION = '2.1.0'


def severity_to_sarif_level(severity: str) -> str:
    if severity in ('critical', 'high'):
        return 'error'
    if severity == 'medium':
        return 'warning'
    return 'note'


def _signal_message(s: dict) -> str:
    rule = s.get('rule') or ''
    raw_detail = s.get('detail')
    if not raw_detail or raw_detail == rule:
        detail = ''
    elif s.get('source') == 'policy':
        detail = ' (%s)' % display_text(raw_detail, 120)
    else:
        detail = '/%s' % display_text(raw_detail, 60)
    rem = ': %s' % display_text(s['remediation'], 300) if s.get('remediation') else ''
    return '%s%s%s' % (display_text(rule, 60), detail, rem)


def format_preflight_sarif(report: dict) -> dict:
    signals = report.get('signals') if isinstance(report, dict) else []
    if not isinstance(signals, list):
        signals = []
    rules = []
    seen = set()
    results = []

    for s in signals:
        rule_id = '%s/%s' % (s.get('source', ''), s.get('rule', ''))
        level = severity_to_sarif_level(s.get('severity', 'info'))
        if rule_id not in seen:
            seen.add(rule_id)
            rules.append({
                'id': rule_id,
                'name': str(s.get('rule') or ''),
                'shortDescription': {'text': display_text(s.get('remediation') or s.get('rule') or '', 300)},
                'defaultConfiguration': {'level': level},
                'properties': {'source': str(s.get('source') or ''), 'severity': str(s.get('severity') or 'info')},
            })
        item = {
            'ruleId': rule_id,
            'level': level,
            'message': {'text': _signal_message(s)},
        }
        path = s.get('path')
        if isinstance(path, str) and len(path) > 0:
            phys = {'artifactLocation': {'uri': path}}
            line = s.get('line')
            if isinstance(line, int) and not isinstance(line, bool) and line >= 1:
                phys['region'] = {'startLine': line}
            item['locations'] = [{'physicalLocation': phys}]
        results.append(item)

    return {
        '$schema': SARIF_SCHEMA,
        'version': SARIF_VERSION,
        'runs': [
            {
                'tool': {
                    'driver': {
                        'name': 'gitbills',
                        'version': VERSION,
                        'informationUri': 'https://gitbills.com',
                        'rules': rules,
                    },
                },
                'results': results,
            },
        ],
    }


def serialize_preflight_sarif(report: dict) -> str:
    return ascii_json(format_preflight_sarif(report))
