"""JUnit XML (--junit) output for gitbills preflight.

Zero-dependency, deterministic, and byte-for-byte identical with src/junit.js.
"""


def _strip_illegal_xml_chars(s):
    # Strip characters illegal in XML 1.0: U+0000..U+0008, U+000B, U+000C, U+000E..U+001F.
    # Tab, LF and CR are legal and kept. Astral characters are single code points here and kept.
    out = []
    for ch in s:
        cp = ord(ch)
        if cp in (0x09, 0x0A, 0x0D):
            out.append(ch)
        elif cp < 0x20:
            continue
        else:
            out.append(ch)
    return ''.join(out)


def _escape_xml(value):
    # Strict XML 1.0 escaping of `&`, `<`, `>`, `"` and `'` (used in both text and attribute positions).
    s = _strip_illegal_xml_chars(str(value))
    return (s.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
             .replace('"', '&quot;').replace("'", '&apos;'))


def _collect_findings(report):
    # Flatten a preflight report into JUnit findings: security signals, then slop reasons, then policy violations.
    findings = []
    for s in report.get('signals') or ():
        findings.append({'name': s['rule'], 'type': s['severity'],
                         'message': '%s: %s' % (s['rule'], s.get('detail', ''))})
    for reason in report.get('slop_reasons') or ():
        findings.append({'name': 'slop', 'type': 'slop', 'message': reason})
    for violation in (report.get('policy') or {}).get('violations') or ():
        findings.append({'name': violation, 'type': 'policy', 'message': violation})
    return findings


def format_preflight_junit(report):
    """Produce valid JUnit XML for a preflight report.

    A zero-finding `ready` report emits a single passing
    ``<testcase name="gitbills.preflight" classname="gitbills"/>``; every finding emits its own
    ``<testcase>`` carrying a ``<failure type="..." message="..."/>``.
    """
    findings = _collect_findings(report)
    tests = len(findings) if findings else 1
    failures = len(findings)
    lines = ['<?xml version="1.0" encoding="UTF-8"?>',
             '<testsuites name="gitbills-preflight" tests="%d" failures="%d">' % (tests, failures),
             '  <testsuite name="gitbills-preflight" tests="%d" failures="%d">' % (tests, failures)]
    if not findings:
        lines.append('    <testcase name="gitbills.preflight" classname="gitbills"/>')
    else:
        for f in findings:
            lines.append('    <testcase name="%s" classname="gitbills.preflight">' % _escape_xml(f['name']))
            lines.append('      <failure type="%s" message="%s"/>' % (_escape_xml(f['type']), _escape_xml(f['message'])))
            lines.append('    </testcase>')
    lines.append('  </testsuite>')
    lines.append('</testsuites>')
    return '\n'.join(lines) + '\n'
