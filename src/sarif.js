// SARIF 2.1.0 formatter for gitbills preflight reports. Twin: python/gitbills/sarif.py.
import {asciiJson, displayText} from './text.js';
import {VERSION} from './version.js';

export const SARIF_SCHEMA = 'https://json.schemastore.org/sarif-2.1.0.json';
export const SARIF_VERSION = '2.1.0';

export function severityToSarifLevel(severity) {
  if (severity === 'critical' || severity === 'high') return 'error';
  if (severity === 'medium') return 'warning';
  return 'note';
}

function signalMessage(s) {
  const detail = !s.detail || s.detail === s.rule ? '' : s.source === 'policy' ? ` (${displayText(s.detail, 120)})` : `/${displayText(s.detail, 60)}`;
  const rem = s.remediation ? `: ${displayText(s.remediation, 300)}` : '';
  return `${displayText(s.rule, 60)}${detail}${rem}`;
}

export function formatPreflightSarif(report) {
  const signals = Array.isArray(report?.signals) ? report.signals : [];
  const rules = [];
  const seen = new Set();
  const results = [];

  for (const s of signals) {
    const ruleId = `${s.source}/${s.rule}`;
    const level = severityToSarifLevel(s.severity);
    if (!seen.has(ruleId)) {
      seen.add(ruleId);
      rules.push({
        id: ruleId,
        name: String(s.rule ?? ''),
        shortDescription: {text: displayText(s.remediation ?? s.rule ?? '', 300)},
        defaultConfiguration: {level},
        properties: {source: String(s.source ?? ''), severity: String(s.severity ?? 'info')},
      });
    }
    const item = {
      ruleId,
      level,
      message: {text: signalMessage(s)},
    };
    if (typeof s.path === 'string' && s.path.length > 0) {
      const phys = {artifactLocation: {uri: s.path}};
      if (Number.isSafeInteger(s.line) && s.line >= 1) {
        phys.region = {startLine: s.line};
      }
      item.locations = [{physicalLocation: phys}];
    }
    results.push(item);
  }

  return {
    $schema: SARIF_SCHEMA,
    version: SARIF_VERSION,
    runs: [
      {
        tool: {
          driver: {
            name: 'gitbills',
            version: VERSION,
            informationUri: 'https://gitbills.com',
            rules,
          },
        },
        results,
      },
    ],
  };
}

export function serializePreflightSarif(report) {
  return asciiJson(formatPreflightSarif(report));
}
