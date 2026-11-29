/**
 * SARIF 2.1.0 output for GitHub Code Scanning.
 * Phase 6 validates this against GitHub's upload checks; this is the baseline.
 */
import { TOOL_NAME, VERSION } from '../version.js';

const LEVEL = { critical: 'error', high: 'error', medium: 'warning', low: 'note', info: 'note' };

// GitHub maps security-severity to its own labels:
// >= 9.0 critical, >= 7.0 high, >= 4.0 medium, > 0 low.
const SECURITY_SEVERITY = { critical: '9.5', high: '8.0', medium: '5.5', low: '3.0', info: '0.0' };

function sarifRule(rule) {
  return {
    id: rule.id,
    name: rule.id,
    shortDescription: { text: rule.title },
    fullDescription: { text: rule.description },
    help: { text: rule.fix, markdown: `**Fix:** ${rule.fix}` },
    defaultConfiguration: { level: LEVEL[rule.severity] },
    properties: {
      tags: ['security', rule.category],
      'security-severity': SECURITY_SEVERITY[rule.severity],
    },
  };
}

/**
 * @param {import('../scanner.js').ScanResult} result
 * @param {ReadonlyArray<import('../finding.js').Rule>} rules all known rules
 */
export function renderSarif(result, rules) {
  const ruleList = rules.map(sarifRule);
  const index = new Map(ruleList.map((r, i) => [r.id, i]));

  // A finding whose rule isn't in the catalogue still needs a rule entry.
  for (const f of result.findings) {
    if (!index.has(f.id)) {
      index.set(f.id, ruleList.length);
      ruleList.push(sarifRule({ ...f, description: f.message }));
    }
  }

  const results = result.findings.map((f) => {
    const r = {
      ruleId: f.id,
      ruleIndex: index.get(f.id),
      level: LEVEL[f.severity],
      message: { text: f.message },
      properties: { severity: f.severity },
    };
    if (f.file) {
      r.locations = [{
        physicalLocation: {
          artifactLocation: { uri: f.file, uriBaseId: '%SRCROOT%' },
          region: { startLine: Math.max(1, f.line || 1) },
        },
      }];
    }
    return r;
  });

  const log = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: { driver: { name: TOOL_NAME, version: VERSION, semanticVersion: VERSION, rules: ruleList } },
      results,
      columnKind: 'utf16CodeUnits',
    }],
  };
  return JSON.stringify(log, null, 2) + '\n';
}
