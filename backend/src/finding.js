/**
 * Core types shared by every rule set and reporter.
 *
 * @typedef {'critical'|'high'|'medium'|'low'|'info'} Severity
 *
 * Static metadata for a detection rule. Every rule must define all fields.
 * @typedef {Object} Rule
 * @property {string}   id          Stable identifier, e.g. "SOL001".
 * @property {string}   title       One-line name of the issue.
 * @property {Severity} severity    Default severity.
 * @property {string}   category    Grouping, e.g. "access-control", "supply-chain".
 * @property {string}   description Why this matters.
 * @property {string}   fix         How to remediate.
 *
 * A single reported issue.
 * @typedef {Object} Finding
 * @property {string}   id        Rule ID.
 * @property {string}   title     Rule title.
 * @property {Severity} severity  Severity (normally the rule default).
 * @property {string}   category  Rule category.
 * @property {string}   file      Path relative to the scan root, forward slashes. "" for on-chain findings.
 * @property {number}   line      1-based line number; 0 when not applicable.
 * @property {string}   message   Instance-specific explanation.
 * @property {string}   fix       Remediation guidance.
 * @property {string}   snippet   Source excerpt around `line` (may be "").
 */

/** Ordered most to least severe. */
export const SEVERITIES = Object.freeze(['critical', 'high', 'medium', 'low', 'info']);

/** @param {unknown} s @returns {s is Severity} */
export function isSeverity(s) {
  return typeof s === 'string' && SEVERITIES.includes(/** @type {Severity} */ (s));
}

/** Higher number = more severe (critical = 5, info = 1). */
export function severityRank(s) {
  const i = SEVERITIES.indexOf(s);
  if (i < 0) throw new Error(`Unknown severity: ${s}`);
  return SEVERITIES.length - i;
}

/** True when `s` is at least as severe as `threshold`. */
export function severityAtLeast(s, threshold) {
  return severityRank(s) >= severityRank(threshold);
}

const RULE_FIELDS = ['id', 'title', 'severity', 'category', 'description', 'fix'];

/**
 * Validate and freeze a rule definition. Throws on missing fields so a
 * half-defined rule fails at import time, not at report time.
 * @param {Rule} rule
 * @returns {Readonly<Rule>}
 */
export function defineRule(rule) {
  for (const field of RULE_FIELDS) {
    if (typeof rule[field] !== 'string' || rule[field].trim() === '') {
      throw new Error(`Rule ${rule.id ?? '<unknown>'} is missing "${field}"`);
    }
  }
  if (!isSeverity(rule.severity)) {
    throw new Error(`Rule ${rule.id} has invalid severity "${rule.severity}"`);
  }
  return Object.freeze({ ...rule });
}

/**
 * Build a Finding from a rule plus location details.
 * @param {Rule} rule
 * @param {{file: string, line?: number, message?: string, snippet?: string, severity?: Severity, fix?: string}} details
 * @returns {Finding}
 */
export function makeFinding(rule, details) {
  const severity = details.severity ?? rule.severity;
  if (!isSeverity(severity)) throw new Error(`Invalid severity "${severity}" for ${rule.id}`);
  return {
    id: rule.id,
    title: rule.title,
    severity,
    category: rule.category,
    file: details.file,
    line: details.line ?? 0,
    message: details.message ?? rule.description,
    fix: details.fix ?? rule.fix,
    snippet: details.snippet ?? '',
  };
}

/** Sort: most severe first, then file, line, rule ID. */
export function compareFindings(a, b) {
  return (
    severityRank(b.severity) - severityRank(a.severity) ||
    a.file.localeCompare(b.file) ||
    a.line - b.line ||
    a.id.localeCompare(b.id)
  );
}

/** Count findings per severity. */
export function summarize(findings) {
  const counts = { total: findings.length, critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) counts[f.severity]++;
  return counts;
}
