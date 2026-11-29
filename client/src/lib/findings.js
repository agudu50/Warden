/** Pure helpers for the findings table: filtering, sorting, snippets, labels. */

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
const RANK = Object.fromEntries(SEVERITIES.map((s, i) => [s, SEVERITIES.length - i]));

export const VERDICT_LABELS = {
  likely_true_positive: 'Likely real',
  likely_false_positive: 'Likely false positive',
  needs_review: 'Needs review',
};

/**
 * @param {object[]} findings
 * @param {{severities?: Set<string>, query?: string, category?: string, aiVerdict?: string}} f
 */
export function filterFindings(findings, { severities, query = '', category = '', aiVerdict = '' } = {}) {
  const q = query.trim().toLowerCase();
  return findings.filter((x) => {
    if (severities && severities.size && !severities.has(x.severity)) return false;
    if (category && x.category !== category) return false;
    if (aiVerdict === 'none' ? x.ai : aiVerdict && x.ai?.verdict !== aiVerdict) return false;
    if (q) {
      const hay = `${x.id} ${x.title} ${x.file} ${x.message} ${x.category}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
}

const COMPARE = {
  severity: (a, b) => RANK[b.severity] - RANK[a.severity],
  id: (a, b) => a.id.localeCompare(b.id),
  file: (a, b) => a.file.localeCompare(b.file) || a.line - b.line,
  title: (a, b) => a.title.localeCompare(b.title),
  category: (a, b) => a.category.localeCompare(b.category),
};

/** Stable sort by key; ties fall back to severity, then file and line. */
export function sortFindings(findings, { key = 'severity', dir = 'asc' } = {}) {
  const primary = COMPARE[key] ?? COMPARE.severity;
  const sign = dir === 'desc' ? -1 : 1;
  return findings
    .map((f, i) => [f, i])
    .sort(([a, ia], [b, ib]) => sign * primary(a, b) || COMPARE.severity(a, b) || COMPARE.file(a, b) || ia - ib)
    .map(([f]) => f);
}

/** Split Warden's "> 12 | code" snippet format into lines with a highlight flag. */
export function parseSnippet(snippet) {
  if (!snippet) return [];
  return snippet.split('\n').map((raw) => {
    const m = /^([> ]) +(\d+) \| ?(.*)$/.exec(raw);
    return m ? { highlight: m[1] === '>', line: Number(m[2]), text: m[3] } : { highlight: false, line: null, text: raw };
  });
}

export function countBySeverity(findings) {
  const c = Object.fromEntries(SEVERITIES.map((s) => [s, 0]));
  for (const f of findings) c[f.severity]++;
  return c;
}

export const categoriesOf = (findings) => [...new Set(findings.map((f) => f.category))].sort();

/** Stable key for React lists and selection. */
export const findingKey = (f) => `${f.id}|${f.file}|${f.line}|${f.message}`;
