/**
 * Pure helpers for the Overview tab: KPIs and trends from the audit trail
 * (`GET /api/reports`, newest first), and the security flow of one report
 * (area -> category -> rule -> severity -> gate outcome).
 */
import { SEVERITIES } from './findings.js';

const RANK = Object.fromEntries(SEVERITIES.map((s, i) => [s, SEVERITIES.length - i]));

/** Where a rule looks, by its ID prefix. Order is fixed (it is also the color order). */
export const AREAS = Object.freeze([
  { id: 'contracts', label: 'Smart contracts', prefix: 'SOL' },
  { id: 'packages', label: 'Packages', prefix: 'PKG' },
  { id: 'client', label: 'Client code', prefix: 'CLI' },
  { id: 'onchain', label: 'Deployed programs', prefix: 'ONC' },
]);

export function areaOf(ruleId) {
  return AREAS.find((a) => String(ruleId).startsWith(a.prefix))?.id ?? 'contracts';
}

const dayKey = (d) => d.toISOString().slice(0, 10);

/** Gate runs and blocked runs per day for the last `days` days (oldest first). */
export function dailyRuns(reports, { days = 14, now = new Date() } = {}) {
  const out = [];
  const index = new Map();
  for (let i = days - 1; i >= 0; i--) {
    const d = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() - i));
    const row = { day: dayKey(d), runs: 0, blocked: 0 };
    index.set(row.day, row);
    out.push(row);
  }
  for (const r of reports) {
    if (!r.timestamp || r.error) continue;
    const row = index.get(dayKey(new Date(r.timestamp)));
    if (!row) continue;
    row.runs++;
    if (r.verdict === 'BLOCKED') row.blocked++;
  }
  return out;
}

/** Finding totals of the last `n` runs, oldest first. */
export function findingTrend(reports, n = 20) {
  return reports.filter((r) => r.summary && !r.error).slice(0, n).reverse()
    .map((r) => ({ at: r.timestamp, total: r.summary.total, verdict: r.verdict }));
}

/** Headline numbers. */
export function kpis(reports, opts = {}) {
  const valid = reports.filter((r) => r.verdict && !r.error);
  const days = dailyRuns(valid, opts);
  const latest = valid[0] ?? null;
  const previous = valid[1] ?? null;
  return {
    runs: days.reduce((n, d) => n + d.runs, 0),
    blocked: days.reduce((n, d) => n + d.blocked, 0),
    passRate: valid.length ? valid.filter((r) => r.verdict === 'PASS').length / valid.length : null,
    allRuns: valid.length,
    latestTotal: latest?.summary?.total ?? null,
    delta: latest && previous ? latest.summary.total - previous.summary.total : null,
    latest,
    days,
  };
}

/** Findings of one report per area, in AREAS order (zero areas kept so colors never shift). */
export function byArea(findings) {
  const counts = Object.fromEntries(AREAS.map((a) => [a.id, 0]));
  for (const f of findings) counts[areaOf(f.id)]++;
  const total = findings.length;
  return AREAS.map((a) => ({ ...a, count: counts[a.id], share: total ? counts[a.id] / total : 0 }));
}

export function bySeverity(findings) {
  return SEVERITIES.map((s) => ({ severity: s, count: findings.filter((f) => f.severity === s).length }));
}

/**
 * The security flow of one report: every finding (and suppressed finding)
 * travels area -> category -> rule -> severity -> outcome. Rules beyond
 * `maxRules` fold into "Other rules".
 * @returns {{columns: {id: string, label: string, nodes: {id: string, label: string, count: number, kind?: string}[]}[], links: {from: string, to: string, count: number, outcome: string}[], tracks: {nodes: string[], outcome: string}[], total: number}}
 */
export function flowGraph(report, { maxRules = 7 } = {}) {
  const failOn = report.failOn ?? 'high';
  const blocks = (sev) => failOn !== 'none' && RANK[sev] >= RANK[failOn];
  const items = [
    ...(report.findings ?? []).map((f) => ({ ...f, outcome: blocks(f.severity) ? 'blocks' : 'below' })),
    ...(report.suppressed ?? []).map((f) => ({ ...f, outcome: 'suppressed' })),
  ];
  const ruleCounts = new Map();
  for (const f of items) ruleCounts.set(f.id, (ruleCounts.get(f.id) ?? 0) + 1);
  const topRules = new Set([...ruleCounts].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, maxRules).map(([id]) => id));
  const ruleOf = (f) => (topRules.has(f.id) ? f.id : 'other');
  const titles = new Map(items.map((f) => [f.id, f.title]));

  const paths = items.map((f) => [
    `area:${areaOf(f.id)}`,
    `cat:${f.category ?? 'other'}`,
    `rule:${ruleOf(f)}`,
    `sev:${f.severity}`,
    `out:${f.outcome}`,
  ]);
  const nodeCount = new Map();
  const linkCount = new Map();
  paths.forEach((p, i) => {
    for (const n of p) nodeCount.set(n, (nodeCount.get(n) ?? 0) + 1);
    for (let k = 0; k < p.length - 1; k++) {
      const key = `${p[k]}|${p[k + 1]}|${items[i].outcome}`;
      linkCount.set(key, (linkCount.get(key) ?? 0) + 1);
    }
  });

  const OUTCOMES = [
    { id: 'blocks', label: `Blocks (${failOn}+)` },
    { id: 'below', label: 'Below fail-on' },
    { id: 'suppressed', label: 'Suppressed' },
  ];
  const nodesFor = (prefix, order) => order
    .filter((o) => nodeCount.has(`${prefix}:${o.id}`))
    .map((o) => ({ id: `${prefix}:${o.id}`, label: o.label, count: nodeCount.get(`${prefix}:${o.id}`), kind: o.kind ?? o.id }));
  const sortedKeys = (prefix) => [...nodeCount.keys()].filter((k) => k.startsWith(`${prefix}:`)).map((k) => k.slice(prefix.length + 1))
    .sort((a, b) => nodeCount.get(`${prefix}:${b}`) - nodeCount.get(`${prefix}:${a}`) || a.localeCompare(b));

  const columns = [
    { id: 'area', label: 'Area', nodes: nodesFor('area', AREAS) },
    { id: 'cat', label: 'Category', nodes: nodesFor('cat', sortedKeys('cat').map((c) => ({ id: c, label: c }))) },
    {
      id: 'rule',
      label: 'Rule',
      nodes: nodesFor('rule', sortedKeys('rule').filter((r) => r !== 'other').map((r) => ({ id: r, label: `${r} ${titles.get(r) ?? ''}`.trim(), kind: r }))
        .concat(nodeCount.has('rule:other') ? [{ id: 'other', label: 'Other rules' }] : [])),
    },
    { id: 'sev', label: 'Severity', nodes: nodesFor('sev', SEVERITIES.map((s) => ({ id: s, label: s }))) },
    { id: 'out', label: 'Gate', nodes: nodesFor('out', OUTCOMES) },
  ];
  const links = [...linkCount].map(([key, count]) => {
    const [from, to, outcome] = key.split('|');
    return { from, to, count, outcome };
  });
  // Each finding's own path, so a hover traces exactly the findings through a node.
  const tracks = paths.map((nodes, i) => ({ nodes, outcome: items[i].outcome }));
  return { columns, links, tracks, total: items.length };
}

/**
 * Positions for the flow diagram in a fixed coordinate space (the SVG scales).
 * Each column is centered vertically; links leave a node's right edge and enter
 * the next node's left edge, stacked so they don't all meet at one point.
 */
export function layoutFlow(graph, { width = 1120, nodeW = 168, nodeH = 40, gap = 12, top = 34 } = {}) {
  const cols = graph.columns;
  const tallest = Math.max(1, ...cols.map((c) => c.nodes.length));
  const height = top + tallest * nodeH + (tallest - 1) * gap + 8;
  const step = cols.length > 1 ? (width - nodeW) / (cols.length - 1) : 0;
  const pos = new Map();
  cols.forEach((c, ci) => {
    const colH = c.nodes.length * nodeH + (c.nodes.length - 1) * gap;
    const y0 = top + (height - top - 8 - colH) / 2;
    c.nodes.forEach((n, ni) => pos.set(n.id, { x: ci * step, y: y0 + ni * (nodeH + gap), w: nodeW, h: nodeH }));
  });
  const maxLink = Math.max(1, ...graph.links.map((l) => l.count));
  const out = new Map(); // running offsets per node edge
  const inn = new Map();
  const links = [...graph.links]
    .sort((a, b) => (pos.get(a.to)?.y ?? 0) - (pos.get(b.to)?.y ?? 0))
    .map((l) => {
      const a = pos.get(l.from);
      const b = pos.get(l.to);
      if (!a || !b) return null;
      const w = 1.5 + 5 * (l.count / maxLink);
      const oa = out.get(l.from) ?? 0;
      const ob = inn.get(l.to) ?? 0;
      out.set(l.from, oa + 1);
      inn.set(l.to, ob + 1);
      const y1 = a.y + a.h / 2 + Math.min(10, oa * 3) - 5;
      const y2 = b.y + b.h / 2 + Math.min(10, ob * 3) - 5;
      const x1 = a.x + a.w;
      const x2 = b.x;
      const mx = (x1 + x2) / 2;
      return { ...l, width: w, d: `M${x1} ${y1} C${mx} ${y1} ${mx} ${y2} ${x2} ${y2}` };
    })
    .filter(Boolean);
  return { width, height, pos, links, colX: cols.map((_, ci) => ci * step), nodeW };
}

/** Nodes and links used by the findings that pass through `nodeId`. */
export function traceThrough(graph, nodeId) {
  const nodes = new Set();
  const links = new Set();
  for (const t of graph.tracks) {
    if (!t.nodes.includes(nodeId)) continue;
    t.nodes.forEach((n, k) => {
      nodes.add(n);
      if (k) links.add(`${t.nodes[k - 1]}|${n}|${t.outcome}`);
    });
  }
  return { nodes, links };
}
