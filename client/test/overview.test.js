import { test } from 'node:test';
import assert from 'node:assert/strict';
import { areaOf, byArea, bySeverity, dailyRuns, findingTrend, flowGraph, kpis, layoutFlow, traceThrough } from '../src/lib/overview.js';

const NOW = new Date('2026-11-29T12:00:00Z');
const run = (ts, verdict, total) => ({ name: `${ts}.json`, timestamp: ts, verdict, gate: 'check', summary: { total } });
// Newest first, like GET /api/reports.
const REPORTS = [
  run('2026-11-29T10:00:00Z', 'BLOCKED', 7),
  run('2026-11-29T09:00:00Z', 'BLOCKED', 8),
  run('2026-11-27T09:00:00Z', 'PASS', 0),
  run('2026-10-01T09:00:00Z', 'PASS', 0), // outside the 14-day window
  { name: 'broken.json', error: 'unreadable report' },
];

test('dailyRuns: 14 days, oldest first, counts runs and blocked per UTC day', () => {
  const d = dailyRuns(REPORTS, { now: NOW });
  assert.equal(d.length, 14);
  assert.equal(d[13].day, '2026-11-29');
  assert.deepEqual(d[13], { day: '2026-11-29', runs: 2, blocked: 2 });
  assert.deepEqual(d[11], { day: '2026-11-27', runs: 1, blocked: 0 });
});

test('kpis and findingTrend', () => {
  const k = kpis(REPORTS, { now: NOW });
  assert.equal(k.runs, 3);
  assert.equal(k.blocked, 2);
  assert.equal(k.allRuns, 4);
  assert.equal(k.passRate, 0.5);
  assert.equal(k.latestTotal, 7);
  assert.equal(k.delta, -1);
  assert.deepEqual(findingTrend(REPORTS).map((t) => t.total), [0, 0, 8, 7]);
  assert.deepEqual(kpis([]).passRate, null);
});

const F = (id, category, severity) => ({ id, category, severity, title: `${id} title`, file: 'x' });
const REPORT = {
  failOn: 'high',
  verdict: 'BLOCKED',
  findings: [F('SOL001', 'access-control', 'high'), F('PKG001', 'supply-chain', 'critical'), F('CLI001', 'secrets', 'critical'), F('CLI001', 'secrets', 'critical'), F('SOL021', 'pda', 'medium')],
  suppressed: [F('SOL003', 'account-validation', 'high')],
};

test('areas keep a fixed order (colors never shift) and severities count', () => {
  assert.deepEqual(['SOL001', 'PKG001', 'CLI004', 'ONC002'].map(areaOf), ['contracts', 'packages', 'client', 'onchain']);
  assert.deepEqual(byArea(REPORT.findings).map((a) => [a.id, a.count]), [['contracts', 2], ['packages', 1], ['client', 2], ['onchain', 0]]);
  assert.deepEqual(bySeverity(REPORT.findings).map((s) => s.count), [3, 1, 1, 0, 0]);
});

test('flowGraph: every finding (and suppressed one) flows to the gate outcome', () => {
  const g = flowGraph(REPORT);
  assert.equal(g.total, 6);
  assert.deepEqual(g.columns.map((c) => c.id), ['area', 'cat', 'rule', 'sev', 'out']);
  const out = Object.fromEntries(g.columns[4].nodes.map((n) => [n.kind, n.count]));
  assert.deepEqual(out, { blocks: 4, below: 1, suppressed: 1 });
  assert.equal(g.columns[0].nodes.reduce((n, x) => n + x.count, 0), 6);
  // Rules beyond maxRules fold into "Other rules".
  const folded = flowGraph(REPORT, { maxRules: 2 });
  assert.ok(folded.columns[2].nodes.some((n) => n.label === 'Other rules'));
});

test('traceThrough follows only the findings through a node', () => {
  const g = flowGraph(REPORT);
  const t = traceThrough(g, 'rule:SOL001');
  assert.deepEqual([...t.nodes].sort(), ['area:contracts', 'cat:access-control', 'out:blocks', 'rule:SOL001', 'sev:high']);
  assert.ok(!t.nodes.has('out:suppressed')); // SOL003 is also high but takes another path
  assert.equal(t.links.size, 4);
});

test('layoutFlow places every node and link inside the canvas', () => {
  const g = flowGraph(REPORT);
  const l = layoutFlow(g);
  for (const c of g.columns) for (const n of c.nodes) {
    const p = l.pos.get(n.id);
    assert.ok(p.x >= 0 && p.x + p.w <= l.width && p.y >= 0 && p.y + p.h <= l.height, n.id);
  }
  assert.equal(l.links.length, g.links.length);
});
