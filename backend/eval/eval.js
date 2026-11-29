#!/usr/bin/env node
/**
 * Precision / recall of Warden's Rust rules, per engine (heuristic vs syn AST).
 *
 *   npm run eval --workspace backend            # clones pinned repos into eval/.cache, prints Markdown
 *   node eval/eval.js --json results.json       # also write raw results
 *
 * Labeled datasets give TP/FP/FN for the mapped rules. Unlabeled datasets
 * report finding counts and list high/critical findings for manual review.
 * Only SOL rules are measured; package rules are out of scope here.
 */
import { readFileSync, existsSync, writeFileSync, mkdirSync, readdirSync, statSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { scanPath } from '../src/scanner.js';
import { rules } from '../src/rules/rust.js';
import { findAstBinary } from '../src/rules/rust-ast.js';
import { severityAtLeast } from '../src/finding.js';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CACHE = path.join(HERE, '.cache');
const DATA = JSON.parse(readFileSync(path.join(HERE, 'datasets.json'), 'utf8'));
const SOL = new Set(rules.map((r) => r.id));
const ENGINES = findAstBinary() ? ['regex', 'ast'] : ['regex'];

function checkout(name, { repo, commit }) {
  const dir = path.join(CACHE, name);
  if (existsSync(path.join(dir, '.git'))) {
    const head = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: dir, encoding: 'utf8' }).trim();
    if (head === commit) return dir;
  }
  mkdirSync(dir, { recursive: true });
  const git = (...a) => execFileSync('git', a, { cwd: dir, stdio: ['ignore', 'ignore', 'inherit'] });
  if (!existsSync(path.join(dir, '.git'))) {
    git('init', '-q');
    git('remote', 'add', 'origin', repo);
  }
  git('fetch', '-q', '--depth', '1', 'origin', commit);
  git('checkout', '-q', '--force', 'FETCH_HEAD');
  return dir;
}

const solFindings = (r) => r.findings.filter((f) => SOL.has(f.id));

function tally() {
  return Object.fromEntries([...SOL].map((id) => [id, { tp: 0, fp: 0, fn: 0, fpCases: [], fnCases: [] }]));
}

async function labeledFixtures(engine, t) {
  const root = path.join(HERE, '..', DATA.labeled.fixtures.local);
  for (const ruleId of readdirSync(root)) {
    for (const file of readdirSync(path.join(root, ruleId))) {
      const r = await scanPath(path.join(root, ruleId, file), { engine });
      const ids = new Set(solFindings(r).map((f) => f.id));
      const tag = `fixtures/${ruleId}/${file}`;
      if (file.startsWith('vulnerable')) {
        if (ids.has(ruleId)) t[ruleId].tp++;
        else { t[ruleId].fn++; t[ruleId].fnCases.push(tag); }
      } else {
        for (const id of ids) { t[id].fp++; t[id].fpCases.push(tag); }
      }
    }
  }
}

async function labeledSealevel(engine, t, dir) {
  const ds = DATA.labeled['sealevel-attacks'];
  const unexpected = [];
  for (const [lesson, mapped] of Object.entries(ds.lessons)) {
    for (const variant of [...ds.variants.positive, ...ds.variants.negative]) {
      const p = path.join(dir, ds.root, lesson, variant);
      if (!existsSync(p)) continue;
      const r = await scanPath(p, { engine });
      const found = solFindings(r);
      const ids = new Set(found.map((f) => f.id));
      const tag = `sealevel/${lesson}/${variant}`;
      const positive = ds.variants.positive.includes(variant);
      for (const id of mapped) {
        if (positive) {
          if (ids.has(id)) t[id].tp++;
          else { t[id].fn++; t[id].fnCases.push(tag); }
        } else if (ids.has(id)) { t[id].fp++; t[id].fpCases.push(tag); }
      }
      // Findings of other rules are not labeled; keep high/critical ones for review.
      for (const f of found) {
        if (!mapped.includes(f.id) && severityAtLeast(f.severity, 'high')) unexpected.push({ case: tag, id: f.id, file: f.file, line: f.line, message: f.message });
      }
    }
  }
  return unexpected;
}

async function unlabeled(name, ds, engine) {
  const dir = checkout(name, ds);
  const roots = (ds.roots ?? [ds.root]).map((r) => path.join(dir, r)).filter((p) => existsSync(p) && statSync(p).isDirectory());
  const counts = {};
  const review = [];
  let files = 0;
  let parseErrors = 0;
  for (const root of roots) {
    const r = await scanPath(root, { engine });
    files += r.engine.ast + r.engine.regex;
    parseErrors += r.engine.parseErrors.length;
    for (const f of solFindings(r)) {
      counts[f.id] = (counts[f.id] ?? 0) + 1;
      if (severityAtLeast(f.severity, 'high')) review.push({ id: f.id, file: `${path.relative(dir, root).replace(/\\/g, '/')}/${f.file}`, line: f.line, message: f.message });
    }
  }
  return { counts, review, files, parseErrors };
}

const pct = (n, d) => (d ? `${((100 * n) / d).toFixed(0)}%` : 'n/a');

async function main() {
  const out = { engines: ENGINES, labeled: {}, unexpected: {}, unlabeled: {} };
  const sealevelDir = checkout('sealevel-attacks', DATA.labeled['sealevel-attacks']);
  for (const engine of ENGINES) {
    const t = tally();
    await labeledFixtures(engine, t);
    out.unexpected[engine] = await labeledSealevel(engine, t, sealevelDir);
    out.labeled[engine] = t;
    out.unlabeled[engine] = {};
    for (const [name, ds] of Object.entries(DATA.unlabeled)) out.unlabeled[engine][name] = await unlabeled(name, ds, engine);
  }

  // Markdown report
  const md = [];
  md.push('### Labeled: Warden fixtures + sealevel-attacks', '');
  md.push(`| Rule | ${ENGINES.map((e) => `${e} TP/FP/FN | ${e} precision | ${e} recall`).join(' | ')} |`);
  md.push(`|---|${ENGINES.map(() => '---|---|---').join('|')}|`);
  let totals = Object.fromEntries(ENGINES.map((e) => [e, { tp: 0, fp: 0, fn: 0 }]));
  for (const id of [...SOL].sort()) {
    const cells = ENGINES.map((e) => {
      const r = out.labeled[e][id];
      totals[e].tp += r.tp; totals[e].fp += r.fp; totals[e].fn += r.fn;
      return `${r.tp}/${r.fp}/${r.fn} | ${pct(r.tp, r.tp + r.fp)} | ${pct(r.tp, r.tp + r.fn)}`;
    });
    md.push(`| ${id} | ${cells.join(' | ')} |`);
  }
  md.push(`| **All** | ${ENGINES.map((e) => { const r = totals[e]; return `**${r.tp}/${r.fp}/${r.fn}** | **${pct(r.tp, r.tp + r.fp)}** | **${pct(r.tp, r.tp + r.fn)}**`; }).join(' | ')} |`, '');
  for (const e of ENGINES) {
    const misses = Object.entries(out.labeled[e]).flatMap(([id, r]) => [...r.fnCases.map((c) => `FN ${id} ${c}`), ...r.fpCases.map((c) => `FP ${id} ${c}`)]);
    if (misses.length) md.push(`${e} errors: ${misses.join('; ')}`, '');
  }
  md.push('### Unlabeled: public example programs', '');
  md.push(`| Dataset | Engine | Rust files | syn parse errors | Findings (SOL) | High/critical |`, '|---|---|---|---|---|---|');
  for (const e of ENGINES) for (const [name, r] of Object.entries(out.unlabeled[e])) {
    const total = Object.values(r.counts).reduce((a, b) => a + b, 0);
    md.push(`| ${name} | ${e} | ${r.files} | ${r.parseErrors} | ${total} (${Object.entries(r.counts).sort().map(([k, v]) => `${k}: ${v}`).join(', ')}) | ${r.review.length} |`);
  }
  md.push('');
  console.log(md.join('\n'));

  const jsonIdx = process.argv.indexOf('--json');
  if (jsonIdx > 0) writeFileSync(process.argv[jsonIdx + 1], JSON.stringify(out, null, 2));
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
