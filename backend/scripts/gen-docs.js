#!/usr/bin/env node
/**
 * Generates the rule documentation from rule metadata and fixtures:
 *   - docs/rules.md: full catalogue; each example is a diff between the rule's
 *     vulnerable and safe fixture, the same files the test suite checks
 *   - the rule tables between <!-- rules:*:start --> markers in backend/README.md
 *
 *   npm run docs --workspace backend          # write
 *   node scripts/gen-docs.js --check          # exit 1 if anything is out of date
 */
import { readFileSync, writeFileSync, readdirSync, existsSync, statSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { rules as rustRules } from '../src/rules/rust.js';
import { rules as packageRules } from '../src/rules/packages.js';
import { rules as clientRules } from '../src/rules/client.js';
import { rules as onchainRules } from '../src/onchain.js';
import { redactSecrets } from '../src/ai.js';

const BACKEND = fileURLToPath(new URL('../', import.meta.url));
const ROOT = path.join(BACKEND, '..');
const EXAMPLES = path.join(BACKEND, 'examples');

const GROUPS = [
  { key: 'rust', title: 'Smart contracts (Rust: Anchor and native)', rules: rustRules, fixtures: 'rust' },
  { key: 'packages', title: 'Packages and supply chain', rules: packageRules, fixtures: 'packages' },
  { key: 'client', title: 'Client code (JS/TS)', rules: clientRules, fixtures: 'client' },
  { key: 'onchain', title: 'Deployed programs (on-chain)', rules: onchainRules, fixtures: null },
];

// ---------------------------------------------------------------------------
// Fixtures -> example diff
// ---------------------------------------------------------------------------

/** Split a fixture into its leading comment (the scenario) and the code. */
function splitHeader(text) {
  const lines = text.replace(/\r/g, '').split('\n');
  const header = [];
  while (lines.length && /^\s*(\/\/|#)/.test(lines[0])) header.push(lines.shift().replace(/^\s*(\/\/+|#)\s?/, ''));
  while (lines.length && !lines[0].trim()) lines.shift();
  return { header: header.join(' ').replace(/^\S+ (vulnerable|safe)( \([^)]*\))?:\s*/i, '').trim(), code: lines };
}

/** Line diff (LCS) as unified-style hunks with `context` lines around changes. */
export function lineDiff(a, b, context = 2) {
  const n = a.length;
  const m = b.length;
  const dp = Array.from({ length: n + 1 }, () => new Uint16Array(m + 1));
  for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--) dp[i][j] = a[i] === b[j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1]);
  const ops = [];
  let i = 0;
  let j = 0;
  while (i < n && j < m) {
    if (a[i] === b[j]) { ops.push([' ', a[i]]); i++; j++; }
    else if (dp[i + 1][j] >= dp[i][j + 1]) ops.push(['-', a[i++]]);
    else ops.push(['+', b[j++]]);
  }
  while (i < n) ops.push(['-', a[i++]]);
  while (j < m) ops.push(['+', b[j++]]);

  const keep = new Set();
  ops.forEach(([op], k) => {
    if (op !== ' ') for (let d = -context; d <= context; d++) keep.add(k + d);
  });
  const out = [];
  let last = -1;
  ops.forEach(([op, line], k) => {
    if (!keep.has(k)) return;
    if (last >= 0 && k > last + 1) out.push('…');
    out.push(`${op} ${line}`.trimEnd());
    last = k;
  });
  return out;
}

/** A fixture is either a single file or a directory of files. */
function fixtureFiles(p) {
  if (!existsSync(p)) return [];
  if (!statSync(p).isDirectory()) return [p];
  return readdirSync(p).sort().map((e) => path.join(p, e)).flatMap(fixtureFiles);
}

const LANG = { '.rs': 'rust', '.ts': 'ts', '.tsx': 'tsx', '.js': 'js', '.json': 'json', '.toml': 'toml', '.lock': 'toml', '.yaml': 'yaml' };
const rel = (p) => path.relative(ROOT, p).split(path.sep).join('/');

/** Pick the first vulnerable fixture and its safe counterpart (same file name when possible). */
function exampleFor(group, ruleId) {
  const base = path.join(EXAMPLES, group.fixtures, ruleId);
  if (!existsSync(base)) return null;
  const entries = readdirSync(base).sort();
  // Prefer the plain `vulnerable` / `safe` fixture over variants such as safe_browser.tsx.
  const pick = (prefix) => entries.find((e) => e === prefix || e.startsWith(`${prefix}.`)) ?? entries.find((e) => e.startsWith(prefix));
  const vulnEntry = pick('vulnerable');
  const safeEntry = pick('safe');
  if (!vulnEntry || !safeEntry) return null;
  const vulnFiles = fixtureFiles(path.join(base, vulnEntry));
  const safeFiles = fixtureFiles(path.join(base, safeEntry));
  const vuln = vulnFiles[0];
  const safe = safeFiles.find((f) => path.basename(f) === path.basename(vuln)) ?? safeFiles[0];
  // Redact before diffing: a multi-line key array must be matched as a whole.
  const v = splitHeader(redactSecrets(readFileSync(vuln, 'utf8')));
  const s = splitHeader(redactSecrets(readFileSync(safe, 'utf8')));
  // Diff files of the same type (vulnerable.rs vs safe.rs, package.json vs package.json).
  const sameKind = path.extname(vuln) === path.extname(safe) && path.basename(vuln).replace(/^vulnerable/, '') === path.basename(safe).replace(/^safe/, '');
  let lines = sameKind ? lineDiff(v.code, s.code) : null;
  if (lines && lines.length > 60) lines = [...lines.slice(0, 60), '… (diff truncated; see the fixture files)'];
  return {
    vulnHeader: v.header,
    safeHeader: s.header,
    lang: LANG[path.extname(vuln)] ?? '',
    diff: lines ? redactSecrets(lines.join('\n')) : null,
    vulnCode: sameKind ? null : redactSecrets(v.code.slice(0, 25).join('\n')),
    safeCode: sameKind ? null : redactSecrets(s.code.slice(0, 25).join('\n')),
    vulnPath: rel(vuln),
    safePath: rel(safe),
    variants: entries.length,
  };
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------

// GitHub heading slugs: lowercase, drop punctuation except `-`/`_`, every whitespace -> `-` (no collapsing).
const slug = (text) => text.trim().toLowerCase().replace(/`/g, '').replace(/[^\p{L}\p{N}\s_-]/gu, '').replace(/\s/g, '-');
const anchor = (r) => slug(`${r.id}: ${r.title}`);
const sev = (r) => (r.id === 'PKG011' ? 'varies' : r.severity);

const ONCHAIN_EXAMPLES = {
  ONC001: 'Example: `warden program TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA` reports the SPL Token program as immutable because its upgrade authority was removed.',
  ONC002: 'Example: a program whose ProgramData upgrade authority is an ordinary wallet key (on the ed25519 curve). Fix it by transferring the authority to a multisig vault, or with `solana program set-upgrade-authority <PROGRAM> --final`.',
  ONC003: 'Example: `warden program JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4` (Jupiter v6), whose upgrade authority is a PDA controlled by a multisig.',
  ONC004: 'Example: `warden program <ADDRESS> --verify` asks the OtterSec registry (verify.osec.io) whether the deployed bytecode matches a public repository and commit.',
};

function renderCatalogue() {
  const total = GROUPS.reduce((n, g) => n + g.rules.length, 0);
  const out = [];
  out.push('# Warden rule catalogue', '');
  out.push('<!-- Generated by backend/scripts/gen-docs.js from rule metadata and fixtures. Do not edit by hand: run `npm run docs --workspace backend`. -->', '');
  out.push(`Warden has **${total} rules** in four groups. For every rule this page explains why it matters, how to fix it, and its known false positives and negatives. The examples are diffs between the rule's **vulnerable** and **safe** fixtures (\`-\` vulnerable, \`+\` fixed). The test suite requires each rule to fire on its vulnerable fixture and requires the safe fixture to produce no findings at all, so every example here is tested code. Secret-shaped values in fixtures are shown redacted.`, '');
  out.push('Severity levels: **critical** (direct loss of funds or keys), **high** (exploitable by an attacker), **medium** (exploitable under conditions or a strong code smell), **low** (hardening), **info** (context, nothing to fix). `warden check` blocks at `high` and above by default.', '');
  for (const g of GROUPS) {
    out.push(`- [${g.title}](#${slug(g.title)}): ${g.rules.map((r) => `[${r.id}](#${anchor(r)})`).join(', ')}`);
  }
  out.push('');
  for (const g of GROUPS) {
    out.push(`## ${g.title}`, '');
    out.push('| ID | Severity | Rule |', '|---|---|---|');
    for (const r of g.rules) out.push(`| [${r.id}](#${anchor(r)}) | ${sev(r)} | ${r.title.replace(/\|/g, '\\|')} |`);
    out.push('');
    for (const r of g.rules) {
      out.push(`### ${r.id}: ${r.title}`, '');
      out.push(`**Severity:** ${sev(r)} · **Category:** \`${r.category}\``, '');
      out.push(`**Why it matters.** ${r.description}`, '');
      out.push(`**How to fix.** ${r.fix}`, '');
      if (g.fixtures) {
        const ex = exampleFor(g, r.id);
        if (ex) {
          out.push('**Example.**', '');
          if (ex.vulnHeader) out.push(`- Vulnerable: ${ex.vulnHeader}`);
          if (ex.safeHeader) out.push(`- Fixed: ${ex.safeHeader}`);
          out.push('');
          if (ex.diff) {
            out.push('```diff', ex.diff, '```', '');
          } else {
            out.push(`Vulnerable (\`${path.basename(ex.vulnPath)}\`):`, '', '```' + ex.lang, ex.vulnCode, '```', '');
            out.push(`Fixed (\`${path.basename(ex.safePath)}\`):`, '', '```' + (LANG[path.extname(ex.safePath)] ?? ''), ex.safeCode, '```', '');
          }
          out.push(`Fixtures: [${ex.vulnPath}](../${ex.vulnPath}), [${ex.safePath}](../${ex.safePath})${ex.variants > 2 ? ` and ${ex.variants - 2} more variant(s) in [${path.dirname(ex.vulnPath)}](../${path.dirname(ex.vulnPath)})` : ''}.`, '');
        }
      } else if (ONCHAIN_EXAMPLES[r.id]) {
        out.push(`**Example.** ${ONCHAIN_EXAMPLES[r.id].replace(/^Example: /, '')}`, '');
      }
      out.push(`**Known false positives.** ${r.falsePositives}`, '');
      out.push(`**Known false negatives.** ${r.falseNegatives}`, '');
    }
  }
  return out.join('\n');
}

function renderTable(list) {
  const esc = (s) => s.replace(/\|/g, '\\|');
  let md = '| ID | Severity | Rule | Known false positives | Known false negatives |\n|---|---|---|---|---|\n';
  for (const r of list) md += `| ${r.id} | ${sev(r)} | ${esc(r.title)} | ${esc(r.falsePositives)} | ${esc(r.falseNegatives)} |\n`;
  return md;
}

function renderReadme(current) {
  let t = current;
  for (const g of GROUPS) {
    const re = new RegExp(`(<!-- rules:${g.key}:start[^>]*-->\\n)[\\s\\S]*?(<!-- rules:${g.key}:end -->)`);
    if (!re.test(t)) throw new Error(`backend/README.md has no rules:${g.key} markers`);
    t = t.replace(re, (_, a, b) => a + renderTable(g.rules) + b);
  }
  return t;
}

// ---------------------------------------------------------------------------

const check = process.argv.includes('--check');
const targets = [
  { file: path.join(ROOT, 'docs', 'rules.md'), render: () => renderCatalogue() + '\n' },
  { file: path.join(BACKEND, 'README.md'), render: (cur) => renderReadme(cur) },
];
let stale = 0;
for (const t of targets) {
  const current = existsSync(t.file) ? readFileSync(t.file, 'utf8').replace(/\r\n/g, '\n') : '';
  const next = t.render(current);
  if (next === current) continue;
  if (check) {
    console.error(`out of date: ${rel(t.file)} (run: npm run docs --workspace backend)`);
    stale++;
  } else {
    writeFileSync(t.file, next);
    console.log(`wrote ${rel(t.file)}`);
  }
}
process.exit(stale ? 1 : 0);
