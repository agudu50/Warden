import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, readFile, rm } from 'node:fs/promises';
import { readFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { renderAnnotations, renderGateMarkdown } from '../src/report/github.js';
import { main } from '../src/cli.js';

const ROOT = fileURLToPath(new URL('../../', import.meta.url));
const VULN_RS = readFileSync(fileURLToPath(new URL('../examples/rust/SOL001/vulnerable.rs', import.meta.url)), 'utf8');

const gate = (findings, blocking = findings.length) => ({
  verdict: blocking ? 'BLOCKED' : 'PASS', failOn: 'high', blocking, filesScanned: 2,
  summary: { total: findings.length, critical: 0, high: blocking, medium: 0, low: findings.length - blocking, info: 0 },
  findings, suppressed: [], warnings: ['w|1'], engine: { ast: 1, regex: 0 }, git: { commit: 'abcdef1234567890' },
});
const F = (over = {}) => ({ id: 'SOL001', title: 'Missing signer check (Anchor)', severity: 'high', category: 'access-control', file: 'programs/a,b.rs', line: 7, message: 'line1\nline2 100%', fix: 'fix: it', snippet: '', ...over });

test('annotations: errors for blocking, warnings otherwise, escaped per GitHub workflow-command rules', () => {
  const out = renderAnnotations(gate([F(), F({ severity: 'low', id: 'SOL018' }), F({ file: 'onchain://mainnet/X', line: 0, id: 'ONC002' })], 1));
  const lines = out.trim().split('\n');
  assert.equal(lines.length, 3);
  assert.equal(lines[0], '::error file=programs/a%2Cb.rs,title=SOL001 Missing signer check (Anchor) (high),line=7::line1%0Aline2 100%25%0AFix: fix: it');
  assert.match(lines[1], /^::warning file=/);
  assert.match(lines[2], /^::warning title=ONC002/); // no file for on-chain findings
  assert.equal(renderAnnotations(gate([])), '');
});

test('markdown summary: verdict, counts, findings table with escaped cells', () => {
  const md = renderGateMarkdown(gate([F({ title: 'a | b' })]));
  assert.match(md, /^## ⛔ Warden security gate: BLOCKED/);
  assert.match(md, /\*\*1\*\* finding\(s\) at or above \*\*high\*\*/);
  assert.match(md, /\| high \| SOL001 \| `programs\/a,b\.rs:7` \| a \\\| b \|/);
  assert.match(md, /- w\\\|1/);
  assert.match(md, /commit abcdef123456/);
  assert.match(renderGateMarkdown(gate([], 0)), /^## ✅ Warden security gate: PASS/);
});

test('check --sarif/--annotations/--summary/--json from a repo root use repo-relative paths', async () => {
  const repo = await mkdtemp(path.join(tmpdir(), 'warden-ci-'));
  try {
    await mkdir(path.join(repo, 'programs', 'p', 'src'), { recursive: true });
    await writeFile(path.join(repo, 'programs', 'p', 'src', 'lib.rs'), VULN_RS);
    let out = '';
    const io = { cwd: repo, stdout: { write: (s) => { out += s; } }, stderr: { write: () => {} } };
    const sarif = path.join(repo, 'w.sarif');
    const summary = path.join(repo, 'summary.md');
    const json = path.join(repo, 'g.json');
    await writeFile(summary, '# earlier step\n');
    const code = await main(['check', path.join(repo, 'programs'), '--no-report', '--annotations', '--sarif', sarif, '--summary', summary, '--json', json], io);
    assert.equal(code, 1);
    assert.match(out, /^::error file=programs\/p\/src\/lib\.rs,/m);
    const uri = JSON.parse(await readFile(sarif, 'utf8')).runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri;
    assert.equal(uri, 'programs/p/src/lib.rs');
    const md = await readFile(summary, 'utf8');
    assert.match(md, /^# earlier step\n## ⛔ Warden security gate: BLOCKED/); // appended, not overwritten
    assert.equal(JSON.parse(await readFile(json, 'utf8')).findings[0].file, 'p/src/lib.rs'); // JSON keeps target-relative paths
  } finally {
    await rm(repo, { recursive: true, force: true });
  }
});

test('action.yml and workflows pin every third-party action to a full commit SHA', () => {
  const files = ['action.yml', '.github/workflows/warden.yml', '.github/workflows/ci.yml'].map((f) => path.join(ROOT, f));
  for (const f of files) {
    assert.ok(existsSync(f), f);
    const uses = [...readFileSync(f, 'utf8').matchAll(/^\s*-?\s*uses:\s*(\S+)/gm)].map((m) => m[1]);
    for (const u of uses) {
      if (u.startsWith('./')) continue;
      assert.match(u, /^[\w.-]+\/[\w./-]+@[0-9a-f]{40}$/, `${path.basename(f)}: ${u} must be pinned to a commit SHA`);
    }
  }
});

test('action.yml passes inputs through env, never interpolated into run scripts', () => {
  const text = readFileSync(path.join(ROOT, 'action.yml'), 'utf8');
  const runBlocks = [...text.matchAll(/run: \|\n([\s\S]*?)(?=\n {4}- |\n*$)/g)].map((m) => m[1]);
  for (const block of runBlocks) assert.doesNotMatch(block, /\$\{\{\s*inputs\./, 'inputs must not be interpolated into run scripts');
});

test('docs/rules.md and the README rule tables are up to date (npm run docs --workspace backend)', async () => {
  const { spawnSync } = await import('node:child_process');
  const r = spawnSync(process.execPath, [fileURLToPath(new URL('../scripts/gen-docs.js', import.meta.url)), '--check'], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
});
