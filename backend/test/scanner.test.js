import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { scanPath, scanSource, classifyFile, allRules } from '../src/scanner.js';
import { defineRule, makeFinding, compareFindings, summarize, severityAtLeast } from '../src/finding.js';

async function tempDir() {
  return mkdtemp(path.join(tmpdir(), 'warden-test-'));
}

test('classifyFile routes files to rule sets', () => {
  assert.equal(classifyFile('programs/vault/src/lib.rs'), 'rust');
  assert.equal(classifyFile('package.json'), 'package');
  assert.equal(classifyFile('a/package-lock.json'), 'package');
  assert.equal(classifyFile('yarn.lock'), 'package');
  assert.equal(classifyFile('pnpm-lock.yaml'), 'package');
  assert.equal(classifyFile('Cargo.toml'), 'package');
  assert.equal(classifyFile('Cargo.lock'), 'package');
  assert.equal(classifyFile('.env'), 'package');
  assert.equal(classifyFile('.env.local'), 'package');
  assert.equal(classifyFile('app/client.ts'), 'client');
  assert.equal(classifyFile('app/App.tsx'), 'client');
  assert.equal(classifyFile('types.d.ts'), null);
  assert.equal(classifyFile('bundle.min.js'), null);
  assert.equal(classifyFile('README.md'), null);
  assert.equal(classifyFile('deployer.json'), 'package'); // keypair check (PKG010)
});

test('empty directory returns 0 findings', async () => {
  const dir = await tempDir();
  try {
    const result = await scanPath(dir);
    assert.equal(result.filesScanned, 0);
    assert.deepEqual(result.findings, []);
    assert.deepEqual(result.skipped, []);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('walks supported files, skips node_modules/target, uses posix relative paths', async () => {
  const dir = await tempDir();
  try {
    await mkdir(path.join(dir, 'programs', 'p', 'src'), { recursive: true });
    await mkdir(path.join(dir, 'node_modules', 'x'), { recursive: true });
    await mkdir(path.join(dir, 'target'), { recursive: true });
    await writeFile(path.join(dir, 'programs', 'p', 'src', 'lib.rs'), 'fn main() {}');
    await writeFile(path.join(dir, 'package.json'), '{}');
    await writeFile(path.join(dir, 'README.md'), '# hi');
    await writeFile(path.join(dir, 'node_modules', 'x', 'index.js'), '');
    await writeFile(path.join(dir, 'target', 'gen.rs'), '');
    const result = await scanPath(dir);
    assert.equal(result.filesScanned, 2);
    assert.deepEqual(result.findings, []);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('scanning a single file works', async () => {
  const dir = await tempDir();
  try {
    const file = path.join(dir, 'lib.rs');
    await writeFile(file, 'fn main() {}');
    const result = await scanPath(file);
    assert.equal(result.filesScanned, 1);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

const CONTRACT_DIR = new URL('../../smart-contract/', import.meta.url);

test('the warden-attest program passes its own scanner with zero findings', { skip: !existsSync(CONTRACT_DIR) && 'smart-contract/ not present' }, async () => {
  const result = await scanPath(fileURLToPath(CONTRACT_DIR));
  assert.ok(result.filesScanned >= 3, 'expected lib.rs, Cargo.toml and the program Cargo.toml');
  assert.deepEqual(result.findings.map((f) => `${f.id} ${f.file}:${f.line} ${f.message}`), []);
});

test('missing path raises a clear error', async () => {
  await assert.rejects(scanPath(path.join(tmpdir(), 'does-not-exist-warden')), /path not found/);
});

test('scanSource ignores unknown file types', () => {
  assert.deepEqual(scanSource({ file: 'notes.txt', source: 'x' }), []);
  assert.deepEqual(scanSource({ file: 'lib.rs', source: 'fn main() {}' }), []);
});

test('allRules are well-formed with unique IDs', () => {
  for (const rule of allRules()) defineRule(rule);
  const ids = allRules().map((r) => r.id);
  assert.equal(new Set(ids).size, ids.length);
  assert.ok(ids.includes('SOL001'));
});

// --- Finding helpers -------------------------------------------------------

const RULE = defineRule({
  id: 'TEST001', title: 'Test rule', severity: 'medium', category: 'test',
  description: 'desc', fix: 'fix it',
});

test('defineRule rejects incomplete or invalid rules', () => {
  assert.throws(() => defineRule({ id: 'X', title: 't', severity: 'high', category: 'c', description: 'd' }), /fix/);
  assert.throws(() => defineRule({ ...RULE, severity: 'severe' }), /invalid severity/);
});

test('makeFinding fills defaults from the rule', () => {
  const f = makeFinding(RULE, { file: 'a.rs', line: 3 });
  assert.deepEqual(f, {
    id: 'TEST001', title: 'Test rule', severity: 'medium', category: 'test',
    file: 'a.rs', line: 3, message: 'desc', fix: 'fix it', snippet: '',
  });
  assert.equal(makeFinding(RULE, { file: 'a.rs', severity: 'critical' }).severity, 'critical');
  assert.throws(() => makeFinding(RULE, { file: 'a.rs', severity: 'bad' }));
});

test('compareFindings sorts by severity, then file and line', () => {
  const list = [
    makeFinding(RULE, { file: 'b.rs', line: 1 }),
    makeFinding(RULE, { file: 'a.rs', line: 9, severity: 'low' }),
    makeFinding(RULE, { file: 'a.rs', line: 5 }),
    makeFinding(RULE, { file: 'z.rs', line: 1, severity: 'critical' }),
  ].sort(compareFindings);
  assert.deepEqual(list.map((f) => `${f.severity}:${f.file}:${f.line}`), [
    'critical:z.rs:1', 'medium:a.rs:5', 'medium:b.rs:1', 'low:a.rs:9',
  ]);
  assert.deepEqual(summarize(list), { total: 4, critical: 1, high: 0, medium: 2, low: 1, info: 0 });
});

test('severityAtLeast', () => {
  assert.equal(severityAtLeast('critical', 'high'), true);
  assert.equal(severityAtLeast('high', 'high'), true);
  assert.equal(severityAtLeast('medium', 'high'), false);
  assert.throws(() => severityAtLeast('nope', 'high'));
});
