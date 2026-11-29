import { test } from 'node:test';
import assert from 'node:assert/strict';
import { scannablePath, collectFiles, pastedFile, isZip, LIMITS } from '../src/lib/files.js';
import { filterFindings, sortFindings, parseSnippet, countBySeverity, categoriesOf } from '../src/lib/findings.js';

test('scannablePath keeps code and manifests, drops build output and binaries', () => {
  assert.equal(scannablePath('proj/programs/p/src/lib.rs'), 'proj/programs/p/src/lib.rs');
  assert.equal(scannablePath('proj\\app\\client.ts'), 'proj/app/client.ts');
  assert.equal(scannablePath('proj/package-lock.json'), 'proj/package-lock.json');
  assert.equal(scannablePath('proj/.env.local'), 'proj/.env.local');
  assert.equal(scannablePath('proj/node_modules/x/index.js'), null);
  assert.equal(scannablePath('proj/target/debug/a.rs'), null);
  assert.equal(scannablePath('proj/logo.png'), null);
  assert.equal(scannablePath('proj/types.d.ts'), null);
  assert.equal(scannablePath('proj/vendor.min.js'), null);
  assert.equal(scannablePath('../escape.rs'), null);
});

const file = (path, content, size = content.length) => ({ name: path.split('/').pop(), webkitRelativePath: path, size, text: async () => content });

test('collectFiles reads only scannable files and enforces size limits', async () => {
  const r = await collectFiles([
    file('p/lib.rs', 'fn main() {}'),
    file('p/img.png', 'x'),
    file('p/node_modules/a/index.js', 'x'),
    file('p/huge.rs', 'x', LIMITS.maxFileBytes + 1),
  ]);
  assert.deepEqual(r.files, [{ path: 'p/lib.rs', content: 'fn main() {}' }]);
  assert.deepEqual(r.skipped, [{ path: 'p/huge.rs', reason: 'larger than 2 MB' }]);
});

test('pastedFile and isZip', () => {
  assert.deepEqual(pastedFile('rust', 'x'), { path: 'pasted/lib.rs', content: 'x' });
  assert.equal(pastedFile('env', 'A=1').path, '.env');
  assert.equal(pastedFile('nope', 'x').path, 'pasted/lib.rs');
  assert.ok(isZip({ name: 'repo.ZIP', type: '' }));
  assert.ok(!isZip({ name: 'lib.rs', type: 'text/plain' }));
});

const F = [
  { id: 'SOL001', severity: 'high', category: 'access-control', file: 'b.rs', line: 3, title: 'Missing signer', message: 'admin' },
  { id: 'PKG001', severity: 'critical', category: 'supply-chain', file: 'package-lock.json', line: 9, title: 'Compromised web3', message: 'x', ai: { verdict: 'likely_true_positive' } },
  { id: 'SOL018', severity: 'low', category: 'error-handling', file: 'a.rs', line: 1, title: 'unwrap', message: 'y', ai: { verdict: 'likely_false_positive' } },
];

test('filterFindings by severity, text, category and AI verdict', () => {
  assert.deepEqual(filterFindings(F, { severities: new Set(['high', 'critical']) }).map((f) => f.id), ['SOL001', 'PKG001']);
  assert.deepEqual(filterFindings(F, { query: 'WEB3' }).map((f) => f.id), ['PKG001']);
  assert.deepEqual(filterFindings(F, { category: 'error-handling' }).map((f) => f.id), ['SOL018']);
  assert.deepEqual(filterFindings(F, { aiVerdict: 'likely_false_positive' }).map((f) => f.id), ['SOL018']);
  assert.deepEqual(filterFindings(F, { aiVerdict: 'none' }).map((f) => f.id), ['SOL001']);
  assert.equal(filterFindings(F, {}).length, 3);
});

test('sortFindings by severity, file and id, both directions', () => {
  assert.deepEqual(sortFindings(F).map((f) => f.id), ['PKG001', 'SOL001', 'SOL018']);
  assert.deepEqual(sortFindings(F, { key: 'severity', dir: 'desc' }).map((f) => f.id), ['SOL018', 'SOL001', 'PKG001']);
  assert.deepEqual(sortFindings(F, { key: 'file' }).map((f) => f.file), ['a.rs', 'b.rs', 'package-lock.json']);
  assert.deepEqual(sortFindings(F, { key: 'id', dir: 'desc' }).map((f) => f.id), ['SOL018', 'SOL001', 'PKG001']);
});

test('parseSnippet marks the highlighted line', () => {
  const lines = parseSnippet('  21 | #[account(mut)]\n> 22 |     pub admin: AccountInfo<\'info>,\n  23 | }');
  assert.deepEqual(lines.map((l) => [l.highlight, l.line]), [[false, 21], [true, 22], [false, 23]]);
  assert.equal(lines[1].text, "    pub admin: AccountInfo<'info>,");
  assert.deepEqual(parseSnippet(''), []);
});

test('countBySeverity and categoriesOf', () => {
  assert.deepEqual(countBySeverity(F), { critical: 1, high: 1, medium: 0, low: 1, info: 0 });
  assert.deepEqual(categoriesOf(F), ['access-control', 'error-handling', 'supply-chain']);
});
