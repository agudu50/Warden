import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { rules, scanClient } from '../src/rules/client.js';

const FIXTURES = fileURLToPath(new URL('../examples/client/', import.meta.url));

test('there are 4 CLI rules with complete metadata', () => {
  assert.equal(rules.length, 4);
  for (const r of rules) {
    for (const k of ['id', 'title', 'severity', 'category', 'description', 'fix', 'falsePositives', 'falseNegatives']) {
      assert.ok(typeof r[k] === 'string' && r[k].length > 0, `${r.id} missing ${k}`);
    }
  }
});

for (const rule of rules) {
  const dir = path.join(FIXTURES, rule.id);
  test(`${rule.id} has fixtures`, () => {
    assert.ok(existsSync(dir));
    const files = readdirSync(dir);
    assert.ok(files.some((f) => f.startsWith('vulnerable')));
    assert.ok(files.some((f) => f.startsWith('safe')));
  });
  if (!existsSync(dir)) continue;
  for (const name of readdirSync(dir)) {
    const findings = scanClient(`${rule.id}/${name}`, readFileSync(path.join(dir, name), 'utf8'));
    test(`${rule.id}/${name}`, () => {
      if (name.startsWith('vulnerable')) {
        assert.ok(findings.some((f) => f.id === rule.id),
          `expected ${rule.id}, got: ${findings.map((f) => `${f.id}@${f.line}`).join(', ') || 'nothing'}`);
      } else {
        assert.deepEqual(findings.map((f) => `${f.id}@${f.line}: ${f.message}`), []);
      }
    });
  }
}

test('README rule table lists every CLI rule', () => {
  const readme = readFileSync(new URL('../README.md', import.meta.url), 'utf8');
  for (const r of rules) assert.ok(readme.includes(`| ${r.id} | ${r.severity} |`), `README missing ${r.id}`);
});

test('CLI001 reports both inline keys and redacts them', () => {
  const src = readFileSync(path.join(FIXTURES, 'CLI001', 'vulnerable.ts'), 'utf8');
  const hits = scanClient('a.ts', src).filter((f) => f.id === 'CLI001');
  assert.equal(hits.length, 2);
  for (const h of hits) assert.doesNotMatch(h.snippet, /174, 47|5KJvsngHeMpm/);
});

test('CLI004 reports the builder line for both vulnerable patterns', () => {
  const payout = readFileSync(path.join(FIXTURES, 'CLI004', 'vulnerable.ts'), 'utf8');
  const f = scanClient('a.ts', payout).filter((x) => x.id === 'CLI004');
  assert.ok(f.length >= 1);
  assert.match(f[0].message, /`(recipient|lamports)` from the request/);

  const blind = readFileSync(path.join(FIXTURES, 'CLI004', 'vulnerable_blind_sign.ts'), 'utf8');
  const b = scanClient('b.ts', blind).find((x) => x.id === 'CLI004');
  assert.match(b.message, /^Transaction\.from\(\.\.\.\) uses request input/);
  assert.equal(b.line, blind.split('\n').findIndex((l) => l.includes('Transaction.from(')) + 1);
});

test('CLI004 needs a sign/send call in the same function', () => {
  const src = `
app.post('/preview', (req, res) => {
  const tx = Transaction.from(Buffer.from(req.body.tx, 'base64'));
  res.json({ instructions: tx.instructions.length });
});`;
  assert.deepEqual(scanClient('a.ts', src), []);
});

test('CLI004 ignores JSON.parse (not a sanitizer)', () => {
  const src = `
export const handler = async (event) => {
  const body = JSON.parse(event.body);
  const tx = Transaction.from(Buffer.from(body.tx, 'base64'));
  tx.partialSign(feePayer);
  return { statusCode: 200 };
};`;
  assert.deepEqual(scanClient('a.ts', src).map((f) => f.id), ['CLI004']);
});

test('patterns inside comments and strings are ignored', () => {
  const src = `
// const c = new Connection('http://rpc.example.com');
/* skipPreflight: true */
const msg = "skipPreflight: true and Keypair.fromSecretKey([1,2])";
`;
  assert.deepEqual(scanClient('a.js', src), []);
});

test('test files only get CLI001', () => {
  const src = "new Connection('http://rpc.example.com'); send({ skipPreflight: true });";
  assert.equal(scanClient('src/rpc.ts', src).length, 2);
  for (const f of ['test/rpc.ts', 'src/rpc.test.ts', 'src/__tests__/rpc.tsx', 'app/rpc.spec.js']) {
    assert.deepEqual(scanClient(f, src), [], f);
  }
  const key = `Keypair.fromSecretKey(new Uint8Array([${Array.from({ length: 64 }, (_, i) => i).join(',')}]))`;
  assert.deepEqual(scanClient('test/keys.test.ts', key).map((f) => f.id), ['CLI001']);
});

test('CLI003 skips private and local hosts', () => {
  for (const host of ['localhost:8899', '127.0.0.1:8899', '10.0.0.5:8899', '192.168.1.2', '172.20.0.3', 'validator.local', 'host.docker.internal:8899']) {
    assert.deepEqual(scanClient('a.ts', `new Connection('http://${host}')`), [], host);
  }
  assert.equal(scanClient('a.ts', "new Connection('http://172.32.0.1')").length, 1); // outside 172.16/12
});
