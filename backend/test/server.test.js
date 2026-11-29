import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import { readFileSync } from 'node:fs';
import { deflateRawSync } from 'node:zlib';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { createWardenServer } from '../src/server.js';
import { readZip, ZipError } from '../src/zip.js';
import { UPGRADEABLE_LOADER, parsePubkey } from '../src/solana.js';

const VULN_RS = readFileSync(fileURLToPath(new URL('../examples/rust/SOL001/vulnerable.rs', import.meta.url)), 'utf8');
const SAFE_RS = readFileSync(fileURLToPath(new URL('../examples/rust/SOL001/safe.rs', import.meta.url)), 'utf8');

/** Build a zip in memory. entries: [{name, data, method?: 0|8, size?: lie about size}] */
function makeZip(entries) {
  const locals = [];
  const centrals = [];
  let offset = 0;
  for (const e of entries) {
    const name = Buffer.from(e.name, 'utf8');
    const raw = Buffer.from(e.data);
    const method = e.method ?? 8;
    const comp = method === 8 ? deflateRawSync(raw) : raw;
    const size = e.size ?? raw.length;
    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0); lh.writeUInt16LE(20, 4); lh.writeUInt16LE(0x800, 6); lh.writeUInt16LE(method, 8);
    lh.writeUInt32LE(comp.length, 18); lh.writeUInt32LE(size, 22); lh.writeUInt16LE(name.length, 26);
    const ch = Buffer.alloc(46);
    ch.writeUInt32LE(0x02014b50, 0); ch.writeUInt16LE(20, 4); ch.writeUInt16LE(20, 6); ch.writeUInt16LE(0x800, 8);
    ch.writeUInt16LE(method, 10); ch.writeUInt32LE(comp.length, 20); ch.writeUInt32LE(size, 24); ch.writeUInt16LE(name.length, 28);
    ch.writeUInt32LE(offset, 42);
    locals.push(lh, name, comp);
    centrals.push(ch, name);
    offset += 30 + name.length + comp.length;
  }
  const cd = Buffer.concat(centrals);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0); eocd.writeUInt16LE(entries.length, 8); eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cd.length, 12); eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, cd, eocd]);
}

// ---------------------------------------------------------------------------
// zip reader
// ---------------------------------------------------------------------------

test('readZip: deflate and stored entries, directories and filters', () => {
  const zip = makeZip([
    { name: 'proj/', data: '', method: 0 },
    { name: 'proj/lib.rs', data: VULN_RS },
    { name: 'proj/Cargo.toml', data: '[package]\nname="p"\n', method: 0 },
    { name: 'proj/logo.png', data: 'binary' },
  ]);
  const { files, skipped } = readZip(zip, { wanted: (p) => !p.endsWith('.png') });
  assert.deepEqual(files.map((f) => f.path), ['proj/lib.rs', 'proj/Cargo.toml']);
  assert.equal(files[0].content, VULN_RS);
  assert.deepEqual(skipped, []);
});

test('readZip: zip bombs and lying headers are stopped', () => {
  const bomb = makeZip([{ name: 'a.rs', data: 'x'.repeat(3 * 1024 * 1024) }]);
  assert.match(readZip(bomb).skipped[0].reason, /larger than/);
  // header claims 10 bytes but the data inflates to 1 MB
  const liar = makeZip([{ name: 'a.rs', data: 'y'.repeat(1024 * 1024), size: 10 }]);
  assert.match(readZip(liar).skipped[0].reason, /expands beyond its declared size/);
  const many = makeZip(Array.from({ length: 5 }, (_, i) => ({ name: `f${i}.rs`, data: 'x'.repeat(1000) })));
  assert.throws(() => readZip(many, { limits: { maxTotalBytes: 3000 } }), /expands beyond 3000 bytes/);
  assert.throws(() => readZip(many, { limits: { maxEntries: 3 } }), /too many entries/);
  assert.throws(() => readZip(Buffer.from('not a zip at all, definitely not')), ZipError);
});

// ---------------------------------------------------------------------------
// HTTP server
// ---------------------------------------------------------------------------

let server;
let base;
let projectDir;
let clientDir;

function rpcFetch() {
  const PD = '4Ec7ZxZS6Sbdg5UGSLHbAnM7GQHp2eFd4KYWRexAipQT';
  const prog = Buffer.alloc(36); prog.writeUInt32LE(2, 0); Buffer.from(parsePubkey(PD)).copy(prog, 4);
  const pd = Buffer.alloc(45); pd.writeUInt32LE(3, 0); pd.writeBigUInt64LE(9n, 4);
  const accounts = { JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4: [UPGRADEABLE_LOADER, true, prog], [PD]: [UPGRADEABLE_LOADER, false, pd] };
  return async (_u, init) => {
    const req = JSON.parse(init.body);
    if (req.method === 'getBlockTime') return { ok: true, status: 200, json: async () => ({ result: 1700000000 }) };
    const a = accounts[req.params[0]];
    return { ok: true, status: 200, json: async () => ({ result: { value: a ? { owner: a[0], executable: a[1], data: [a[2].toString('base64'), 'base64'] } : null } }) };
  };
}

before(async () => {
  projectDir = await mkdtemp(path.join(tmpdir(), 'warden-srv-proj-'));
  await writeFile(path.join(projectDir, 'lib.rs'), SAFE_RS);
  clientDir = await mkdtemp(path.join(tmpdir(), 'warden-srv-client-'));
  await mkdir(path.join(clientDir, 'assets'));
  await writeFile(path.join(clientDir, 'index.html'), '<!doctype html><title>landing</title><div id="root"></div>');
  await mkdir(path.join(clientDir, 'app'));
  await writeFile(path.join(clientDir, 'app', 'index.html'), '<!doctype html><title>dashboard</title><div id="root"></div>');
  await writeFile(path.join(clientDir, 'assets', 'app.js'), 'console.log(1)');
  server = createWardenServer({ projectDir, clientDir, fetch: rpcFetch(), maxBodyBytes: 2 * 1024 * 1024 });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
  await new Promise((r) => server.close(r));
  await rm(projectDir, { recursive: true, force: true });
  await rm(clientDir, { recursive: true, force: true });
});

/** Raw request so tests can set Host/Origin headers that fetch() would refuse. */
function raw(method, p, { headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request(`${base}${p}`, { method, headers }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json = null;
        try { json = JSON.parse(text); } catch { /* not json */ }
        resolve({ status: res.statusCode, headers: res.headers, text, json });
      });
    });
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}
const postJson = (p, obj, headers = {}) => raw('POST', p, { headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify(obj) });

test('GET /api/health and /api/rules', async () => {
  const h = await raw('GET', '/api/health');
  assert.equal(h.status, 200);
  assert.equal(h.json.ok, true);
  assert.equal(h.json.project, projectDir);
  assert.equal(h.headers['x-content-type-options'], 'nosniff');
  assert.match(h.headers['content-security-policy'], /default-src 'self'/);
  const r = await raw('GET', '/api/rules');
  assert.ok(r.json.rules.length >= 38);
  assert.ok(r.json.rules.some((x) => x.id === 'ONC002'));
});

test('POST /api/scan with JSON files: BLOCKED, findings, SARIF; nothing touches disk', async () => {
  const r = await postJson('/api/scan', {
    files: [
      { path: 'proj/programs/p/src/lib.rs', content: VULN_RS },
      { path: 'proj/node_modules/x/index.js', content: 'skipped' },
      { path: '../../etc/passwd.rs', content: 'x' },
      { path: 'proj/README.md', content: '# hi' },
    ],
    options: { failOn: 'high' },
  });
  assert.equal(r.status, 200, r.text);
  assert.equal(r.json.verdict, 'BLOCKED');
  assert.equal(r.json.findings[0].id, 'SOL001');
  assert.equal(r.json.findings[0].file, 'proj/programs/p/src/lib.rs');
  assert.equal(r.json.filesScanned, 1);
  assert.ok(r.json.skipped.some((s) => s.reason === 'invalid path'));
  assert.equal(JSON.parse(r.json.sarif).runs[0].results[0].ruleId, 'SOL001');

  const pass = await postJson('/api/scan', { files: [{ path: 'lib.rs', content: VULN_RS }], options: { failOn: 'critical' } });
  assert.equal(pass.json.verdict, 'PASS');
});

test('POST /api/scan with a zip', async () => {
  const zip = makeZip([{ name: 'repo/programs/p/src/lib.rs', data: VULN_RS }, { name: 'repo/target/x.rs', data: VULN_RS }]);
  const r = await raw('POST', '/api/scan?failOn=high', { headers: { 'content-type': 'application/zip' }, body: zip });
  assert.equal(r.status, 200, r.text);
  assert.equal(r.json.source, 'zip');
  assert.equal(r.json.filesScanned, 1); // target/ skipped
  assert.equal(r.json.verdict, 'BLOCKED');

  const bad = await raw('POST', '/api/scan', { headers: { 'content-type': 'application/zip' }, body: Buffer.from('nope'.repeat(10)) });
  assert.equal(bad.status, 400);
  assert.match(bad.json.error, /not a zip/);
});

test('POST /api/scan input validation', async () => {
  assert.equal((await raw('POST', '/api/scan', { headers: { 'content-type': 'text/plain' }, body: 'x' })).status, 415);
  assert.equal((await raw('POST', '/api/scan', { headers: { 'content-type': 'application/json' }, body: '{bad' })).status, 400);
  assert.equal((await postJson('/api/scan', { files: 'nope' })).status, 400);
  assert.equal((await postJson('/api/scan', { files: [{ path: 'a.rs', content: 1 }] })).status, 400);
  assert.equal((await postJson('/api/scan', { files: [{ path: 'a.png', content: 'x' }] })).status, 400);
  assert.equal((await postJson('/api/scan', { files: [{ path: 'a.rs', content: 'x' }], options: { failOn: 'severe' } })).status, 400);
  const big = await raw('POST', '/api/scan', { headers: { 'content-type': 'application/json' }, body: 'x'.repeat(3 * 1024 * 1024) });
  assert.equal(big.status, 413);
});

test('security: foreign Host (DNS rebinding) and cross-site requests are rejected', async () => {
  const rebind = await raw('GET', '/api/health', { headers: { host: 'evil.example.com' } });
  assert.equal(rebind.status, 403);
  const cross = await postJson('/api/scan', { files: [{ path: 'a.rs', content: 'x' }] }, { origin: 'https://evil.example.com' });
  assert.equal(cross.status, 403);
  assert.match(cross.json.error, /cross-origin/);
  const site = await raw('GET', '/api/health', { headers: { 'sec-fetch-site': 'cross-site' } });
  assert.equal(site.status, 403);
  const opaque = await raw('GET', '/api/health', { headers: { origin: 'null' } });
  assert.equal(opaque.status, 403);
  const same = await raw('GET', '/api/health', { headers: { origin: base } });
  assert.equal(same.status, 200);
});

test('POST /api/check runs the gate on the project and writes an audit report', async () => {
  const r = await postJson('/api/check', {});
  assert.equal(r.status, 200, r.text);
  assert.equal(r.json.verdict, 'PASS');
  assert.equal(r.json.gate, 'dashboard');
  assert.ok(r.json.reportPath.endsWith('-dashboard.json'));

  const list = await raw('GET', '/api/reports');
  assert.equal(list.json.reports.length, 1);
  assert.equal(list.json.reports[0].verdict, 'PASS');
  const one = await raw('GET', `/api/reports/${list.json.reports[0].name}`);
  assert.equal(one.json.gate, 'dashboard');
  assert.equal((await raw('GET', '/api/reports/..%2F..%2Fsecret.json')).status, 400);
  assert.equal((await raw('GET', '/api/reports/missing.json')).status, 404);
});

test('GET /api/program/:address', async () => {
  const r = await raw('GET', '/api/program/JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4?network=devnet');
  assert.equal(r.status, 200, r.text);
  assert.equal(r.json.network, 'devnet');
  assert.equal(r.json.upgradeable, false);
  assert.deepEqual(r.json.findings.map((f) => f.id), ['ONC001']);
  assert.equal((await raw('GET', '/api/program/not-an-address')).status, 422);
  assert.equal((await raw('GET', '/api/program/JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4?network=moon')).status, 400);
});

test('static client: files, SPA fallback, traversal blocked, method checks', async () => {
  const index = await raw('GET', '/');
  assert.equal(index.status, 200);
  assert.match(index.headers['content-type'], /text\/html/);
  assert.match((await raw('GET', '/assets/app.js')).headers['cache-control'], /immutable/);
  assert.match(index.text, /landing/); // the landing page is the home page
  for (const p of ['/app', '/app/', '/app/some/route']) assert.match((await raw('GET', p)).text, /dashboard/, p);
  assert.match((await raw('GET', '/application')).text, /landing/); // not under /app/
  assert.match((await raw('GET', '/some/client/route')).text, /landing/); // fallback
  assert.equal((await raw('GET', '/missing.js')).status, 404);
  assert.equal((await raw('GET', '/..%2f..%2fetc%2fpasswd')).status, 404);
  assert.equal((await raw('POST', '/index.html')).status, 405);
  assert.equal((await raw('DELETE', '/api/scan')).status, 405);
  assert.equal((await raw('GET', '/api/nope')).status, 404);
});

test('dashboard not built yet: helpful 503', async () => {
  const s = createWardenServer({ projectDir, clientDir: path.join(clientDir, 'nope') });
  await new Promise((r) => s.listen(0, '127.0.0.1', r));
  try {
    const res = await fetch(`http://127.0.0.1:${s.address().port}/`);
    assert.equal(res.status, 503);
    assert.match(await res.text(), /npm run build --workspace client/);
  } finally {
    await new Promise((r) => s.close(r));
  }
});
