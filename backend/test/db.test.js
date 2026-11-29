import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, rm, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { randomBytes } from 'node:crypto';
import {
  attestationsForProject, cleanRemote, describeUrl, getExplanation, getStoredReport, listExplanations, listReports,
  migrate, migrationStatus, normalizeUrl, openConfiguredDb, openDb, parseDotEnv, projectIdentity, pushReports,
  reportStats, resolveEnv, sanitizeReport, saveAttestations, saveExplanation, saveReport, upsertProject,
} from '../src/db.js';
import { validateConfig } from '../src/config.js';
import { runCheck } from '../src/gate.js';
import { main } from '../src/cli.js';

async function tempDir(files = {}) {
  const dir = await mkdtemp(path.join(tmpdir(), 'warden-db-'));
  for (const [rel, content] of Object.entries(files)) {
    await mkdir(path.dirname(path.join(dir, rel)), { recursive: true });
    await writeFile(path.join(dir, rel), content);
  }
  return dir;
}

// ---------------------------------------------------------------------------
// Pure helpers
// ---------------------------------------------------------------------------

test('parseDotEnv and resolveEnv read only the requested variable', async () => {
  assert.deepEqual(parseDotEnv('# c\nA=1\nexport B="two words"\nC=\'x#y\'\nD=val # comment\nbad line\n'), { A: '1', B: 'two words', C: 'x#y', D: 'val' });
  const dir = await tempDir({ '.env': 'DATABASE_URL=postgres://u:p@h/db\nOTHER=secret\n' });
  try {
    assert.equal(resolveEnv('DATABASE_URL', { env: {}, dir }), 'postgres://u:p@h/db');
    assert.equal(resolveEnv('DATABASE_URL', { env: { DATABASE_URL: 'postgres://env/x' }, dir }), 'postgres://env/x');
    assert.equal(resolveEnv('MISSING', { env: {}, dir }), null);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('normalizeUrl asks for verify-full; describeUrl hides credentials', () => {
  assert.match(normalizeUrl('postgresql://u:p@ep-x.neon.tech/neondb?sslmode=require&channel_binding=require'), /sslmode=verify-full&channel_binding=require/);
  assert.match(normalizeUrl('postgres://u:p@ep-x.neon.tech/db'), /sslmode=verify-full/);
  assert.match(normalizeUrl('postgres://u:p@h/db?sslmode=disable'), /sslmode=disable/);
  assert.doesNotMatch(normalizeUrl('postgres://u:p@localhost/db'), /sslmode/);
  assert.throws(() => normalizeUrl('mysql://h/db'), /postgres/);
  assert.equal(describeUrl('postgres://user:hunter2@ep-x.neon.tech/neondb?sslmode=require'), 'ep-x.neon.tech/neondb');
});

test('projectIdentity: same repo hashes the same, without credentials', () => {
  const a = projectIdentity('/a/warden', { remote: 'https://x-token:ghp_secret@github.com/Org/Warden.git' });
  const b = projectIdentity('/b/elsewhere', { remote: 'https://github.com/org/warden' });
  assert.equal(a.key, b.key);
  assert.match(a.key, /^[0-9a-f]{64}$/);
  assert.equal(a.name, 'warden');
  assert.equal(cleanRemote('https://tok@github.com/o/r.git'), 'https://github.com/o/r');
  assert.notEqual(projectIdentity('/a/one', { remote: null }).key, projectIdentity('/a/two', { remote: null }).key);
});

test('sanitizeReport removes absolute local paths', () => {
  const s = sanitizeReport({ target: 'C:\\Users\\me\\proj', config: '/home/me/proj/warden.config.json', ignoreFile: null, reportPath: '/home/me/proj/.warden/reports/r.json', verdict: 'PASS' });
  assert.deepEqual(s, { target: 'proj', config: 'warden.config.json', ignoreFile: null, reportPath: 'r.json', verdict: 'PASS' });
});

test('config: database section', () => {
  assert.deepEqual(validateConfig({}).database, { enabled: false, urlEnv: 'DATABASE_URL', migrateUrlEnv: 'DATABASE_URL_UNPOOLED' });
  assert.equal(validateConfig({ database: { enabled: true, urlEnv: 'NEON_URL' } }).database.urlEnv, 'NEON_URL');
  assert.throws(() => validateConfig({ database: { urlEnv: 'postgres://u:p@h/db' } }), /environment variable name/);
  assert.throws(() => validateConfig({ database: { url: 'x' } }), /database\.url/);
});

test('openConfiguredDb: null when disabled, clear error when the URL is missing', async () => {
  assert.equal(await openConfiguredDb({ enabled: false }), null);
  await assert.rejects(openConfiguredDb({ enabled: true, urlEnv: 'NOPE_URL', migrateUrlEnv: 'NOPE_URL2' }, { env: {} }), /NOPE_URL is not set/);
});

// ---------------------------------------------------------------------------
// With a fake driver: SQL shape and error handling
// ---------------------------------------------------------------------------

function fakePg(handler) {
  const calls = [];
  class Pool {
    constructor(cfg) { this.cfg = cfg; calls.push({ cfg }); }
    on() {}
    async query(text, params) { calls.push({ text, params }); return handler(text, params); }
    async connect() { return { query: async (text, params) => { calls.push({ text, params, tx: true }); return handler(text, params); }, release() {} }; }
    async end() { calls.push({ end: true }); }
  }
  return { pg: { Pool }, calls };
}

test('openDb wraps driver errors with the host only, and rolls back failed transactions', async () => {
  const { pg, calls } = fakePg((text) => {
    if (text.startsWith('boom')) throw new Error('relation does not exist');
    return { rows: [], rowCount: 0 };
  });
  const db = await openDb('postgres://user:hunter2@ep-x.neon.tech/db?sslmode=require', { pg });
  assert.match(calls[0].cfg.connectionString, /sslmode=verify-full/);
  await assert.rejects(db.query('boom'), (e) => /database ep-x\.neon\.tech\/db: relation does not exist/.test(e.message) && !/hunter2/.test(e.message));
  await assert.rejects(db.transaction(async (tx) => { await tx.query('insert'); await tx.query('boom'); }));
  assert.deepEqual(calls.filter((c) => c.tx).map((c) => c.text), ['begin', 'insert', 'boom', 'rollback']);
  await db.close();
});

test('gate: a database failure is a warning and the verdict is unchanged', async () => {
  const dir = await tempDir({
    'lib.rs': await readFile(new URL('../examples/rust/SOL001/vulnerable.rs', import.meta.url), 'utf8'),
    'warden.config.json': JSON.stringify({ database: { enabled: true } }),
  });
  try {
    const openDb = async () => { throw new Error('connection refused'); };
    const g = await runCheck({ target: dir, openDb });
    assert.equal(g.verdict, 'BLOCKED');
    assert.deepEqual(g.database, { stored: false, where: null });
    assert.ok(g.warnings.includes('Report not stored in the database: connection refused'));
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('warden db refuses when the database is off', async () => {
  const dir = await tempDir({ 'warden.config.json': '{}' });
  try {
    let err = '';
    const io = { stdout: { write: () => {} }, stderr: { write: (s) => { err += s; } } };
    assert.equal(await main(['db', 'status', dir], io), 2);
    assert.match(err, /the database is off/);
    assert.equal(await main(['db', 'nope', dir], io), 2);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// Live: only with WARDEN_TEST_DATABASE_URL (a direct, non-pooled URL). Runs in
// a throwaway schema that is dropped afterwards.
// ---------------------------------------------------------------------------

const LIVE = process.env.WARDEN_TEST_DATABASE_URL;

test('live Postgres: migrate, store and read back reports, explanations, attestations', { skip: !LIVE && 'set WARDEN_TEST_DATABASE_URL to run' }, async () => {
  const schema = `warden_test_${randomBytes(4).toString('hex')}`;
  const admin = await openDb(LIVE, { max: 1 });
  await admin.query(`create schema ${schema}`);
  const url = new URL(LIVE);
  url.searchParams.set('options', `-c search_path=${schema}`);
  const db = await openDb(url.toString(), { max: 2 });
  const dir = await tempDir();
  try {
    let r = await migrate(db);
    assert.deepEqual(r, { applied: ['001_init.sql'], already: [] });
    r = await migrate(db);
    assert.deepEqual(r, { applied: [], already: ['001_init.sql'] });
    assert.deepEqual(await migrationStatus(db), { applied: ['001_init.sql'], pending: [] });

    const projectId = await upsertProject(db, projectIdentity(dir, { remote: 'https://github.com/o/r' }));
    assert.equal(await upsertProject(db, projectIdentity(dir, { remote: 'https://github.com/o/r.git' })), projectId);

    const mk = (i, verdict) => ({
      gate: 'check', verdict, failOn: 'high', timestamp: new Date(Date.UTC(2026, 10, i)).toISOString(), target: '/home/me/r',
      git: { commit: `c${i}`, branch: 'main', dirty: false }, summary: { critical: 0, high: verdict === 'BLOCKED' ? 1 : 0, medium: 0, low: 0, info: 0, total: verdict === 'BLOCKED' ? 1 : 0 },
      deploy: null, findings: [],
    });
    await mkdir(path.join(dir, 'reports'));
    for (const [i, v] of [[1, 'PASS'], [2, 'BLOCKED'], [3, 'PASS']]) {
      await writeFile(path.join(dir, 'reports', `r${i}.json`), JSON.stringify(mk(i, v)));
    }
    await writeFile(path.join(dir, 'reports', 'junk.json'), 'not json');
    assert.deepEqual(await pushReports(db, projectId, path.join(dir, 'reports')), { stored: 3, skipped: ['junk.json'] });
    assert.equal((await pushReports(db, projectId, path.join(dir, 'reports'))).stored, 3); // idempotent upsert

    const list = await listReports(db, projectId, { limit: 2 });
    assert.deepEqual(list.map((x) => x.name), ['r3.json', 'r2.json']);
    assert.deepEqual(list[1].summary.high, 1);
    assert.deepEqual((await listReports(db, projectId, { before: list[1].ranAt })).map((x) => x.name), ['r1.json']);
    const stats = await reportStats(db, projectId);
    assert.equal(stats.runs, 3);
    assert.equal(stats.blocked, 1);
    assert.equal((await getStoredReport(db, projectId, 'r2.json')).target, 'r'); // sanitized

    const bytes = await readFile(path.join(dir, 'reports', 'r2.json'));
    const { createHash } = await import('node:crypto');
    const reportHash = createHash('sha256').update(bytes).digest('hex');
    const att = { address: 'PDA1', scanner: 'Wallet1', reportHash, targetHash: 'ab'.repeat(32), counts: { critical: 0, high: 1, medium: 0, low: 0, info: 0 }, createdAt: '2026-11-02T00:00:00.000Z' };
    await saveAttestations(db, { network: 'devnet', programId: 'Prog', attestations: [att], signature: 'sig1' });
    await saveAttestations(db, { network: 'devnet', programId: 'Prog', attestations: [att] }); // keeps the signature
    await saveAttestations(db, { network: 'mainnet', programId: 'Prog', attestations: [att] }); // same PDA, other network
    const atts = await attestationsForProject(db, projectId);
    assert.deepEqual(atts.map((a) => [a.network, a.report, a.signature]).sort(), [['devnet', 'r2.json', 'sig1'], ['mainnet', 'r2.json', null]]);

    const programs = [{ name: 'pools', explanation: { overallRisk: 'high', functions: [{ ai: { attack_paths: [{ drains_funds: true }, { drains_funds: false }] } }], exploitChains: [{ drains_funds: true }] } }];
    const saved = await saveExplanation(db, projectId, { ai: { provider: 'anthropic', model: 'claude-opus-5-5' }, programs });
    const ex = await listExplanations(db, projectId);
    assert.deepEqual(ex.map((x) => [x.id, x.overallRisk, x.drainPaths, x.programs]), [[saved.id, 'high', 2, 1]]);
    assert.equal((await getExplanation(db, projectId, saved.id)).programs[0].name, 'pools');
  } finally {
    await db.close();
    await admin.query(`drop schema ${schema} cascade`);
    await admin.close();
    await rm(dir, { recursive: true, force: true });
  }
});
