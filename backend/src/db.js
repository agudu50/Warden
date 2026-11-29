/**
 * Postgres (Neon) history store: gate reports, AI explanations, attestations.
 *
 * Opt-in with `"database": {"enabled": true}` in warden.config.json. The
 * connection string comes from an environment variable (`database.urlEnv`,
 * default DATABASE_URL; migrations use `database.migrateUrlEnv`, default
 * DATABASE_URL_UNPOOLED, because Neon's pooled endpoint runs PgBouncer in
 * transaction mode). When the variable isn't set, Warden reads just that
 * variable from a `.env` file next to the config; nothing else in the file is
 * loaded. The `pg` driver is imported only when the database is used.
 *
 * Storing is best-effort: a database problem becomes a warning and never
 * changes a gate verdict. Absolute local paths are removed from stored
 * reports; the report file on disk (and its hash) is left untouched.
 */
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { readdir, readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const MIGRATIONS_DIR = fileURLToPath(new URL('../db/migrations/', import.meta.url));

export class DbError extends Error {}

const sha256hex = (data) => createHash('sha256').update(data).digest('hex');

// ---------------------------------------------------------------------------
// Connection
// ---------------------------------------------------------------------------

/** Parse KEY=VALUE lines (optional quotes, # comments). */
export function parseDotEnv(text) {
  const out = {};
  for (const raw of text.split(/\r?\n/)) {
    const m = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$/.exec(raw);
    if (!m || raw.trimStart().startsWith('#')) continue;
    let v = m[2];
    if (/^(['"]).*\1$/.test(v)) v = v.slice(1, -1);
    else v = v.replace(/\s+#.*$/, '');
    out[m[1]] = v;
  }
  return out;
}

/** The value of `name` from the environment, else from `<dir>/.env`. */
export function resolveEnv(name, { env = process.env, dir } = {}) {
  if (env[name]) return env[name];
  const file = dir ? path.join(dir, '.env') : null;
  if (file && existsSync(file)) return parseDotEnv(readFileSync(file, 'utf8'))[name] ?? null;
  return null;
}

/**
 * pg treats sslmode=require/prefer/verify-ca as verify-full today and warns
 * that this will weaken in pg 9; ask for verify-full explicitly.
 */
export function normalizeUrl(url) {
  let u;
  try {
    u = new URL(url);
  } catch {
    throw new DbError('the database URL is not a valid URL');
  }
  if (!/^postgres(ql)?:$/.test(u.protocol)) throw new DbError('the database URL must start with postgres:// or postgresql://');
  const mode = u.searchParams.get('sslmode');
  if (!mode || ['require', 'prefer', 'verify-ca'].includes(mode)) u.searchParams.set('sslmode', 'verify-full');
  if (u.hostname === 'localhost' || u.hostname === '127.0.0.1') {
    if (!mode) u.searchParams.delete('sslmode'); // local Postgres usually has no TLS
  }
  return u.toString();
}

/** Host and database for messages; never the credentials. */
export function describeUrl(url) {
  try {
    const u = new URL(url);
    return `${u.hostname}${u.pathname}`;
  } catch {
    return '(invalid URL)';
  }
}

/**
 * Open a connection pool.
 * @param {string} url
 * @param {{pg?: object, max?: number}} [opts]  `pg` is injectable for tests
 * @returns {Promise<{query: (text: string, params?: any[]) => Promise<{rows: any[], rowCount: number}>, transaction: (fn: Function) => Promise<any>, close: () => Promise<void>, where: string}>}
 */
export async function openDb(url, opts = {}) {
  let pg = opts.pg;
  if (!pg) {
    try {
      pg = (await import('pg')).default;
    } catch {
      throw new DbError('the "pg" package is not installed (npm install pg)');
    }
  }
  const pool = new pg.Pool({ connectionString: normalizeUrl(url), max: opts.max ?? 4, idleTimeoutMillis: 10000, connectionTimeoutMillis: 15000 });
  pool.on?.('error', () => {}); // idle-client errors (e.g. Neon scale-to-zero) must not crash the process
  const where = describeUrl(url);
  const wrap = (err) => new DbError(`database ${where}: ${err.message}`);
  return {
    where,
    async query(text, params) {
      try {
        return await pool.query(text, params);
      } catch (err) {
        throw wrap(err);
      }
    },
    async transaction(fn) {
      let client;
      try {
        client = await pool.connect();
      } catch (err) {
        throw wrap(err);
      }
      try {
        await client.query('begin');
        const r = await fn({ query: (t, p) => client.query(t, p) });
        await client.query('commit');
        return r;
      } catch (err) {
        await client.query('rollback').catch(() => {});
        throw err instanceof DbError ? err : wrap(err);
      } finally {
        client.release();
      }
    },
    close: () => pool.end(),
  };
}

/** Connect using a validated `database` config section; null when disabled. */
export async function openConfiguredDb(database, { dir, env, pg, migrate = false } = {}) {
  if (!database?.enabled) return null;
  const name = migrate ? database.migrateUrlEnv : database.urlEnv;
  const url = resolveEnv(name, { env, dir }) ?? (migrate ? resolveEnv(database.urlEnv, { env, dir }) : null);
  if (!url) throw new DbError(`database is enabled but ${name} is not set (environment or .env next to the config)`);
  return openDb(url, { pg });
}

// ---------------------------------------------------------------------------
// Migrations
// ---------------------------------------------------------------------------

export async function listMigrations(dir = MIGRATIONS_DIR) {
  return (await readdir(dir)).filter((f) => /^\d{3}_[\w-]+\.sql$/.test(f)).sort();
}

/**
 * Apply pending migrations, each in its own transaction, under an advisory
 * lock so two runs can't interleave.
 * @returns {Promise<{applied: string[], already: string[]}>}
 */
export async function migrate(db, { dir = MIGRATIONS_DIR } = {}) {
  const files = await listMigrations(dir);
  await db.query('create table if not exists warden_migrations (id text primary key, applied_at timestamptz not null default now())');
  const applied = [];
  const already = [];
  for (const id of files) {
    const sql = await readFile(path.join(dir, id), 'utf8');
    const did = await db.transaction(async (tx) => {
      await tx.query("select pg_advisory_xact_lock(hashtext('warden_migrations'))");
      const { rowCount } = await tx.query('select 1 from warden_migrations where id = $1', [id]);
      if (rowCount) return false;
      await tx.query(sql);
      await tx.query('insert into warden_migrations (id) values ($1)', [id]);
      return true;
    });
    (did ? applied : already).push(id);
  }
  return { applied, already };
}

export async function migrationStatus(db, { dir = MIGRATIONS_DIR } = {}) {
  const files = await listMigrations(dir);
  const { rows: [t] } = await db.query("select to_regclass('warden_migrations') is not null as present");
  const done = t.present ? new Set((await db.query('select id from warden_migrations')).rows.map((r) => r.id)) : new Set();
  return { applied: files.filter((f) => done.has(f)), pending: files.filter((f) => !done.has(f)) };
}

// ---------------------------------------------------------------------------
// Projects and reports
// ---------------------------------------------------------------------------

function gitRemote(dir) {
  try {
    return execFileSync('git', ['config', '--get', 'remote.origin.url'], { cwd: dir, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim() || null;
  } catch {
    return null;
  }
}

/** Remove user:password@ from a remote URL so equal repos hash equally and no token is hashed. */
export function cleanRemote(remote) {
  return remote.replace(/^(https?:\/\/)[^@/]+@/, '$1').replace(/\.git$/, '').toLowerCase();
}

/** Stable project identity: hash of the git remote, else of the directory. */
export function projectIdentity(dir, { remote = gitRemote(dir) } = {}) {
  const key = remote ? sha256hex(`remote:${cleanRemote(remote)}`) : sha256hex(`path:${path.resolve(dir)}`);
  return { key, name: path.basename(path.resolve(dir)) };
}

export async function upsertProject(db, { key, name }) {
  const { rows } = await db.query(
    'insert into projects (key, name) values ($1, $2) on conflict (key) do update set name = excluded.name returning id',
    [key, name],
  );
  return rows[0].id;
}

/** A report without absolute local paths (target, config, ignore file, report path). */
export function sanitizeReport(report) {
  const base = (p) => (typeof p === 'string' && p ? path.basename(p) : p ?? null);
  return { ...report, target: base(report.target), config: base(report.config), ignoreFile: base(report.ignoreFile), reportPath: base(report.reportPath) };
}

/** Insert or update one gate report (deploy runs rewrite the same file). */
export async function saveReport(db, projectId, { name, bytes, report }) {
  const s = report.summary ?? {};
  await db.query(
    `insert into reports (project_id, name, report_hash, gate, verdict, fail_on, ran_at, git_commit, git_branch, git_dirty,
       critical, high, medium, low, info, total, deploy_ran, deploy_exit, report)
     values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)
     on conflict (project_id, name) do update set
       report_hash = excluded.report_hash, verdict = excluded.verdict, deploy_ran = excluded.deploy_ran,
       deploy_exit = excluded.deploy_exit, report = excluded.report, stored_at = now()`,
    [
      projectId, name, sha256hex(bytes), report.gate, report.verdict, report.failOn, report.timestamp,
      report.git?.commit ?? null, report.git?.branch ?? null, report.git?.dirty ?? null,
      s.critical ?? 0, s.high ?? 0, s.medium ?? 0, s.low ?? 0, s.info ?? 0, s.total ?? 0,
      report.deploy ? Boolean(report.deploy.ran) : null, report.deploy?.exitCode ?? null,
      JSON.stringify(sanitizeReport(report)),
    ],
  );
}

/** Push report files from a reports directory; returns how many were stored. */
export async function pushReports(db, projectId, dir) {
  if (!existsSync(dir)) return { stored: 0, skipped: [] };
  let stored = 0;
  const skipped = [];
  for (const name of (await readdir(dir)).filter((n) => /^[\w.-]+\.json$/.test(n)).sort()) {
    const bytes = await readFile(path.join(dir, name));
    let report;
    try {
      report = JSON.parse(bytes.toString('utf8'));
    } catch {
      skipped.push(name);
      continue;
    }
    if (!report.verdict || !report.gate) {
      skipped.push(name);
      continue;
    }
    await saveReport(db, projectId, { name, bytes, report });
    stored++;
  }
  return { stored, skipped };
}

/** Newest reports first, without the full JSON. */
export async function listReports(db, projectId, { limit = 50, before = null } = {}) {
  const { rows } = await db.query(
    `select name, report_hash, gate, verdict, fail_on, ran_at, git_commit, git_branch, git_dirty,
            critical, high, medium, low, info, total, deploy_ran, deploy_exit
       from reports
      where project_id = $1 and ($2::timestamptz is null or ran_at < $2)
      order by ran_at desc
      limit $3`,
    [projectId, before, Math.min(Math.max(1, limit), 200)],
  );
  return rows.map((r) => ({
    name: r.name, reportHash: r.report_hash, gate: r.gate, verdict: r.verdict, failOn: r.fail_on,
    ranAt: new Date(r.ran_at).toISOString(),
    git: r.git_commit ? { commit: r.git_commit, branch: r.git_branch, dirty: r.git_dirty } : null,
    summary: { critical: r.critical, high: r.high, medium: r.medium, low: r.low, info: r.info, total: r.total },
    deploy: r.deploy_ran === null ? null : { ran: r.deploy_ran, exitCode: r.deploy_exit },
  }));
}

/** Totals for the history header (all time and the last 30 days). */
export async function reportStats(db, projectId) {
  const { rows: [r] } = await db.query(
    `select count(*)::int as runs,
            count(*) filter (where verdict = 'BLOCKED')::int as blocked,
            count(*) filter (where ran_at > now() - interval '30 days')::int as runs_30d,
            count(*) filter (where verdict = 'BLOCKED' and ran_at > now() - interval '30 days')::int as blocked_30d,
            max(ran_at) filter (where verdict = 'BLOCKED') as last_blocked,
            max(ran_at) as last_run
       from reports where project_id = $1`,
    [projectId],
  );
  const iso = (d) => (d ? new Date(d).toISOString() : null);
  return { runs: r.runs, blocked: r.blocked, runs30d: r.runs_30d, blocked30d: r.blocked_30d, lastBlocked: iso(r.last_blocked), lastRun: iso(r.last_run) };
}

export async function getStoredReport(db, projectId, name) {
  const { rows } = await db.query('select report from reports where project_id = $1 and name = $2', [projectId, name]);
  return rows[0]?.report ?? null;
}

// ---------------------------------------------------------------------------
// Explanations and attestations
// ---------------------------------------------------------------------------

const RANK = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };

export async function saveExplanation(db, projectId, { ai, programs }) {
  const explained = programs.filter((p) => p.explanation);
  const risks = explained.map((p) => p.explanation.overallRisk).sort((a, b) => RANK[b] - RANK[a]);
  const drains = explained.reduce((n, p) => n
    + p.explanation.functions.reduce((m, f) => m + (f.ai?.attack_paths.filter((x) => x.drains_funds).length ?? 0), 0)
    + p.explanation.exploitChains.filter((c) => c.drains_funds).length, 0);
  const { rows } = await db.query(
    `insert into explanations (project_id, provider, model, programs, overall_risk, drain_paths, data)
     values ($1, $2, $3, $4, $5, $6, $7) returning id, created_at`,
    [projectId, ai?.provider ?? null, ai?.model ?? null, programs.length, risks[0] ?? null, drains, JSON.stringify({ ai, programs })],
  );
  return { id: Number(rows[0].id), createdAt: new Date(rows[0].created_at).toISOString() };
}

export async function listExplanations(db, projectId, { limit = 20 } = {}) {
  const { rows } = await db.query(
    `select id, created_at, provider, model, programs, overall_risk, drain_paths
       from explanations where project_id = $1 order by created_at desc limit $2`,
    [projectId, Math.min(Math.max(1, limit), 100)],
  );
  return rows.map((r) => ({ id: Number(r.id), createdAt: new Date(r.created_at).toISOString(), provider: r.provider, model: r.model, programs: r.programs, overallRisk: r.overall_risk, drainPaths: r.drain_paths }));
}

export async function getExplanation(db, projectId, id) {
  const { rows } = await db.query('select data from explanations where project_id = $1 and id = $2', [projectId, id]);
  return rows[0]?.data ?? null;
}

/** Upsert attestations read from the chain (the chain is the source of truth). */
export async function saveAttestations(db, { network, programId, attestations, signature = null }) {
  for (const a of attestations) {
    await db.query(
      `insert into attestations (address, network, program_id, scanner, report_hash, target_hash, critical, high, medium, low, info, created_at, signature)
       values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
       on conflict (network, address) do update set synced_at = now(), signature = coalesce(excluded.signature, attestations.signature)`,
      [a.address, network, programId, a.scanner, a.reportHash, a.targetHash, a.counts.critical, a.counts.high, a.counts.medium, a.counts.low, a.counts.info, a.createdAt, signature],
    );
  }
  return attestations.length;
}

/** Stored attestations for the project's reports (any wallet, any network). */
export async function attestationsForProject(db, projectId) {
  const { rows } = await db.query(
    `select a.address, a.network, a.scanner, a.report_hash, a.created_at, a.signature, r.name as report
       from attestations a join reports r on r.report_hash = a.report_hash and r.project_id = $1
      order by a.created_at desc limit 200`,
    [projectId],
  );
  return rows.map((r) => ({ address: r.address, network: r.network, scanner: r.scanner, reportHash: r.report_hash, createdAt: new Date(r.created_at).toISOString(), signature: r.signature, report: r.report }));
}
