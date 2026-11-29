/**
 * Local dashboard server: the built React client (client/dist) plus a JSON API.
 * node:http only, no framework.
 *
 *   GET  /api/health                 version and project directory
 *   GET  /api/events                 server-sent events: {kinds: ['source'|'reports']} when the project changes
 *   GET  /api/rules                  rule catalogue
 *   POST /api/scan                   scan uploaded files (JSON) or a .zip (application/zip)
 *   POST /api/check                  run the gate on the served project (writes an audit report)
 *   POST /api/project/explain        the served project's contracts, function by function ({ai?})
 *   POST /api/explain                function-by-function attack-surface map of uploaded programs
 *                                    (same body as /api/scan; options.ai asks the configured model)
 *   GET  /api/program/:address       on-chain program check (?network=&verify=1)
 *   POST /api/attest/prepare         unsigned record_attestation tx for a saved report ({wallet, report, network?})
 *   GET  /api/attest/status          confirmation of ?signature= (&network=)
 *   GET  /api/attestations           on-chain attestations of ?wallet= (&network=), matched to local reports
 *   GET  /api/history                history from the database (database.enabled): stats, runs,
 *                                    explanations, attestations; /api/history/{reports,explanations}/:id
 *   GET  /api/reports                audit reports of the served project
 *   GET  /api/reports/:name          one audit report
 *
 * Security: binds to 127.0.0.1 by default. Requests must use a loopback Host
 * (blocks DNS rebinding) and must not come from another site (Origin /
 * Sec-Fetch-Site checks), so a web page you visit can't drive the API or spend
 * your AI credits. POST bodies must be application/json or application/zip,
 * are size-limited, and uploaded code is only ever read as text.
 */
import http from 'node:http';
import { readFile, readdir, stat } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { scanFiles, scanPath, allRules, classifyFile, SKIP_DIRS, cleanUploadPath } from './scanner.js';
import { checkProgram, NETWORKS, OnchainError } from './onchain.js';
import { runCheck, GateError, buildIgnore } from './gate.js';
import { loadConfig, ConfigError } from './config.js';
import { triageFindings } from './ai.js';
import { explainContracts } from './explain.js';
import {
  openConfiguredDb, projectIdentity, upsertProject, saveExplanation, saveAttestations, reportStats, listReports,
  listExplanations, attestationsForProject, getStoredReport, getExplanation,
} from './db.js';
import { prepareAttestation, listAttestations, signatureStatus, DEFAULT_ATTEST_PROGRAM_ID, reportHash } from './attest.js';
import { readZip, ZipError } from './zip.js';
import { createEventHub } from './watch.js';
import { renderSarif } from './report/sarif.js';
import { isSeverity, severityAtLeast, summarize } from './finding.js';
import { TOOL_NAME, VERSION } from './version.js';

// Published package: backend/dashboard/ (copied at prepack). Monorepo: client/dist/.
const PACKAGED_CLIENT_DIR = fileURLToPath(new URL('../dashboard/', import.meta.url));
export const DEFAULT_CLIENT_DIR = existsSync(PACKAGED_CLIENT_DIR)
  ? PACKAGED_CLIENT_DIR
  : fileURLToPath(new URL('../../client/dist/', import.meta.url));
export const MAX_BODY_BYTES = 25 * 1024 * 1024;
export const MAX_UPLOAD_FILES = 5000;

const LOOPBACK = new Set(['localhost', '127.0.0.1', '[::1]', '::1']);
const MIME = {
  '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8',
  '.json': 'application/json', '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon',
  '.woff2': 'font/woff2', '.txt': 'text/plain; charset=utf-8', '.map': 'application/json',
};
const SECURITY_HEADERS = {
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
  'x-frame-options': 'DENY',
  'content-security-policy': "default-src 'self'; img-src 'self' data:; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
};

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function send(res, status, body, headers = {}) {
  const isBuf = Buffer.isBuffer(body);
  const payload = isBuf || typeof body === 'string' ? body : JSON.stringify(body);
  res.writeHead(status, {
    ...SECURITY_HEADERS,
    'content-type': isBuf || typeof body === 'string' ? headers['content-type'] ?? 'text/plain; charset=utf-8' : 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    ...headers,
  });
  res.end(payload);
}

function hostname(hostHeader) {
  if (!hostHeader) return '';
  if (hostHeader.startsWith('[')) return hostHeader.slice(0, hostHeader.indexOf(']') + 1);
  return hostHeader.split(':')[0].toLowerCase();
}

/** Reject DNS-rebinding and cross-site requests. */
function checkRequestOrigin(req, allowedHosts) {
  const host = hostname(req.headers.host);
  if (!allowedHosts.has(host)) throw new HttpError(403, `requests must use a local host name (got "${req.headers.host ?? ''}")`);
  if (req.headers['sec-fetch-site'] === 'cross-site') throw new HttpError(403, 'cross-site requests are not allowed');
  const origin = req.headers.origin;
  if (origin && origin !== 'null') {
    let o;
    try {
      o = new URL(origin);
    } catch {
      throw new HttpError(403, 'invalid Origin header');
    }
    if (o.host !== req.headers.host) throw new HttpError(403, `cross-origin request from ${origin} rejected`);
  } else if (origin === 'null') {
    throw new HttpError(403, 'opaque-origin requests are not allowed');
  }
}

/**
 * Read a request body up to `limit` bytes. Oversized bodies are drained (up
 * to a bound) and answered with 413, so browsers see the error instead of a
 * connection reset; beyond the bound the socket is closed.
 */
function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    const tooLarge = () => new HttpError(413, `request body larger than ${limit} bytes`);
    const chunks = [];
    let size = 0;
    let over = Number(req.headers['content-length'] ?? 0) > limit;
    req.on('data', (c) => {
      size += c.length;
      if (size > limit) over = true;
      if (over) {
        chunks.length = 0; // stop buffering
        if (size > limit * 4) {
          reject(tooLarge());
          req.destroy();
        }
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => (over ? reject(tooLarge()) : resolve(Buffer.concat(chunks))));
    req.on('error', reject);
  });
}

const flag = (v) => v === true || v === '1' || v === 'true';

function scanOptionsFrom(source) {
  const failOn = source.failOn ?? 'high';
  if (failOn !== 'none' && !isSeverity(failOn)) throw new HttpError(400, `invalid failOn "${failOn}"`);
  return { failOn, online: flag(source.online), ai: flag(source.ai) };
}

/** Files a scan can use; everything else in an upload is ignored up front. */
function wantedUpload(p) {
  const clean = cleanUploadPath(p);
  return Boolean(clean) && !clean.split('/').slice(0, -1).some((d) => SKIP_DIRS.has(d)) && Boolean(classifyFile(clean));
}

/**
 * @param {{projectDir?: string, clientDir?: string, fetch?: typeof fetch, aiFetch?: typeof fetch,
 *          anthropicClient?: object, maxBodyBytes?: number, allowedHosts?: string[]}} [opts]
 */
export function createWardenServer(opts = {}) {
  const projectDir = path.resolve(opts.projectDir ?? '.');
  const clientDir = path.resolve(opts.clientDir ?? DEFAULT_CLIENT_DIR);
  const maxBody = opts.maxBodyBytes ?? MAX_BODY_BYTES;
  const allowedHosts = new Set([...LOOPBACK, ...(opts.allowedHosts ?? [])]);
  const ruleMap = new Map(allRules().map((r) => [r.id, r]));

  async function projectConfig() {
    return loadConfig({ startDir: projectDir });
  }

  /** Parse an upload (JSON files or a zip) into files + options. */
  async function readUpload(req, url) {
    const type = (req.headers['content-type'] ?? '').split(';')[0].trim().toLowerCase();
    if (type !== 'application/json' && type !== 'application/zip') {
      throw new HttpError(415, 'send application/json ({files: [{path, content}], options}) or application/zip');
    }
    const body = await readBody(req, maxBody);
    let files;
    let options;
    const skipped = [];
    if (type === 'application/zip') {
      options = scanOptionsFrom(Object.fromEntries(url.searchParams));
      let z;
      try {
        z = readZip(body, { wanted: wantedUpload });
      } catch (err) {
        if (err instanceof ZipError) throw new HttpError(err.message.includes('beyond') ? 413 : 400, err.message);
        throw err;
      }
      files = z.files;
      skipped.push(...z.skipped);
    } else {
      let parsed;
      try {
        parsed = JSON.parse(body.toString('utf8'));
      } catch {
        throw new HttpError(400, 'invalid JSON body');
      }
      if (!parsed || !Array.isArray(parsed.files)) throw new HttpError(400, 'body must be {files: [{path, content}], options?}');
      if (!parsed.files.every((f) => f && typeof f.path === 'string' && typeof f.content === 'string')) {
        throw new HttpError(400, 'each file needs a string "path" and "content"');
      }
      files = parsed.files;
      options = scanOptionsFrom(parsed.options ?? {});
    }
    if (files.length > MAX_UPLOAD_FILES) throw new HttpError(413, `too many files (${files.length} > ${MAX_UPLOAD_FILES})`);
    if (!files.some((f) => wantedUpload(f.path))) {
      throw new HttpError(400, 'no scannable files in the upload (Rust, JS/TS, manifests, lockfiles, .env or .json)');
    }
    return { type, files, options, skipped };
  }

  /** Explain the uploaded programs (static map; AI when asked). */
  async function explainUpload(result, withAi) {
    const { config } = withAi ? await projectConfig() : { config: null };
    return explainContracts(result.sources, {
      findings: result.findings, ai: withAi, config: config?.ai,
      fetch: opts.aiFetch, anthropicClient: opts.anthropicClient,
    });
  }

  async function handleScan(req, url) {
    const { type, files, options, skipped } = await readUpload(req, url);
    const { config } = options.ai ? await projectConfig() : { config: null };
    const explainMode = options.ai && config.ai.mode === 'explain';
    const result = await scanFiles(files, { online: options.online, fetch: opts.fetch, keepSources: explainMode });
    result.skipped.unshift(...skipped);
    const blocking = options.failOn === 'none' ? [] : result.findings.filter((f) => severityAtLeast(f.severity, options.failOn));

    let ai = null;
    let explanation = null;
    if (explainMode) {
      const e = await explainUpload(result, true);
      ai = { mode: 'explain', provider: config.ai.provider, model: e.ai?.model ?? config.ai.model, explained: e.ai?.explained ?? 0, failed: e.ai?.failed ?? 0 };
      explanation = { programs: e.programs };
      result.warnings.push(...e.warnings);
    } else if (options.ai && result.findings.length) {
      const t = await triageFindings(result.findings, {
        config: config.ai, rules: ruleMap, sources: result.sources,
        fetch: opts.aiFetch, anthropicClient: opts.anthropicClient,
      });
      ai = { mode: 'triage', provider: config.ai.provider, model: config.ai.model, analyzed: t.analyzed, failed: t.failed };
      result.warnings.push(...t.warnings);
    }

    return {
      tool: { name: TOOL_NAME, version: VERSION },
      source: type === 'application/zip' ? 'zip' : 'files',
      verdict: blocking.length ? 'BLOCKED' : 'PASS',
      failOn: options.failOn,
      online: options.online,
      filesScanned: result.filesScanned,
      summary: summarize(result.findings),
      blocking: blocking.length,
      findings: result.findings,
      suppressed: result.suppressed,
      skipped: result.skipped,
      warnings: result.warnings,
      ai,
      explanation,
      sarif: renderSarif(result, allRules()),
    };
  }

  /**
   * The served project's contracts, function by function: the static map with
   * each function's findings, and (body {ai: true}) the configured model's
   * explanation of the attack paths. Honors the project's ignores.
   */
  async function handleProjectExplain(req) {
    const type = (req.headers['content-type'] ?? '').split(';')[0].trim().toLowerCase();
    if (type !== 'application/json') throw new HttpError(415, 'send application/json');
    let body = {};
    try {
      const raw = (await readBody(req, 4 * 1024)).toString('utf8');
      body = raw.trim() ? JSON.parse(raw) : {};
    } catch {
      throw new HttpError(400, 'invalid JSON body');
    }
    const info = await projectConfig();
    const { ignore } = await buildIgnore(info, projectDir);
    const scan = await scanPath(projectDir, { ignore, keepSources: true });
    const withAi = flag(body?.ai);
    const e = await explainContracts(scan.sources, {
      findings: scan.findings, ai: withAi, config: info.config.ai,
      fetch: opts.aiFetch, anthropicClient: opts.anthropicClient,
    });
    const warnings = [...e.warnings];
    let stored = null;
    if (e.ai?.explained) stored = await withDb((db, projectId) => saveExplanation(db, projectId, { ai: e.ai, programs: e.programs }), warnings);
    return {
      tool: { name: TOOL_NAME, version: VERSION },
      project: projectDir,
      scannedAt: new Date().toISOString(),
      filesScanned: scan.filesScanned,
      summary: summarize(scan.findings),
      // The gate's verdict on the code as it is now (no report is written).
      failOn: info.config.failOn,
      verdict: info.config.failOn !== 'none' && scan.findings.some((f) => severityAtLeast(f.severity, info.config.failOn)) ? 'BLOCKED' : 'PASS',
      findings: scan.findings,
      suppressed: scan.suppressed,
      aiConfigured: Boolean(info.config.ai.model),
      ai: e.ai,
      warnings,
      programs: e.programs,
      stored,
    };
  }

  async function handleExplain(req, url) {
    const { files, options, skipped } = await readUpload(req, url);
    const result = await scanFiles(files, { keepSources: true });
    const e = await explainUpload(result, options.ai);
    const warnings = [...result.warnings, ...e.warnings];
    let stored = null;
    if (e.ai?.explained) {
      // AI explanations cost money; keep them in the history database when it's on.
      stored = await withDb(async (db, projectId) => saveExplanation(db, projectId, { ai: e.ai, programs: e.programs }), warnings);
    }
    return {
      tool: { name: TOOL_NAME, version: VERSION },
      filesScanned: result.filesScanned,
      skipped: [...skipped, ...result.skipped],
      ai: e.ai,
      warnings,
      programs: e.programs,
      stored,
    };
  }

  /**
   * Run `fn(db, projectId)` against the history database when it's enabled.
   * Returns null when disabled; database errors become a warning (pushed to
   * `warnings`) unless `strict`, in which case they become HTTP 502.
   */
  async function withDb(fn, warnings = null, { strict = false } = {}) {
    const info = await projectConfig();
    if (!info.config.database.enabled) return null;
    let db;
    try {
      db = await (opts.openDb ?? openConfiguredDb)(info.config.database, { dir: info.dir });
      const projectId = await upsertProject(db, projectIdentity(info.path ? info.dir : projectDir));
      return await fn(db, projectId);
    } catch (err) {
      if (err instanceof HttpError) throw err;
      if (strict) throw new HttpError(502, err.message);
      warnings?.push(`Database: ${err.message}`);
      return null;
    } finally {
      await db?.close().catch(() => {});
    }
  }

  /** History from the database: totals, recent gate runs, explanations and attestations. */
  async function handleHistory(url) {
    const limit = Number(url.searchParams.get('limit') ?? 50);
    const before = url.searchParams.get('before');
    if (!Number.isInteger(limit) || limit < 1 || limit > 200) throw new HttpError(400, 'limit must be 1-200');
    if (before !== null && Number.isNaN(Date.parse(before))) throw new HttpError(400, 'before must be a timestamp');
    const out = await withDb(async (db, projectId) => ({
      enabled: true,
      where: db.where,
      stats: await reportStats(db, projectId),
      reports: await listReports(db, projectId, { limit, before }),
      explanations: await listExplanations(db, projectId),
      attestations: await attestationsForProject(db, projectId),
    }), null, { strict: true });
    return out ?? { enabled: false };
  }

  async function handleHistoryItem(kind, id) {
    const out = await withDb(async (db, projectId) => {
      if (kind === 'reports') {
        if (!/^[\w.-]+\.json$/.test(id)) throw new HttpError(400, 'invalid report name');
        return getStoredReport(db, projectId, id);
      }
      if (!/^\d{1,15}$/.test(id)) throw new HttpError(400, 'invalid explanation id');
      return getExplanation(db, projectId, Number(id));
    }, null, { strict: true });
    if (out === null) throw new HttpError(404, 'not found (or the database is off)');
    return out;
  }

  async function handleCheck(req) {
    const type = (req.headers['content-type'] ?? '').split(';')[0].trim().toLowerCase();
    if (type !== 'application/json') throw new HttpError(415, 'send application/json');
    let body = {};
    const raw = await readBody(req, 64 * 1024);
    if (raw.length) {
      try {
        body = JSON.parse(raw.toString('utf8'));
      } catch {
        throw new HttpError(400, 'invalid JSON body');
      }
    }
    const g = await runCheck({
      target: projectDir,
      gate: 'dashboard',
      online: body.online === undefined ? undefined : flag(body.online),
      ai: body.ai === undefined ? undefined : flag(body.ai),
      fetch: opts.fetch,
      aiFetch: opts.aiFetch,
      anthropicClient: opts.anthropicClient,
    });
    const sarifFindings = g.findings.filter((f) => f.file && !f.file.startsWith('onchain://'));
    return { ...g, sarif: renderSarif({ ...g, findings: sarifFindings }, allRules()) };
  }

  async function handleProgram(address, url) {
    const network = url.searchParams.get('network') ?? 'mainnet';
    if (!Object.hasOwn(NETWORKS, network)) throw new HttpError(400, `unknown network "${network}"`);
    try {
      return await checkProgram(address, { network, verify: flag(url.searchParams.get('verify')), fetch: opts.fetch });
    } catch (err) {
      if (err instanceof OnchainError) throw new HttpError(422, err.message);
      throw err;
    }
  }

  async function reportsDir() {
    const info = await projectConfig();
    return path.resolve(info.dir, info.config.reports.dir);
  }

  async function handleReports() {
    const dir = await reportsDir();
    if (!existsSync(dir)) return { dir, reports: [] };
    const names = (await readdir(dir)).filter((n) => /^[\w.-]+\.json$/.test(n)).sort().reverse();
    const reports = [];
    for (const name of names.slice(0, 200)) {
      try {
        const r = JSON.parse(await readFile(path.join(dir, name), 'utf8'));
        reports.push({ name, gate: r.gate, verdict: r.verdict, timestamp: r.timestamp, failOn: r.failOn, summary: r.summary, git: r.git, deploy: r.deploy ? { command: r.deploy.command, ran: r.deploy.ran, exitCode: r.deploy.exitCode } : null });
      } catch {
        reports.push({ name, error: 'unreadable report' });
      }
    }
    return { dir, reports };
  }

  function attestNetwork(value, config) {
    const network = value ?? (config.network === 'mainnet' ? 'devnet' : config.network);
    if (!Object.hasOwn(NETWORKS, network)) throw new HttpError(400, `unknown network "${network}"`);
    return network;
  }

  /** Build the unsigned record_attestation transaction for a saved report; the wallet signs it. */
  async function handleAttestPrepare(req) {
    const type = (req.headers['content-type'] ?? '').split(';')[0].trim().toLowerCase();
    if (type !== 'application/json') throw new HttpError(415, 'send application/json');
    let body;
    try {
      body = JSON.parse((await readBody(req, 16 * 1024)).toString('utf8'));
    } catch {
      throw new HttpError(400, 'invalid JSON body');
    }
    const { config } = await projectConfig();
    const network = attestNetwork(body?.network, config);
    if (typeof body?.wallet !== 'string') throw new HttpError(400, 'body must be {wallet, report, network?}');
    const file = await reportFile(body.report);
    const bytes = await readFile(file);
    let report;
    try {
      report = JSON.parse(bytes.toString('utf8'));
    } catch {
      throw new HttpError(422, 'the report is not valid JSON');
    }
    try {
      return await prepareAttestation({
        wallet: body.wallet, reportBytes: bytes, report, network,
        rpc: network === config.network ? config.rpc ?? undefined : undefined,
        programId: config.attest.programId ?? DEFAULT_ATTEST_PROGRAM_ID, fetch: opts.fetch,
      });
    } catch (err) {
      if (err instanceof OnchainError) throw new HttpError(422, err.message);
      throw err;
    }
  }

  /** On-chain attestations of a wallet, matched to the local audit reports by hash. */
  async function handleAttestations(url) {
    const { config } = await projectConfig();
    const network = attestNetwork(url.searchParams.get('network') ?? undefined, config);
    const wallet = url.searchParams.get('wallet') ?? '';
    let list;
    try {
      list = await listAttestations({
        wallet, network, rpc: network === config.network ? config.rpc ?? undefined : undefined,
        programId: config.attest.programId ?? DEFAULT_ATTEST_PROGRAM_ID, fetch: opts.fetch,
      });
    } catch (err) {
      if (err instanceof OnchainError) throw new HttpError(422, err.message);
      throw err;
    }
    const local = new Map();
    const dir = await reportsDir();
    if (existsSync(dir)) {
      for (const name of (await readdir(dir)).filter((n) => /^[\w.-]+\.json$/.test(n))) {
        local.set(Buffer.from(reportHash(await readFile(path.join(dir, name)))).toString('hex'), name);
      }
    }
    const programId = config.attest.programId ?? DEFAULT_ATTEST_PROGRAM_ID;
    const warnings = [];
    // The chain is the source of truth; keep a copy in the history database.
    if (list.length) await withDb((db) => saveAttestations(db, { network, programId, attestations: list }), warnings);
    return { network, programId, warnings, attestations: list.map((a) => ({ ...a, report: local.get(a.reportHash) ?? null })) };
  }

  async function handleAttestStatus(url) {
    const { config } = await projectConfig();
    const network = attestNetwork(url.searchParams.get('network') ?? undefined, config);
    try {
      const status = await signatureStatus({
        signature: url.searchParams.get('signature') ?? '', network,
        rpc: network === config.network ? config.rpc ?? undefined : undefined, fetch: opts.fetch,
      });
      return { network, status };
    } catch (err) {
      if (err instanceof OnchainError) throw new HttpError(422, err.message);
      throw err;
    }
  }

  async function reportFile(name) {
    if (typeof name !== 'string' || !/^[\w.-]+\.json$/.test(name) || name.includes('..')) throw new HttpError(400, 'invalid report name');
    const file = path.join(await reportsDir(), name);
    if (!existsSync(file)) throw new HttpError(404, 'report not found');
    return file;
  }

  async function handleReport(name) {
    if (!/^[\w.-]+\.json$/.test(name) || name.includes('..')) throw new HttpError(400, 'invalid report name');
    const file = path.join(await reportsDir(), name);
    if (!existsSync(file)) throw new HttpError(404, 'report not found');
    return JSON.parse(await readFile(file, 'utf8'));
  }

  async function serveStatic(req, res, url) {
    if (req.method !== 'GET' && req.method !== 'HEAD') throw new HttpError(405, 'method not allowed');
    if (!existsSync(path.join(clientDir, 'index.html'))) {
      send(res, 503, `The dashboard has not been built yet.\nRun: npm run build --workspace client\n(looked in ${clientDir})\n`);
      return;
    }
    let rel;
    try {
      rel = decodeURIComponent(url.pathname);
    } catch {
      throw new HttpError(400, 'bad path');
    }
    let file = path.resolve(clientDir, `.${rel}`);
    if (file !== clientDir && !file.startsWith(clientDir + path.sep)) throw new HttpError(404, 'not found');
    let st = existsSync(file) ? await stat(file) : null;
    if (!st || st.isDirectory()) {
      if (path.extname(rel)) throw new HttpError(404, 'not found');
      // Two pages: the dashboard under /app (and its client-side routes), the landing page everywhere else.
      const dashboard = path.join(clientDir, 'app', 'index.html');
      file = (rel === '/app' || rel.startsWith('/app/')) && existsSync(dashboard) ? dashboard : path.join(clientDir, 'index.html');
      st = await stat(file);
    }
    const type = MIME[path.extname(file).toLowerCase()] ?? 'application/octet-stream';
    const immutable = /[\\/]assets[\\/]/.test(file);
    send(res, 200, req.method === 'HEAD' ? '' : await readFile(file), {
      'content-type': type,
      'cache-control': immutable ? 'public, max-age=31536000, immutable' : 'no-cache',
    });
  }

  const events = createEventHub({ projectDir, reportsDir, watchImpl: opts.watchImpl });

  const routes = async (req, res) => {
    const url = new URL(req.url, 'http://localhost');
    checkRequestOrigin(req, allowedHosts);
    if (!url.pathname.startsWith('/api/')) return serveStatic(req, res, url);
    if (url.pathname === '/api/events' && req.method === 'GET') return events.subscribe(req, res);

    const m = url.pathname;
    const method = req.method;
    let body;
    if (m === '/api/health' && method === 'GET') body = { ok: true, tool: TOOL_NAME, version: VERSION, project: projectDir };
    else if (m === '/api/rules' && method === 'GET') body = { rules: allRules() };
    else if (m === '/api/scan' && method === 'POST') body = await handleScan(req, url);
    else if (m === '/api/check' && method === 'POST') body = await handleCheck(req);
    else if (m === '/api/explain' && method === 'POST') body = await handleExplain(req, url);
    else if (m === '/api/project/explain' && method === 'POST') body = await handleProjectExplain(req);
    else if (m === '/api/attest/prepare' && method === 'POST') body = await handleAttestPrepare(req);
    else if (m === '/api/attestations' && method === 'GET') body = await handleAttestations(url);
    else if (m === '/api/attest/status' && method === 'GET') body = await handleAttestStatus(url);
    else if (m === '/api/history' && method === 'GET') body = await handleHistory(url);
    else if (/^\/api\/history\/(reports|explanations)\/[^/]+$/.test(m) && method === 'GET') {
      const [, , , kind, id] = m.split('/');
      body = await handleHistoryItem(kind, decodeURIComponent(id));
    }
    else if (m === '/api/reports' && method === 'GET') body = await handleReports();
    else if (m.startsWith('/api/reports/') && method === 'GET') body = await handleReport(decodeURIComponent(m.slice('/api/reports/'.length)));
    else if (m.startsWith('/api/program/') && method === 'GET') body = await handleProgram(decodeURIComponent(m.slice('/api/program/'.length)), url);
    else if (['/api/health', '/api/rules', '/api/scan', '/api/check', '/api/explain', '/api/project/explain', '/api/attest/prepare', '/api/attest/status', '/api/attestations', '/api/history', '/api/reports'].includes(m)) throw new HttpError(405, 'method not allowed');
    else throw new HttpError(404, 'unknown API route');
    send(res, 200, body);
  };

  const server = http.createServer((req, res) => {
    routes(req, res).catch((err) => {
      let status = err.status ?? 500;
      if (err instanceof ConfigError || err instanceof GateError) status = 422;
      if (status === 500) console.error(err);
      if (!res.headersSent) send(res, status, { error: status === 500 ? 'internal error' : err.message });
      else res.end();
    });
  });
  server.requestTimeout = 5 * 60 * 1000; // AI triage of a large upload can take a while
  // Live-update streams stay open; end them so close() can finish.
  const closeServer = server.close.bind(server);
  server.close = (cb) => {
    events.close();
    return closeServer(cb);
  };
  return server;
}
