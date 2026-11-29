/**
 * The security gate: `warden check` and `warden deploy -- <cmd>`.
 *
 * A gate run = load config -> scan (with ignores) -> optional on-chain checks
 * for configured programs -> PASS/BLOCKED against fail-on -> audit report in
 * .warden/reports/. `deploy` runs the deploy command only on PASS.
 */
import { readFile, writeFile, mkdir, readdir, unlink } from 'node:fs/promises';
import { existsSync, statSync } from 'node:fs';
import { execFileSync, spawn } from 'node:child_process';
import path from 'node:path';
import { scanPath, allRules } from './scanner.js';
import { checkProgram } from './onchain.js';
import { loadConfig, findUp, IGNORE_FILE } from './config.js';
import { createIgnore, parseIgnoreFile } from './ignore.js';
import { severityAtLeast, summarize, compareFindings } from './finding.js';
import { createLineIndex, toPosix } from './util.js';
import { TOOL_NAME, VERSION } from './version.js';
import { triageFindings } from './ai.js';
import { explainContracts } from './explain.js';
import { openConfiguredDb, projectIdentity, upsertProject, saveReport as storeReport } from './db.js';

/** Results whose reports should also be stored in the database (kept out of the JSON). */
const DB_TARGETS = new WeakMap();

/** Raised for gate problems shown to the user (exit code 2). */
export class GateError extends Error {}

function gitInfo(cwd) {
  const git = (...args) => execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
  try {
    return {
      commit: git('rev-parse', 'HEAD'),
      branch: git('rev-parse', '--abbrev-ref', 'HEAD'),
      dirty: git('status', '--porcelain').length > 0,
    };
  } catch {
    return null; // not a git repo, no commits yet, or git missing
  }
}

export async function buildIgnore(configInfo, startDir) {
  const entries = [];
  const { config, path: configPath, dir: configDir } = configInfo;
  const src = configPath ? path.basename(configPath) : 'config';
  for (const glob of config.ignore.paths) entries.push({ base: configDir, rule: null, glob, source: `${src} ignore.paths` });
  for (const rule of config.ignore.rules) entries.push({ base: configDir, rule, glob: null, source: `${src} ignore.rules` });

  const ignoreFile = findUp(startDir, IGNORE_FILE);
  if (ignoreFile) {
    let parsed;
    try {
      parsed = parseIgnoreFile(await readFile(ignoreFile, 'utf8'));
    } catch (err) {
      throw new GateError(`${ignoreFile}: ${err.message}`);
    }
    for (const e of parsed) entries.push({ base: path.dirname(ignoreFile), ...e, source: `${IGNORE_FILE}:${e.line}` });
  }
  return { ignore: createIgnore(entries), ignoreFile };
}

function reportName(now, gate) {
  return `${now.toISOString().replace(/[:.]/g, '-')}-${gate}.json`;
}

async function pruneReports(dir, keep) {
  const files = (await readdir(dir)).filter((f) => f.endsWith('.json')).sort();
  for (const f of files.slice(0, Math.max(0, files.length - keep))) await unlink(path.join(dir, f));
}

/**
 * Run the gate.
 * @param {{
 *   target?: string, configPath?: string, gate?: string,
 *   failOn?: string, online?: boolean, writeReport?: boolean,
 *   ai?: boolean, aiDryRun?: boolean, aiFetch?: typeof fetch, anthropicClient?: object,
 *   fetch?: typeof fetch, now?: Date,
 * }} [opts]
 */
export async function runCheck(opts = {}) {
  const target = path.resolve(opts.target ?? '.');
  if (!existsSync(target)) throw new GateError(`path not found: ${opts.target}`);
  const startDir = statSync(target).isDirectory() ? target : path.dirname(target);
  const configInfo = await loadConfig({ startDir, configPath: opts.configPath });
  const { config } = configInfo;
  const failOn = opts.failOn ?? config.failOn;
  const online = opts.online ?? config.online;
  const gate = opts.gate ?? 'check';
  const now = opts.now ?? new Date();
  const warnings = [];

  const { ignore, ignoreFile } = await buildIgnore(configInfo, startDir);
  const known = new Set(allRules().map((r) => r.id));
  for (const e of ignore.entries) {
    if (e.rule && !known.has(e.rule)) warnings.push(`${e.source} ignores unknown rule ${e.rule}.`);
  }
  const useAi = Boolean(opts.aiDryRun || (opts.ai ?? config.ai.enabled));
  const explainMode = config.ai.mode === 'explain';
  const scan = await scanPath(target, { online, fetch: opts.fetch, ignore, engine: opts.engine, keepSources: useAi && explainMode });
  warnings.push(...scan.warnings);

  // On-chain checks for programs listed in the config. Failures warn but never block:
  // the gate is about the code being shipped, and RPC outages shouldn't stop deploys.
  const programs = [];
  const onchain = [];
  const configRel = configInfo.path ? toPosix(path.relative(scan.target, configInfo.path)) : null;
  const configText = configInfo.path ? await readFile(configInfo.path, 'utf8') : '';
  for (const address of config.programs) {
    try {
      const report = await checkProgram(address, { network: config.network, rpc: config.rpc ?? undefined, fetch: opts.fetch });
      programs.push(report);
      warnings.push(...report.warnings.map((w) => `${address}: ${w}`));
      const line = configText ? createLineIndex(configText).lineOf(Math.max(0, configText.indexOf(address))) : 0;
      for (const f of report.findings) {
        const located = configRel && !configRel.startsWith('..') ? { ...f, file: configRel, line, message: `${f.message} (${address} on ${report.network})` } : f;
        if (ignore.ruleIgnoredAt(f.id, configInfo.path)) scan.suppressed.push({ ...located, suppressedBy: 'config ignore.rules' });
        else onchain.push(located);
      }
    } catch (err) {
      warnings.push(`On-chain check for ${address} failed: ${err.message}`);
    }
  }

  const findings = [...scan.findings, ...onchain].sort(compareFindings);
  const blocking = failOn === 'none' ? [] : findings.filter((f) => severityAtLeast(f.severity, failOn));

  // AI is advisory: it explains the contracts (or annotates findings) but
  // never changes the verdict.
  let ai = null;
  let aiPayloads;
  let explanation = null;
  if (useAi && explainMode) {
    const e = await explainContracts(scan.sources, {
      findings, ai: true, dryRun: opts.aiDryRun, config: config.ai,
      fetch: opts.aiFetch ?? opts.fetch, anthropicClient: opts.anthropicClient,
    });
    ai = { mode: 'explain', provider: config.ai.provider, model: e.ai?.model ?? config.ai.model, explained: e.ai?.explained ?? 0, failed: e.ai?.failed ?? 0, dryRun: Boolean(opts.aiDryRun) };
    warnings.push(...e.warnings);
    aiPayloads = e.payloads.map((p) => ({ ...p, label: `program ${p.program}` }));
    if (!opts.aiDryRun) explanation = { programs: e.programs };
  } else if (useAi && findings.length) {
    const t = await triageFindings(findings, {
      config: config.ai,
      rules: new Map(allRules().map((r) => [r.id, r])),
      sources: scan.sources,
      dryRun: opts.aiDryRun,
      fetch: opts.aiFetch ?? opts.fetch,
      anthropicClient: opts.anthropicClient,
    });
    ai = { mode: 'triage', provider: config.ai.provider, model: config.ai.model, analyzed: t.analyzed, failed: t.failed, dryRun: Boolean(opts.aiDryRun) };
    warnings.push(...t.warnings);
    aiPayloads = t.payloads;
  }
  const result = {
    schemaVersion: 1,
    tool: { name: TOOL_NAME, version: VERSION },
    gate,
    verdict: blocking.length ? 'BLOCKED' : 'PASS',
    timestamp: now.toISOString(),
    target: scan.target,
    failOn,
    online,
    config: configInfo.path,
    ignoreFile,
    git: gitInfo(scan.target),
    filesScanned: scan.filesScanned,
    engine: scan.engine,
    summary: summarize(findings),
    blocking: blocking.length,
    findings,
    suppressed: scan.suppressed,
    programs: programs.map(({ findings: _f, warnings: _w, ...p }) => p),
    skipped: scan.skipped,
    warnings,
    ai,
    explanation,
    deploy: null,
    reportPath: null,
  };
  if (aiPayloads) Object.defineProperty(result, 'aiPayloads', { value: aiPayloads, enumerable: false });

  if (opts.writeReport !== false && config.reports.enabled && !opts.aiDryRun) {
    const dir = path.resolve(configInfo.dir, config.reports.dir);
    await mkdir(dir, { recursive: true });
    result.reportPath = path.join(dir, reportName(now, gate));
    if (config.database.enabled) {
      DB_TARGETS.set(result, { database: config.database, configDir: configInfo.dir, projectDir: configInfo.path ? configInfo.dir : startDir, open: opts.openDb });
    }
    await saveReport(result);
    await pruneReports(dir, config.reports.keep);
  }
  return result;
}

export async function saveReport(result) {
  if (!result.reportPath) return;
  const text = JSON.stringify(result, null, 2) + '\n';
  await writeFile(result.reportPath, text, 'utf8');
  await storeInDatabase(result, Buffer.from(text, 'utf8'));
}

/**
 * Push a saved report to the history database (database.enabled). Best
 * effort: problems become a warning, never a different verdict.
 */
async function storeInDatabase(result, bytes) {
  const target = DB_TARGETS.get(result);
  if (!target) return;
  let db;
  try {
    db = await (target.open ?? openConfiguredDb)(target.database, { dir: target.configDir });
    const projectId = await upsertProject(db, projectIdentity(target.projectDir));
    await storeReport(db, projectId, { name: path.basename(result.reportPath), bytes, report: result });
    result.database = { stored: true, where: db.where };
  } catch (err) {
    result.database = { stored: false, where: db?.where ?? null };
    const msg = `Report not stored in the database: ${err.message}`;
    if (!result.warnings.includes(msg)) result.warnings.push(msg);
  } finally {
    await db?.close().catch(() => {});
  }
}

// ---------------------------------------------------------------------------
// Running the deploy command
// ---------------------------------------------------------------------------

const CMD_UNSAFE = /["%^&|<>!\r\n]/;

/**
 * Resolve how to spawn `cmd args` without a shell. On Windows, .cmd/.bat
 * files (e.g. npm-installed CLIs) can only run through cmd.exe, so their
 * arguments are quoted and anything cmd.exe could interpret is refused.
 */
export function resolveSpawn(cmd, args, { platform = process.platform, env = process.env } = {}) {
  if (platform !== 'win32') return { file: cmd, args, options: {} };
  let resolved = cmd;
  if (!/[\\/]/.test(cmd) && !path.extname(cmd)) {
    const exts = (env.PATHEXT ?? '.COM;.EXE;.BAT;.CMD').split(';').filter(Boolean);
    const dirs = (env.PATH ?? env.Path ?? '').split(';').filter(Boolean);
    outer: for (const d of dirs) {
      for (const ext of exts) {
        const candidate = path.join(d, cmd + ext.toLowerCase());
        if (existsSync(candidate)) {
          resolved = candidate;
          break outer;
        }
      }
    }
  }
  if (/\.(cmd|bat)$/i.test(resolved)) {
    const bad = [resolved, ...args].find((a) => CMD_UNSAFE.test(a));
    if (bad !== undefined) {
      throw new GateError(`cannot safely pass ${JSON.stringify(bad)} to ${path.basename(resolved)} on Windows; run "warden check" and then your deploy command yourself`);
    }
    const line = [resolved, ...args].map((a) => `"${a}"`).join(' ');
    return { file: env.ComSpec ?? 'cmd.exe', args: ['/d', '/s', '/c', `"${line}"`], options: { windowsVerbatimArguments: true } };
  }
  return { file: resolved, args, options: {} };
}

/** Spawn the deploy command with inherited stdio; resolves to its exit code. */
export function runCommand(command, { cwd, spawnImpl = spawn } = {}) {
  const [cmd, ...args] = command;
  const s = resolveSpawn(cmd, args);
  return new Promise((resolve, reject) => {
    const child = spawnImpl(s.file, s.args, { cwd, stdio: 'inherit', ...s.options });
    child.on('error', (err) => reject(new GateError(`could not start "${cmd}": ${err.code === 'ENOENT' ? 'command not found' : err.message}`)));
    child.on('exit', (code, signal) => resolve(code ?? (signal ? 128 : 1)));
  });
}
