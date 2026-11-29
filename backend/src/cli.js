import { parseArgs } from 'node:util';
import { writeFile } from 'node:fs/promises';
import { existsSync, statSync } from 'node:fs';
import path from 'node:path';
import { scanPath, allRules } from './scanner.js';
import { isSeverity, severityAtLeast } from './finding.js';
import { renderText, renderProgramText, renderGateText, renderExplainText } from './report/text.js';
import { renderJson, renderProgramJson } from './report/json.js';
import { renderSarif } from './report/sarif.js';
import { checkProgram } from './onchain.js';
import { loadConfig, CONFIG_FILE, DEFAULT_CONFIG } from './config.js';
import { runCheck, runCommand, saveReport, buildIgnore } from './gate.js';
import { installHooks, uninstallHooks } from './hooks.js';
import { TOOL_NAME, VERSION } from './version.js';
import { triageFindings } from './ai.js';
import { explainContracts } from './explain.js';
import { openConfiguredDb, migrate, migrationStatus, projectIdentity, upsertProject, pushReports, saveExplanation } from './db.js';
import { createWardenServer } from './server.js';
import { renderAnnotations, renderGateMarkdown } from './report/github.js';
import { appendFile } from 'node:fs/promises';

export const EXIT = Object.freeze({ OK: 0, FINDINGS: 1, ERROR: 2 });

const FORMATS = ['text', 'json', 'sarif'];

const HELP = `${TOOL_NAME} ${VERSION}: security gate for Solana programs, dependencies and deployments

Usage:
  warden check [path] [options]          Run the security gate: PASS or BLOCKED, with an audit report
  warden deploy [options] -- <command>   Run the gate, then the deploy command only if it passes
  warden install-hooks [--force]         Add a git pre-push hook that runs the gate
  warden uninstall-hooks                 Remove the hook (restores a backed-up hook)
  warden init [--force]                  Create a ${CONFIG_FILE} with the defaults
  warden scan [path] [options]           Full findings report (text, JSON or SARIF)
  warden explain [path] [options]        Explain every program function and its attack paths
                                         (static map; with --ai, explained by the configured model)
  warden db <migrate|status|push>        History database (Neon/Postgres): apply migrations, show
                                         status, or upload existing audit reports
  warden program <address> [options]     Check a deployed program's upgradeability
  warden serve [--port 4173]             Open the local web dashboard
  warden --help | --version

Common options:
      --fail-on <severity|none>     Block / exit 1 at or above this severity
                                    (critical|high|medium|low|info|none; default from config, else high)
      --config <file>               Use this config instead of the nearest ${CONFIG_FILE}
      --online / --no-online        Query OSV.dev for advisories (sends only package names and
                                    versions); overrides the config
      --no-color                    Disable colored output (also respects NO_COLOR)
      --ai / --no-ai                AI analysis with the provider in the config's "ai" section:
                                    ai.mode "explain" (default) maps each function's attack
                                    paths; "triage" judges each finding. Advisory: never
                                    changes PASS/BLOCKED
      --ai-dry-run                  Print exactly what would be sent to the AI provider; send nothing
      --engine <auto|ast|regex>     Rust parser: syn-based warden-ast when built (auto, default),
                                    required (ast), or the heuristic parser (regex)

Check / deploy options:
  -f, --format <text|json>          Output format (default: text)
      --sarif <file>                Also write SARIF 2.1.0 (for GitHub Code Scanning)
      --json <file>                 Also write the full gate result as JSON
      --summary <file>              Append a Markdown summary (e.g. $GITHUB_STEP_SUMMARY)
      --annotations                 Print GitHub Actions ::error/::warning annotations
      --no-report                  Don't write an audit report to .warden/reports/
      --path <dir>                  (deploy) directory to check (default: current directory)

Scan options:
  -f, --format <text|json|sarif>    Output format (default: text)
  -o, --out <file>                  Write the report to a file instead of stdout
      --no-config                   Ignore ${CONFIG_FILE} and .wardenignore

Explain options:
  -f, --format <text|json>          Output format (default: text)
  -o, --out <file>                  Write the explanation to a file instead of stdout

Program options:
  -n, --network <name>              mainnet|devnet|testnet|localnet (default: mainnet)
      --rpc <url>                   Custom RPC endpoint (overrides --network)
      --verify                      Also check OtterSec's verified-build registry
  -f, --format <text|json>          Output format (default: text)

Serve options:
      --port <n>                    Port (default 4173)
      --host <name>                 Interface to bind (default 127.0.0.1; keep it local)
      --project <dir>               Project for "Check project" and audit reports (default: .)

Exit codes:
  0  PASS / no findings at or above fail-on (deploy: the deploy command's exit code)
  1  BLOCKED / findings at or above fail-on
  2  usage or runtime error
`;

class UsageError extends Error {}

const COMMON = {
  'fail-on': { type: 'string' },
  config: { type: 'string' },
  online: { type: 'boolean' },
  'no-online': { type: 'boolean' },
  'no-color': { type: 'boolean', default: false },
  ai: { type: 'boolean' },
  'no-ai': { type: 'boolean' },
  'ai-dry-run': { type: 'boolean', default: false },
  engine: { type: 'string' },
  help: { type: 'boolean', short: 'h', default: false },
};

function parseEngine(values) {
  const e = values.engine ?? 'auto';
  if (!['auto', 'ast', 'regex'].includes(e)) throw new UsageError(`invalid --engine "${e}" (expected auto, ast or regex)`);
  return e;
}

function parseAi(values) {
  if (values.ai && values['no-ai']) throw new UsageError('use either --ai or --no-ai, not both');
  if (values.ai) return true;
  if (values['no-ai']) return false;
  return undefined;
}

/** Print the AI payloads of a dry run. */
function printPayloads(io, payloads, aiConfig) {
  if (!payloads.length) {
    io.stdout.write(aiConfig.mode === 'explain'
      ? 'AI dry run: no Solana program code to explain; nothing would be sent.\n'
      : `AI dry run: no findings at or above ai.minSeverity (${aiConfig.minSeverity}); nothing would be sent.\n`);
    return;
  }
  io.stdout.write(`AI dry run: ${payloads.length} request(s) would be sent to ${payloads[0].provider} (${payloads[0].model}). Nothing was sent.
`);
  io.stdout.write(`
--- system prompt (same for every request) ---
${payloads[0].system}
`);
  payloads.forEach((p, i) => io.stdout.write(`
--- request ${i + 1}/${payloads.length}: ${p.label ?? p.finding} ---
${p.user}
`));
}

/**
 * CLI entry point. Returns an exit code instead of exiting so it's testable.
 * @param {string[]} argv
 * @param {{stdout: NodeJS.WritableStream & {isTTY?: boolean}, stderr: NodeJS.WritableStream, fetch?: typeof fetch, spawnImpl?: Function, cwd?: string}} [io]
 *   `fetch` and `spawnImpl` are injectable so tests can mock network calls and processes.
 * @returns {Promise<number>}
 */
export async function main(argv, io = { stdout: process.stdout, stderr: process.stderr }) {
  try {
    return await run(argv, io);
  } catch (err) {
    const hint = err instanceof UsageError || err.code?.startsWith?.('ERR_PARSE_ARGS')
      ? '\nRun "warden --help" for usage.'
      : '';
    io.stderr.write(`warden: ${err.message}${hint}\n`);
    return EXIT.ERROR;
  }
}

async function run(argv, io) {
  const [cmd, ...rest] = argv;
  if (cmd === undefined || cmd === '-h' || cmd === '--help' || cmd === 'help') {
    io.stdout.write(HELP);
    return EXIT.OK;
  }
  if (cmd === '-v' || cmd === '--version') {
    io.stdout.write(`${VERSION}\n`);
    return EXIT.OK;
  }
  const commands = {
    check: checkCommand,
    deploy: deployCommand,
    'install-hooks': installHooksCommand,
    'uninstall-hooks': uninstallHooksCommand,
    init: initCommand,
    scan: scanCommand,
    explain: explainCommand,
    db: dbCommand,
    program: programCommand,
    serve: serveCommand,
  };
  if (!Object.hasOwn(commands, cmd)) throw new UsageError(`unknown command "${cmd}"`);
  return commands[cmd](rest, io);
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

function parse(args, options, { positionals = true } = {}) {
  return parseArgs({ args, allowPositionals: positionals, strict: true, options: { ...COMMON, ...options } });
}

function parseFailOn(value) {
  if (value === undefined) return undefined;
  if (value !== 'none' && !isSeverity(value)) throw new UsageError(`invalid --fail-on "${value}"`);
  return value;
}

function parseOnline(values) {
  if (values.online && values['no-online']) throw new UsageError('use either --online or --no-online, not both');
  if (values.online) return true;
  if (values['no-online']) return false;
  return undefined;
}

function useColor(io, values, toFile = false) {
  return !toFile && !values['no-color'] && !process.env.NO_COLOR && Boolean(io.stdout.isTTY);
}

function exitFor(findings, failOn) {
  if (failOn === 'none') return EXIT.OK;
  return findings.some((f) => severityAtLeast(f.severity, failOn)) ? EXIT.FINDINGS : EXIT.OK;
}

async function emitReport(io, out, format, report, count) {
  if (out) {
    await writeFile(out, report, 'utf8');
    io.stderr.write(`Wrote ${format} report to ${out} (${count} finding(s))\n`);
  } else {
    io.stdout.write(report);
  }
}

/** Make finding paths relative to `cwd` when the scanned target lies inside it. */
function rebaseFindings(g, cwd) {
  const rel = path.relative(cwd, g.target);
  if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) return g;
  const prefix = rel.split(path.sep).join('/');
  const fix = (f) => (f.file && !f.file.startsWith('onchain://') ? { ...f, file: `${prefix}/${f.file}` } : f);
  return { ...g, findings: g.findings.map(fix), suppressed: g.suppressed.map(fix) };
}

/** SARIF for a gate run: on-chain findings without a file location are left out. */
function gateSarif(g) {
  const findings = g.findings.filter((f) => f.file && !f.file.startsWith('onchain://'));
  return renderSarif({ ...g, findings }, allRules());
}

// ---------------------------------------------------------------------------
// gate commands
// ---------------------------------------------------------------------------

const GATE_OPTIONS = {
  format: { type: 'string', short: 'f', default: 'text' },
  sarif: { type: 'string' },
  json: { type: 'string' },
  summary: { type: 'string' },
  annotations: { type: 'boolean', default: false },
  'no-report': { type: 'boolean', default: false },
  gate: { type: 'string' }, // set by the git hook ("pre-push") and the GitHub Action ("ci")
};

function gateOpts(values, io = {}) {
  if (!['text', 'json'].includes(values.format)) throw new UsageError(`invalid --format "${values.format}" (expected text or json)`);
  if (values.gate !== undefined && !/^[a-z][a-z-]{0,30}$/.test(values.gate)) throw new UsageError('invalid --gate name');
  return {
    failOn: parseFailOn(values['fail-on']),
    online: parseOnline(values),
    configPath: values.config,
    writeReport: !values['no-report'],
    ai: parseAi(values),
    engine: parseEngine(values),
    aiDryRun: values['ai-dry-run'],
    aiFetch: io.aiFetch,
    anthropicClient: io.anthropicClient,
  };
}

async function printGate(io, values, g) {
  if (values.format === 'json') io.stdout.write(JSON.stringify(g, null, 2) + '\n');
  else io.stdout.write(renderGateText(g, { color: useColor(io, values), cwd: io.cwd ?? process.cwd() }));
  // SARIF and annotations are resolved by GitHub relative to the repository root
  // (the working directory in CI), not the scanned subdirectory.
  const rooted = rebaseFindings(g, io.cwd ?? process.cwd());
  if (values.sarif) {
    await writeFile(values.sarif, gateSarif(rooted), 'utf8');
    io.stderr.write(`Wrote SARIF to ${values.sarif}\n`);
  }
  if (values.json) await writeFile(values.json, JSON.stringify(g, null, 2) + '\n', 'utf8');
  if (values.summary) await appendFile(values.summary, renderGateMarkdown(rooted), 'utf8');
  if (values.annotations) io.stdout.write(renderAnnotations(rooted));
}

async function checkCommand(args, io) {
  const { values, positionals } = parse(args, GATE_OPTIONS);
  if (values.help) return help(io);
  if (positionals.length > 1) throw new UsageError('check takes at most one path');
  const g = await runCheck({ target: positionals[0] ?? '.', gate: values.gate ?? 'check', fetch: io.fetch, ...gateOpts(values, io) });
  if (values['ai-dry-run']) {
    printPayloads(io, g.aiPayloads ?? [], (await loadConfig({ startDir: g.target, configPath: values.config })).config.ai);
    return EXIT.OK;
  }
  await printGate(io, values, g);
  return g.verdict === 'PASS' ? EXIT.OK : EXIT.FINDINGS;
}

async function deployCommand(args, io) {
  const sep = args.indexOf('--');
  if (sep < 0 || sep === args.length - 1) {
    throw new UsageError('put the deploy command after "--", e.g. warden deploy -- anchor deploy --provider.cluster devnet');
  }
  const command = args.slice(sep + 1);
  const { values } = parse(args.slice(0, sep), { ...GATE_OPTIONS, path: { type: 'string', default: '.' } }, { positionals: false });
  if (values.help) return help(io);
  if (values['ai-dry-run']) throw new UsageError('--ai-dry-run is for "warden check" and "warden scan"');

  const g = await runCheck({ target: values.path, gate: 'deploy', fetch: io.fetch, ...gateOpts(values, io) });
  g.deploy = { command, ran: false, exitCode: null, startedAt: null, finishedAt: null };
  await saveReport(g);
  await printGate(io, values, g);

  if (g.verdict !== 'PASS') {
    io.stderr.write(`warden: deploy BLOCKED; "${command.join(' ')}" was not run.\n`);
    return EXIT.FINDINGS;
  }
  io.stderr.write(`warden: gate passed; running: ${command.join(' ')}\n`);
  g.deploy.ran = true;
  g.deploy.startedAt = new Date().toISOString();
  await saveReport(g);
  let code;
  try {
    code = await runCommand(command, { cwd: path.resolve(values.path), spawnImpl: io.spawnImpl });
  } finally {
    g.deploy.finishedAt = new Date().toISOString();
    g.deploy.exitCode = code ?? null;
    await saveReport(g);
  }
  io.stderr.write(code === 0 ? 'warden: deploy command finished successfully.\n' : `warden: deploy command exited with code ${code}.\n`);
  return code;
}

async function installHooksCommand(args, io) {
  const { values } = parse(args, { force: { type: 'boolean', default: false } }, { positionals: false });
  if (values.help) return help(io);
  const r = await installHooks({ cwd: io.cwd ?? process.cwd(), force: values.force, failOn: parseFailOn(values['fail-on']) });
  io.stdout.write(`${r.updated ? 'Updated' : 'Installed'} pre-push hook: ${r.path}\n`);
  if (r.backup) io.stdout.write(`Your previous hook was saved to ${r.backup} (restored by "warden uninstall-hooks").\n`);
  io.stdout.write('Pushes are now blocked when "warden check" reports findings at or above fail-on.\n');
  io.stdout.write('Emergency bypass (not recommended; the CI gate still runs): git push --no-verify\n');
  return EXIT.OK;
}

async function uninstallHooksCommand(args, io) {
  const { values } = parse(args, {}, { positionals: false });
  if (values.help) return help(io);
  const r = await uninstallHooks({ cwd: io.cwd ?? process.cwd() });
  if (!r.removed) io.stdout.write('No pre-push hook installed.\n');
  else io.stdout.write(r.restored ? `Removed Warden's hook and restored your previous one: ${r.path}\n` : `Removed pre-push hook: ${r.path}\n`);
  return EXIT.OK;
}

async function initCommand(args, io) {
  const { values } = parse(args, { force: { type: 'boolean', default: false } }, { positionals: false });
  if (values.help) return help(io);
  const file = path.join(io.cwd ?? process.cwd(), CONFIG_FILE);
  if (existsSync(file) && !values.force) throw new UsageError(`${CONFIG_FILE} already exists (use --force to overwrite)`);
  const { rpc: _rpc, ...template } = DEFAULT_CONFIG;
  await writeFile(file, JSON.stringify(template, null, 2) + '\n', 'utf8');
  io.stdout.write(`Created ${file}\n`);
  return EXIT.OK;
}

function help(io) {
  io.stdout.write(HELP);
  return EXIT.OK;
}

// ---------------------------------------------------------------------------
// scan / program
// ---------------------------------------------------------------------------

async function scanCommand(args, io) {
  const { values, positionals } = parse(args, {
    format: { type: 'string', short: 'f', default: 'text' },
    out: { type: 'string', short: 'o' },
    'no-config': { type: 'boolean', default: false },
  });
  if (values.help) return help(io);
  if (positionals.length > 1) throw new UsageError('scan takes at most one path');
  if (!FORMATS.includes(values.format)) {
    throw new UsageError(`invalid --format "${values.format}" (expected ${FORMATS.join(', ')})`);
  }
  const target = positionals[0] ?? '.';

  let failOn = parseFailOn(values['fail-on']);
  let online = parseOnline(values);
  let ignore;
  let aiConfig = DEFAULT_CONFIG.ai;
  let aiOn = parseAi(values);
  if (!values['no-config'] && existsSync(target)) {
    const startDir = statSync(target).isDirectory() ? target : path.dirname(target);
    const configInfo = await loadConfig({ startDir, configPath: values.config });
    failOn ??= configInfo.config.failOn;
    online ??= configInfo.config.online;
    aiConfig = configInfo.config.ai;
    aiOn ??= aiConfig.enabled;
    ({ ignore } = await buildIgnore(configInfo, startDir));
  }
  failOn ??= 'high';

  const explainMode = aiConfig.mode === 'explain';
  const wantAi = Boolean(aiOn || values['ai-dry-run']);
  const result = await scanPath(target, { online: online ?? false, fetch: io.fetch, ignore, engine: parseEngine(values), keepSources: wantAi && explainMode });
  if (wantAi && explainMode) {
    const e = await explainContracts(result.sources, {
      findings: result.findings, ai: true, dryRun: values['ai-dry-run'], config: aiConfig,
      fetch: io.aiFetch, anthropicClient: io.anthropicClient,
    });
    if (values['ai-dry-run']) {
      printPayloads(io, e.payloads.map((p) => ({ ...p, label: `program ${p.program}` })), aiConfig);
      return EXIT.OK;
    }
    result.warnings.push(...e.warnings);
    result.explanation = { ai: e.ai, programs: e.programs };
  } else if (wantAi && result.findings.length) {
    const t = await triageFindings(result.findings, {
      config: aiConfig,
      rules: new Map(allRules().map((r) => [r.id, r])),
      sources: result.sources,
      dryRun: values['ai-dry-run'],
      fetch: io.aiFetch,
      anthropicClient: io.anthropicClient,
    });
    if (values['ai-dry-run']) {
      printPayloads(io, t.payloads, aiConfig);
      return EXIT.OK;
    }
    result.warnings.push(...t.warnings);
  } else if (values['ai-dry-run']) {
    printPayloads(io, [], aiConfig);
    return EXIT.OK;
  }
  // Machine-readable formats keep warnings in the report; surface them on stderr too.
  if (values.format !== 'text' || values.out) {
    for (const w of result.warnings) io.stderr.write(`warden: warning: ${w}\n`);
  }

  let report;
  if (values.format === 'json') report = renderJson(result);
  else if (values.format === 'sarif') report = renderSarif(result, allRules());
  else {
    const color = useColor(io, values, Boolean(values.out));
    report = renderText(result, { color });
    if (result.explanation) report += '\n' + renderExplainText({ ...result.explanation, warnings: [] }, { color });
  }

  await emitReport(io, values.out, values.format, report, result.findings.length);
  return exitFor(result.findings, failOn);
}

async function dbCommand(args, io) {
  const [sub, ...rest] = args;
  const { values, positionals } = parse(rest, {}, { positionals: true });
  if (values.help || !sub || sub === '--help' || sub === '-h') return help(io);
  if (!['migrate', 'status', 'push'].includes(sub)) throw new UsageError(`unknown db command "${sub}" (expected migrate, status or push)`);
  if (positionals.length > 1) throw new UsageError(`db ${sub} takes at most one path`);
  const startDir = positionals[0] ?? io.cwd ?? '.';
  const configInfo = await loadConfig({ startDir, configPath: values.config });
  const { database } = configInfo.config;
  if (!database.enabled) {
    throw new UsageError(`the database is off; set "database": {"enabled": true} in ${CONFIG_FILE} and put ${database.urlEnv} in the environment or a .env file`);
  }
  const db = await (io.openDb ?? openConfiguredDb)(database, { dir: configInfo.dir, migrate: sub === 'migrate' });
  try {
    if (sub === 'migrate') {
      const r = await migrate(db);
      io.stdout.write(`Database ${db.where}: ${r.applied.length ? `applied ${r.applied.join(', ')}` : 'already up to date'} (${r.applied.length + r.already.length} migration(s) in total)\n`);
    } else if (sub === 'status') {
      const s = await migrationStatus(db);
      io.stdout.write(`Database ${db.where}\n  applied: ${s.applied.join(', ') || 'none'}\n  pending: ${s.pending.join(', ') || 'none'}\n`);
      if (s.pending.length) {
        io.stdout.write('Run "warden db migrate" to apply the pending migrations.\n');
        return EXIT.FINDINGS;
      }
    } else {
      const projectDir = configInfo.path ? configInfo.dir : path.resolve(startDir);
      const projectId = await upsertProject(db, projectIdentity(projectDir));
      const dir = path.resolve(configInfo.dir, configInfo.config.reports.dir);
      const r = await pushReports(db, projectId, dir);
      io.stdout.write(`Stored ${r.stored} report(s) from ${path.relative(io.cwd ?? process.cwd(), dir) || dir} in ${db.where}${r.skipped.length ? `; skipped ${r.skipped.length} unreadable file(s)` : ''}\n`);
    }
  } finally {
    await db.close();
  }
  return EXIT.OK;
}

async function explainCommand(args, io) {
  const { values, positionals } = parse(args, {
    format: { type: 'string', short: 'f', default: 'text' },
    out: { type: 'string', short: 'o' },
    'no-config': { type: 'boolean', default: false },
  });
  if (values.help) return help(io);
  if (positionals.length > 1) throw new UsageError('explain takes at most one path');
  if (!['text', 'json'].includes(values.format)) throw new UsageError(`invalid --format "${values.format}" (expected text or json)`);
  const target = positionals[0] ?? '.';
  if (!existsSync(target)) throw new UsageError(`path not found: ${target}`);

  let aiConfig = DEFAULT_CONFIG.ai;
  let aiOn = parseAi(values);
  let ignore;
  let configInfo = null;
  let startDir = null;
  if (!values['no-config']) {
    startDir = statSync(target).isDirectory() ? target : path.dirname(target);
    configInfo = await loadConfig({ startDir, configPath: values.config });
    aiConfig = configInfo.config.ai;
    aiOn ??= aiConfig.enabled;
    ({ ignore } = await buildIgnore(configInfo, startDir));
  }
  const scan = await scanPath(target, { ignore, engine: parseEngine(values), keepSources: true });
  const e = await explainContracts(scan.sources, {
    findings: scan.findings, ai: Boolean(aiOn), dryRun: values['ai-dry-run'], config: aiConfig,
    fetch: io.aiFetch, anthropicClient: io.anthropicClient,
  });
  if (values['ai-dry-run']) {
    printPayloads(io, e.payloads.map((p) => ({ ...p, label: `program ${p.program}` })), { ...aiConfig, mode: 'explain' });
    return EXIT.OK;
  }
  // AI explanations cost money: keep them in the history database when it's on (best effort).
  if (e.ai?.explained && configInfo?.config.database.enabled) {
    let db;
    try {
      db = await (io.openDb ?? openConfiguredDb)(configInfo.config.database, { dir: configInfo.dir });
      const projectId = await upsertProject(db, projectIdentity(configInfo.path ? configInfo.dir : path.resolve(startDir)));
      const s = await saveExplanation(db, projectId, { ai: e.ai, programs: e.programs });
      io.stderr.write(`Stored the explanation in ${db.where} (#${s.id})\n`);
    } catch (err) {
      e.warnings.push(`Explanation not stored in the database: ${err.message}`);
    } finally {
      await db?.close().catch(() => {});
    }
  }
  const report = values.format === 'json'
    ? JSON.stringify({ tool: { name: TOOL_NAME, version: VERSION }, target: scan.target, ai: e.ai, warnings: e.warnings, programs: e.programs }, null, 2) + '\n'
    : renderExplainText(e, { color: useColor(io, values, Boolean(values.out)) });
  if (values.out) {
    await writeFile(values.out, report, 'utf8');
    io.stderr.write(`Wrote explanation of ${e.programs.length} program(s) to ${values.out}\n`);
  } else io.stdout.write(report);
  // Advisory: explaining never fails the command; only errors exit non-zero.
  return EXIT.OK;
}

async function programCommand(args, io) {
  const { values, positionals } = parse(args, {
    network: { type: 'string', short: 'n', default: 'mainnet' },
    rpc: { type: 'string' },
    verify: { type: 'boolean', default: false },
    format: { type: 'string', short: 'f', default: 'text' },
    out: { type: 'string', short: 'o' },
  });
  if (values.help) return help(io);
  if (positionals.length !== 1) throw new UsageError('program takes exactly one address');
  if (!['text', 'json'].includes(values.format)) {
    throw new UsageError(`invalid --format "${values.format}" for program (expected text or json)`);
  }
  if (values.rpc) {
    try {
      new URL(values.rpc);
    } catch {
      throw new UsageError(`invalid --rpc URL "${values.rpc}"`);
    }
  }
  const failOn = parseFailOn(values['fail-on']) ?? 'high';

  const report = await checkProgram(positionals[0], {
    network: values.network,
    rpc: values.rpc,
    verify: values.verify,
    fetch: io.fetch,
  });
  let text;
  if (values.format === 'json') {
    text = renderProgramJson(report);
    for (const w of report.warnings) io.stderr.write(`warden: warning: ${w}\n`);
  } else {
    text = renderProgramText(report, { color: useColor(io, values, Boolean(values.out)) });
  }
  await emitReport(io, values.out, values.format, text, report.findings.length);
  return exitFor(report.findings, failOn);
}

async function serveCommand(args, io) {
  const { values } = parse(args, {
    port: { type: 'string', default: '4173' },
    host: { type: 'string', default: '127.0.0.1' },
    project: { type: 'string', default: '.' },
    'client-dir': { type: 'string' },
  }, { positionals: false });
  if (values.help) return help(io);
  const port = Number(values.port);
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new UsageError(`invalid --port "${values.port}"`);
  if (!existsSync(values.project)) throw new UsageError(`project directory not found: ${values.project}`);
  const loopback = ['127.0.0.1', 'localhost', '::1'].includes(values.host);
  const server = createWardenServer({
    projectDir: values.project,
    clientDir: values['client-dir'],
    fetch: io.fetch,
    // A non-loopback bind is reachable from the network; its own name must be allowed explicitly.
    allowedHosts: loopback ? [] : [values.host],
  });
  await new Promise((resolve, reject) => {
    server.once('error', (err) => reject(err.code === 'EADDRINUSE' ? new UsageError(`port ${port} is already in use (try --port)`) : err));
    server.listen(port, values.host, resolve);
  });
  const { port: actual } = server.address();
  const shown = values.host.includes(':') ? `[${values.host}]` : values.host === '127.0.0.1' ? 'localhost' : values.host;
  io.stdout.write(`${TOOL_NAME} dashboard: http://${shown}:${actual}
Project: ${path.resolve(values.project)}
Press Ctrl+C to stop.
`);
  if (!loopback) io.stderr.write('warden: warning: the dashboard is reachable from other machines on this network. It has no authentication.\n');
  io.server = server;
  return new Promise((resolve) => server.on('close', () => resolve(EXIT.OK)));
}
