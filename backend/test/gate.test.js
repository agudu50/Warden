import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, readFile, readdir, rm } from 'node:fs/promises';
import { readFileSync, existsSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { validateConfig, loadConfig, ConfigError, DEFAULT_CONFIG } from '../src/config.js';
import { globToRegExp, parseIgnoreFile, createIgnore, inlineSuppressions } from '../src/ignore.js';
import { runCheck, resolveSpawn, GateError } from '../src/gate.js';
import { installHooks, uninstallHooks, HOOK_MARKER, hookScript } from '../src/hooks.js';
import { main } from '../src/cli.js';
import { UPGRADEABLE_LOADER, parsePubkey, base58Encode } from '../src/solana.js';

const VULN_RS = readFileSync(fileURLToPath(new URL('../examples/rust/SOL001/vulnerable.rs', import.meta.url)), 'utf8');
const SAFE_RS = readFileSync(fileURLToPath(new URL('../examples/rust/SOL001/safe.rs', import.meta.url)), 'utf8');
const BIN = fileURLToPath(new URL('../bin/warden.js', import.meta.url));

async function project(files) {
  const dir = await mkdtemp(path.join(tmpdir(), 'warden-gate-'));
  for (const [rel, content] of Object.entries(files)) {
    await mkdir(path.dirname(path.join(dir, rel)), { recursive: true });
    await writeFile(path.join(dir, rel), content);
  }
  return dir;
}
const cleanup = (dir) => rm(dir, { recursive: true, force: true });

function capture(extra = {}) {
  let out = '';
  let err = '';
  return {
    io: { stdout: { write: (s) => { out += s; } }, stderr: { write: (s) => { err += s; } }, ...extra },
    get out() { return out; },
    get err() { return err; },
  };
}

// ---------------------------------------------------------------------------
// config
// ---------------------------------------------------------------------------

test('config: defaults and a full valid config', () => {
  assert.deepEqual(validateConfig({}), DEFAULT_CONFIG);
  const cfg = validateConfig({
    failOn: 'medium', online: true, network: 'devnet', rpc: 'https://rpc.example.com',
    programs: ['JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4'],
    ignore: { rules: ['SOL018'], paths: ['examples/'] },
    reports: { dir: 'audit', keep: 5 },
    ai: { enabled: true, provider: 'gemini', model: 'some-gemini-model' },
  });
  assert.equal(cfg.failOn, 'medium');
  assert.equal(cfg.reports.enabled, true);
  assert.deepEqual(cfg.ai, {
    enabled: true, mode: 'explain', provider: 'gemini', model: 'some-gemini-model', apiKeyEnv: 'GEMINI_API_KEY',
    effort: 'high', minSeverity: 'medium', maxFindings: 25,
  });
  assert.equal(validateConfig({ ai: { provider: 'openrouter' } }).ai.apiKeyEnv, 'OPENROUTER_API_KEY');
  assert.equal(validateConfig({ ai: { enabled: true } }).ai.model, 'claude-opus-5-5');
});

test('config: invalid values fail loudly', () => {
  const bad = [
    [{ failon: 'high' }, /unknown key "failon"/],
    [{ failOn: 'severe' }, /failOn/],
    [{ network: 'moon' }, /network/],
    [{ rpc: 'not a url' }, /rpc/],
    [{ programs: ['nope'] }, /invalid address/],
    [{ ignore: { rule: [] } }, /unknown key "ignore.rule"/],
    [{ ignore: { rules: ['sol018'] } }, /rule IDs/],
    [{ reports: { dir: '/abs' } }, /relative/],
    [{ reports: { keep: 0 } }, /positive integer/],
    [{ ai: { provider: 'other' } }, /ai.provider/],
    [{ ai: { mode: 'hunt' } }, /ai.mode/],
    [{ ai: { enabled: true, provider: 'gemini' } }, /ai.model" is required/],
    [{ ai: { apiKeyEnv: 'sk-ant-123' } }, /environment variable name/],
    [[], /JSON object/],
  ];
  for (const [raw, re] of bad) assert.throws(() => validateConfig(raw, 'cfg.json'), (e) => e instanceof ConfigError && re.test(e.message), JSON.stringify(raw));
});

test('config: discovered by walking up; invalid JSON reported', async () => {
  const dir = await project({ 'warden.config.json': '{"failOn":"low"}', 'a/b/x.rs': '' });
  try {
    const found = await loadConfig({ startDir: path.join(dir, 'a', 'b') });
    assert.equal(found.path, path.join(dir, 'warden.config.json'));
    assert.equal(found.config.failOn, 'low');
    await writeFile(path.join(dir, 'warden.config.json'), '{ nope');
    await assert.rejects(loadConfig({ startDir: dir }), /invalid JSON/);
  } finally {
    await cleanup(dir);
  }
});

// ---------------------------------------------------------------------------
// ignore
// ---------------------------------------------------------------------------

test('globToRegExp follows gitignore-style semantics', () => {
  const m = (g, p) => globToRegExp(g).test(p);
  assert.ok(m('*.rs', 'a/b/c.rs'));         // no slash: any depth
  assert.ok(!m('/lib.rs', 'src/lib.rs'));   // leading slash: anchored
  assert.ok(m('src/*.rs', 'src/lib.rs'));
  assert.ok(!m('src/*.rs', 'src/a/lib.rs'));
  assert.ok(m('src/**/*.rs', 'src/a/b/lib.rs'));
  assert.ok(m('src/**/*.rs', 'src/lib.rs'));
  assert.ok(m('examples/', 'examples'));
  assert.ok(m('file?.ts', 'x/file1.ts'));
});

test('parseIgnoreFile and createIgnore', () => {
  const entries = parseIgnoreFile('# comment\nexamples/\nSOL018\nSOL010 legacy/**   # old code\n\n');
  assert.deepEqual(entries.map(({ rule, glob }) => [rule, glob]), [[null, 'examples/'], ['SOL018', null], ['SOL010', 'legacy/**']]);
  assert.throws(() => parseIgnoreFile('!keep.rs'), /not supported/);

  const base = path.resolve('/proj');
  const ig = createIgnore(entries.map((e) => ({ base, ...e, source: `.wardenignore:${e.line}` })));
  assert.ok(ig.isPathIgnored(path.join(base, 'examples', 'x', 'a.rs')));
  assert.ok(!ig.isPathIgnored(path.join(base, 'src', 'a.rs')));
  assert.ok(!ig.isPathIgnored(path.resolve('/other/examples/a.rs')), 'outside the base dir');
  assert.equal(ig.ruleIgnoredAt('SOL018', path.join(base, 'src', 'a.rs')), '.wardenignore:3');
  assert.equal(ig.ruleIgnoredAt('SOL010', path.join(base, 'legacy', 'a', 'b.rs')), '.wardenignore:4');
  assert.equal(ig.ruleIgnoredAt('SOL010', path.join(base, 'src', 'b.rs')), null);
});

test('inlineSuppressions: same line and comment-only line above', () => {
  const src = [
    'let a = x + y; // warden-ignore SOL010',
    '// warden-ignore SOL001, SOL007',
    'pub admin: AccountInfo<\'info>,',
    'name = "x" # warden-ignore: PKG006',
  ].join('\n');
  const m = inlineSuppressions(src);
  assert.deepEqual([...m.get(1)], ['SOL010']);
  assert.deepEqual([...m.get(3)], ['SOL001', 'SOL007']);
  assert.deepEqual([...m.get(4)], ['PKG006']);
  assert.equal(m.get(2).size, 2);
});

// ---------------------------------------------------------------------------
// runCheck
// ---------------------------------------------------------------------------

test('check: BLOCKED on a high finding, writes a timestamped audit report', async () => {
  const dir = await project({ 'programs/p/src/lib.rs': VULN_RS });
  try {
    const now = new Date('2026-11-28T10:00:00.000Z');
    const g = await runCheck({ target: dir, now });
    assert.equal(g.verdict, 'BLOCKED');
    assert.equal(g.blocking, 1);
    assert.equal(g.failOn, 'high');
    assert.equal(g.findings[0].id, 'SOL001');
    assert.equal(g.reportPath, path.join(dir, '.warden', 'reports', '2026-11-28T10-00-00-000Z-check.json'));
    const saved = JSON.parse(await readFile(g.reportPath, 'utf8'));
    assert.equal(saved.verdict, 'BLOCKED');
    assert.equal(saved.timestamp, now.toISOString());
    assert.equal(saved.gate, 'check');
    // the report directory is never scanned
    const again = await runCheck({ target: dir, now: new Date('2026-11-28T10:00:01Z') });
    assert.equal(again.filesScanned, 1);
  } finally {
    await cleanup(dir);
  }
});

test('check: PASS on safe code, and --fail-on overrides config', async () => {
  const dir = await project({ 'lib.rs': SAFE_RS, 'vuln/lib.rs': VULN_RS, 'warden.config.json': '{"failOn":"critical"}' });
  try {
    assert.equal((await runCheck({ target: dir, writeReport: false })).verdict, 'PASS'); // SOL001 is high < critical
    assert.equal((await runCheck({ target: dir, writeReport: false, failOn: 'high' })).verdict, 'BLOCKED');
  } finally {
    await cleanup(dir);
  }
});

test('check: inline comments, .wardenignore and config ignores suppress (and are recorded)', async () => {
  const inline = VULN_RS.replace('pub admin: AccountInfo', '// warden-ignore SOL001\n    pub admin: AccountInfo');
  const dir = await project({
    'a/lib.rs': inline,
    'skipped/lib.rs': VULN_RS,
    'b/lib.rs': VULN_RS,
    '.wardenignore': 'skipped/\n',
    'warden.config.json': JSON.stringify({ ignore: { rules: ['SOL999'], paths: [] } }),
  });
  try {
    let g = await runCheck({ target: dir, writeReport: false });
    assert.equal(g.verdict, 'BLOCKED'); // b/lib.rs still vulnerable
    assert.deepEqual(g.findings.map((f) => f.file), ['b/lib.rs']);
    assert.deepEqual(g.suppressed.map((f) => [f.id, f.file, f.suppressedBy]), [['SOL001', 'a/lib.rs', 'inline comment']]);
    assert.ok(g.warnings.some((w) => /unknown rule SOL999/.test(w)));
    assert.equal(g.ignoreFile, path.join(dir, '.wardenignore'));

    await writeFile(path.join(dir, '.wardenignore'), 'skipped/\nSOL001 b/**\n');
    g = await runCheck({ target: dir, writeReport: false });
    assert.equal(g.verdict, 'PASS');
    assert.equal(g.suppressed.length, 2);
    assert.ok(g.suppressed.some((f) => f.suppressedBy === '.wardenignore:2'));
  } finally {
    await cleanup(dir);
  }
});

test('check: report retention keeps the newest N', async () => {
  const dir = await project({ 'lib.rs': SAFE_RS, 'warden.config.json': '{"reports":{"keep":2}}' });
  try {
    for (let i = 0; i < 4; i++) await runCheck({ target: dir, now: new Date(Date.UTC(2026, 10, 28, 10, 0, i)) });
    const files = await readdir(path.join(dir, '.warden', 'reports'));
    assert.deepEqual(files.sort(), ['2026-11-28T10-00-02-000Z-check.json', '2026-11-28T10-00-03-000Z-check.json']);
  } finally {
    await cleanup(dir);
  }
});

// Mock RPC with one upgradeable program whose authority is the all-zero key (on-curve -> wallet).
const PROG = 'JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4';
const PD = '4Ec7ZxZS6Sbdg5UGSLHbAnM7GQHp2eFd4KYWRexAipQT';
function rpcFetch() {
  const prog = Buffer.alloc(36); prog.writeUInt32LE(2, 0); Buffer.from(parsePubkey(PD)).copy(prog, 4);
  const pd = Buffer.alloc(45); pd.writeUInt32LE(3, 0); pd.writeBigUInt64LE(5n, 4); pd[12] = 1;
  const accounts = { [PROG]: { owner: UPGRADEABLE_LOADER, executable: true, data: prog }, [PD]: { owner: UPGRADEABLE_LOADER, executable: false, data: pd } };
  return async (_url, init) => {
    const req = JSON.parse(init.body);
    if (req.method === 'getBlockTime') return { ok: true, status: 200, json: async () => ({ result: null }) };
    const a = accounts[req.params[0]];
    return { ok: true, status: 200, json: async () => ({ result: { value: a ? { owner: a.owner, executable: a.executable, data: [a.data.toString('base64'), 'base64'] } : null } }) };
  };
}

test('check: configured programs are checked on-chain and located in the config file', async () => {
  const config = `{\n  "failOn": "medium",\n  "network": "devnet",\n  "programs": [\n    "${PROG}"\n  ]\n}\n`;
  const dir = await project({ 'lib.rs': SAFE_RS, 'warden.config.json': config });
  try {
    const g = await runCheck({ target: dir, writeReport: false, fetch: rpcFetch() });
    assert.equal(g.verdict, 'BLOCKED'); // ONC002 (medium) >= medium
    const f = g.findings.find((x) => x.id === 'ONC002');
    assert.equal(f.file, 'warden.config.json');
    assert.equal(f.line, 5);
    assert.match(f.message, /on devnet/);
    assert.equal(g.programs[0].authority, base58Encode(new Uint8Array(32)));

    const down = await runCheck({ target: dir, writeReport: false, fetch: async () => { throw new TypeError('fetch failed'); } });
    assert.equal(down.verdict, 'PASS'); // RPC outage warns, never blocks
    assert.ok(down.warnings.some((w) => /On-chain check for .* failed: could not reach RPC/.test(w)));
  } finally {
    await cleanup(dir);
  }
});

// ---------------------------------------------------------------------------
// CLI: check / deploy / init
// ---------------------------------------------------------------------------

test('warden check: exit codes, JSON output and SARIF file', async () => {
  const dir = await project({ 'lib.rs': VULN_RS });
  try {
    let c = capture();
    assert.equal(await main(['check', dir, '--no-report', '--no-color'], c.io), 1);
    assert.match(c.out, /BLOCKED {2}1 finding\(s\) at or above high\./);
    assert.match(c.out, /\[HIGH\] SOL001 lib\.rs:\d+/);

    c = capture();
    assert.equal(await main(['check', dir, '--no-report', '--fail-on', 'critical'], c.io), 0);
    assert.match(c.out, /PASS {2}no findings at or above critical\./);

    c = capture();
    const sarif = path.join(dir, 'out.sarif');
    assert.equal(await main(['check', dir, '--no-report', '-f', 'json', '--sarif', sarif], c.io), 1);
    assert.equal(JSON.parse(c.out).verdict, 'BLOCKED');
    const log = JSON.parse(await readFile(sarif, 'utf8'));
    assert.equal(log.runs[0].results[0].ruleId, 'SOL001');

    c = capture();
    assert.equal(await main(['check', dir, '--online', '--no-online'], c.io), 2);
  } finally {
    await cleanup(dir);
  }
});

function fakeSpawn(exitCode, calls) {
  return (file, args, opts) => {
    calls.push({ file, args, opts });
    const handlers = {};
    setImmediate(() => handlers.exit?.(exitCode, null));
    return { on: (ev, fn) => { handlers[ev] = fn; } };
  };
}

test('warden deploy: runs the command only on PASS and records it in the report', async () => {
  const dir = await project({ 'lib.rs': SAFE_RS });
  try {
    const calls = [];
    let c = capture({ spawnImpl: fakeSpawn(0, calls) });
    assert.equal(await main(['deploy', '--path', dir, '--', 'anchor', 'deploy', '--provider.cluster', 'devnet'], c.io), 0);
    assert.equal(calls.length, 1);
    assert.match(c.err, /gate passed; running: anchor deploy --provider\.cluster devnet/);
    const reports = await readdir(path.join(dir, '.warden', 'reports'));
    const saved = JSON.parse(await readFile(path.join(dir, '.warden', 'reports', reports[0]), 'utf8'));
    assert.equal(saved.gate, 'deploy');
    assert.deepEqual(saved.deploy.command, ['anchor', 'deploy', '--provider.cluster', 'devnet']);
    assert.equal(saved.deploy.ran, true);
    assert.equal(saved.deploy.exitCode, 0);

    // the deploy command's exit code is passed through
    c = capture({ spawnImpl: fakeSpawn(7, []) });
    assert.equal(await main(['deploy', '--path', dir, '--no-report', '--', 'anchor', 'deploy'], c.io), 7);

    // BLOCKED: never runs the command
    await writeFile(path.join(dir, 'vuln.rs'), VULN_RS);
    const blockedCalls = [];
    c = capture({ spawnImpl: fakeSpawn(0, blockedCalls) });
    assert.equal(await main(['deploy', '--path', dir, '--', 'anchor', 'deploy'], c.io), 1);
    assert.equal(blockedCalls.length, 0);
    assert.match(c.err, /deploy BLOCKED; "anchor deploy" was not run/);

    c = capture();
    assert.equal(await main(['deploy', '--path', dir], c.io), 2); // missing "--"
  } finally {
    await cleanup(dir);
  }
});

test('warden deploy really runs a process (real spawn)', async () => {
  const dir = await project({ 'lib.rs': SAFE_RS });
  try {
    const marker = path.join(dir, 'deployed.txt');
    const c = capture();
    const code = await main(['deploy', '--path', dir, '--no-report', '--', process.execPath, '-e', `require('fs').writeFileSync(${JSON.stringify(marker)}, 'ok'); process.exit(3)`], c.io);
    assert.equal(code, 3);
    assert.equal(readFileSync(marker, 'utf8'), 'ok');
  } finally {
    await cleanup(dir);
  }
});

test('resolveSpawn: Windows .cmd shims go through cmd.exe with quoting; unsafe args refused', async () => {
  const dir = await project({ 'anchor.cmd': '@echo off' });
  try {
    const env = { PATH: dir, PATHEXT: '.EXE;.CMD', ComSpec: 'C:\\Windows\\system32\\cmd.exe' };
    const s = resolveSpawn('anchor', ['deploy', '--provider.cluster', 'devnet'], { platform: 'win32', env });
    assert.equal(s.file, env.ComSpec);
    assert.deepEqual(s.args.slice(0, 3), ['/d', '/s', '/c']);
    assert.equal(s.args[3], `""${path.join(dir, 'anchor.cmd')}" "deploy" "--provider.cluster" "devnet""`);
    assert.equal(s.options.windowsVerbatimArguments, true);
    assert.throws(() => resolveSpawn('anchor', ['x & calc'], { platform: 'win32', env }), GateError);
    assert.deepEqual(resolveSpawn('anchor', ['deploy'], { platform: 'linux', env: {} }), { file: 'anchor', args: ['deploy'], options: {} });
  } finally {
    await cleanup(dir);
  }
});

test('SARIF from the examples meets GitHub Code Scanning upload constraints', async () => {
  const examples = fileURLToPath(new URL('../examples/', import.meta.url));
  const c = capture();
  const out = path.join(await mkdtemp(path.join(tmpdir(), 'warden-sarif-')), 'x.sarif');
  // --no-config: the repository's own .wardenignore excludes the examples
  await main(['scan', examples, '--no-config', '-f', 'sarif', '-o', out], c.io);
  const log = JSON.parse(await readFile(out, 'utf8'));
  assert.equal(log.version, '2.1.0');
  assert.equal(log.runs.length, 1);
  const run = log.runs[0];
  const ruleIds = run.tool.driver.rules.map((r) => r.id);
  assert.equal(new Set(ruleIds).size, ruleIds.length, 'rule ids are unique');
  for (const r of run.tool.driver.rules) {
    assert.ok(r.shortDescription.text && r.fullDescription.text && r.help.markdown, r.id);
    assert.ok(r.properties.tags.includes('security'));
    const sev = Number(r.properties['security-severity']);
    assert.ok(sev >= 0 && sev <= 10, r.id);
  }
  assert.ok(run.results.length > 50);
  for (const res of run.results) {
    assert.ok(['error', 'warning', 'note'].includes(res.level));
    assert.equal(run.tool.driver.rules[res.ruleIndex].id, res.ruleId);
    assert.ok(res.message.text);
    const loc = res.locations?.[0]?.physicalLocation;
    assert.ok(loc, `${res.ruleId} has a location`);
    assert.doesNotMatch(loc.artifactLocation.uri, /^([a-z]+:|\/)|\\/i, 'relative posix uri');
    assert.ok(Number.isInteger(loc.region.startLine) && loc.region.startLine >= 1);
  }
  await rm(path.dirname(out), { recursive: true, force: true });
});

test('warden init writes a valid config and refuses to overwrite', async () => {
  const dir = await project({});
  try {
    let c = capture({ cwd: dir });
    assert.equal(await main(['init'], c.io), 0);
    const cfg = JSON.parse(await readFile(path.join(dir, 'warden.config.json'), 'utf8'));
    assert.deepEqual(validateConfig(cfg).failOn, 'high');
    c = capture({ cwd: dir });
    assert.equal(await main(['init'], c.io), 2);
  } finally {
    await cleanup(dir);
  }
});

// ---------------------------------------------------------------------------
// git pre-push hook, end to end with a real repository and remote
// ---------------------------------------------------------------------------

const hasGit = (() => {
  try { execFileSync('git', ['--version'], { stdio: 'ignore' }); return true; } catch { return false; }
})();

const GIT_ENV = { ...process.env, GIT_AUTHOR_NAME: 'Warden Test', GIT_AUTHOR_EMAIL: 'test@example.invalid', GIT_COMMITTER_NAME: 'Warden Test', GIT_COMMITTER_EMAIL: 'test@example.invalid', NO_COLOR: '1' };
const git = (cwd, ...args) => execFileSync('git', args, { cwd, env: GIT_ENV, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
function gitPush(cwd, ...extra) {
  try {
    return { code: 0, out: execFileSync('git', ['push', ...extra, 'origin', 'HEAD:main'], { cwd, env: GIT_ENV, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }) };
  } catch (e) {
    return { code: e.status, out: `${e.stdout}${e.stderr}` };
  }
}

test('pre-push hook blocks a vulnerable push; --no-verify bypasses; safe code passes', { skip: !hasGit && 'git not installed', timeout: 60000 }, async () => {
  const root = await mkdtemp(path.join(tmpdir(), 'warden-hook-'));
  const remote = path.join(root, 'remote.git');
  const repo = path.join(root, 'repo');
  try {
    git(root, 'init', '--bare', '-q', remote);
    git(root, 'init', '-q', repo);
    git(repo, 'remote', 'add', 'origin', remote);
    await writeFile(path.join(repo, 'lib.rs'), VULN_RS);
    git(repo, 'add', '.');
    git(repo, 'commit', '-q', '-m', 'vulnerable');

    const c = capture({ cwd: repo });
    assert.equal(await main(['install-hooks'], c.io), 0);
    assert.match(c.out, /Installed pre-push hook/);

    let push = gitPush(repo);
    assert.notEqual(push.code, 0, push.out);
    assert.match(push.out, /BLOCKED/);
    assert.match(push.out, /git push --no-verify/);
    const reports = await readdir(path.join(repo, '.warden', 'reports'));
    assert.ok(reports.some((f) => f.endsWith('-pre-push.json')));

    push = gitPush(repo, '--no-verify');
    assert.equal(push.code, 0, push.out);

    await writeFile(path.join(repo, 'lib.rs'), SAFE_RS);
    git(repo, 'commit', '-q', '-am', 'fix');
    push = gitPush(repo);
    assert.equal(push.code, 0, push.out);
    assert.match(push.out, /PASS/);
  } finally {
    await cleanup(root);
  }
});

test('install-hooks never silently replaces a foreign hook; uninstall restores it', { skip: !hasGit && 'git not installed' }, async () => {
  const repo = await mkdtemp(path.join(tmpdir(), 'warden-hook-'));
  try {
    git(repo, 'init', '-q');
    const hook = path.join(repo, '.git', 'hooks', 'pre-push');
    await writeFile(hook, '#!/bin/sh\necho mine\n');
    await assert.rejects(installHooks({ cwd: repo }), /already exists and was not installed by Warden/);

    const r = await installHooks({ cwd: repo, force: true });
    assert.equal(r.backup, `${hook}.warden-backup`);
    assert.ok((await readFile(hook, 'utf8')).includes(HOOK_MARKER));
    assert.equal((await installHooks({ cwd: repo })).updated, true); // reinstall is fine

    const u = await uninstallHooks({ cwd: repo });
    assert.deepEqual([u.removed, u.restored], [true, true]);
    assert.equal(await readFile(hook, 'utf8'), '#!/bin/sh\necho mine\n');
    await assert.rejects(uninstallHooks({ cwd: repo }), /not installed by Warden/);
  } finally {
    await cleanup(repo);
  }
});

test('hook script uses forward-slash absolute paths and passes --fail-on through', () => {
  const s = hookScript({ node: 'C:\\Program Files\\nodejs\\node.exe', bin: 'C:\\All Projects\\Warden\\backend\\bin\\warden.js', failOn: 'medium' });
  assert.match(s, /^#!\/bin\/sh/);
  assert.match(s, /NODE="C:\/Program Files\/nodejs\/node\.exe"/);
  assert.match(s, /check --gate pre-push --fail-on medium/);
  assert.ok(existsSync(BIN));
});
