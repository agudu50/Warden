import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtemp, rm, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { renderSarif } from '../src/report/sarif.js';
import { renderText } from '../src/report/text.js';
import { makeFinding, defineRule } from '../src/finding.js';

const BIN = fileURLToPath(new URL('../bin/warden.js', import.meta.url));

function cli(...args) {
  const r = spawnSync(process.execPath, [BIN, ...args], { encoding: 'utf8', env: { ...process.env, NO_COLOR: '1' } });
  return { code: r.status, stdout: r.stdout, stderr: r.stderr };
}

test('--help prints usage and exits 0', () => {
  const r = cli('--help');
  assert.equal(r.code, 0);
  assert.match(r.stdout, /Usage:/);
  assert.match(r.stdout, /warden scan/);
  assert.match(r.stdout, /--online/);
  assert.equal(cli().code, 0);
});

test('--version prints the package version', async () => {
  const pkg = JSON.parse(await readFile(new URL('../package.json', import.meta.url), 'utf8'));
  const r = cli('--version');
  assert.equal(r.code, 0);
  assert.equal(r.stdout.trim(), pkg.version);
});

test('scan of an empty directory: text, json and sarif all report 0 findings, exit 0', async () => {
  const dir = await mkdtemp(path.join(tmpdir(), 'warden-cli-'));
  try {
    const text = cli('scan', dir);
    assert.equal(text.code, 0, text.stderr);
    assert.match(text.stdout, /No findings\./);
    assert.match(text.stdout, /total 0/);

    const json = cli('scan', dir, '--format', 'json');
    assert.equal(json.code, 0);
    const report = JSON.parse(json.stdout);
    assert.equal(report.schemaVersion, 1);
    assert.deepEqual(report.findings, []);
    assert.equal(report.summary.total, 0);

    const sarif = cli('scan', dir, '-f', 'sarif');
    assert.equal(sarif.code, 0);
    const log = JSON.parse(sarif.stdout);
    assert.equal(log.version, '2.1.0');
    assert.deepEqual(log.runs[0].results, []);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('--out writes the report to a file', async () => {
  const dir = await mkdtemp(path.join(tmpdir(), 'warden-cli-'));
  try {
    const out = path.join(dir, 'report.json');
    const r = cli('scan', dir, '--format', 'json', '--out', out);
    assert.equal(r.code, 0);
    assert.equal(r.stdout, '');
    assert.deepEqual(JSON.parse(await readFile(out, 'utf8')).findings, []);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('usage errors exit 2', () => {
  assert.equal(cli('frobnicate').code, 2);
  assert.equal(cli('scan', '--format', 'xml').code, 2);
  assert.equal(cli('scan', '--fail-on', 'severe').code, 2);
  assert.equal(cli('scan', '--bogus').code, 2);
  assert.equal(cli('scan', 'a', 'b').code, 2);
  const missing = cli('scan', path.join(tmpdir(), 'no-such-dir-warden'));
  assert.equal(missing.code, 2);
  assert.match(missing.stderr, /path not found/);
});

// --- Reporters with a synthetic finding (no real rules exist yet) ----------

const RULE = defineRule({
  id: 'TEST001', title: 'Test rule', severity: 'high', category: 'access-control',
  description: 'desc', fix: 'add a signer check',
});
const RESULT = {
  target: '/tmp/x',
  filesScanned: 1,
  skipped: [],
  findings: [makeFinding(RULE, { file: 'programs/p/src/lib.rs', line: 12, message: 'authority is not a Signer', snippet: '> 12 | pub authority: AccountInfo<\'info>,' })],
};

test('sarif maps findings to rules, levels and locations', () => {
  const log = JSON.parse(renderSarif(RESULT, [RULE]));
  const run = log.runs[0];
  assert.equal(run.tool.driver.rules[0].id, 'TEST001');
  assert.equal(run.tool.driver.rules[0].properties['security-severity'], '8.0');
  assert.deepEqual(run.results[0], {
    ruleId: 'TEST001',
    ruleIndex: 0,
    level: 'error',
    message: { text: 'authority is not a Signer' },
    properties: { severity: 'high' },
    locations: [{
      physicalLocation: {
        artifactLocation: { uri: 'programs/p/src/lib.rs', uriBaseId: '%SRCROOT%' },
        region: { startLine: 12 },
      },
    }],
  });
  // findings whose rule is missing from the catalogue still get a rule entry
  const orphan = JSON.parse(renderSarif(RESULT, []));
  assert.equal(orphan.runs[0].tool.driver.rules[0].id, 'TEST001');
});

test('text report groups by file and shows the summary', () => {
  const out = renderText(RESULT);
  assert.match(out, /programs\/p\/src\/lib\.rs/);
  assert.match(out, /\[HIGH\] TEST001 Test rule/);
  assert.match(out, /Fix: add a signer check/);
  assert.match(out, /1 high/);
  assert.doesNotMatch(out, /\x1b\[/); // no ANSI when color is off
});
