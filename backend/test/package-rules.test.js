import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, existsSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { scanPath } from '../src/scanner.js';
import { rules, scanPackages, typosquatTarget, extractDependencies, KNOWN_ADVISORIES } from '../src/rules/packages.js';
import { scanRust } from '../src/rules/rust.js';
import {
  parseYarnLock, parsePnpmLock, parsePackageLock, parseCargoLock, parseCargoToml, npmSpecKind,
} from '../src/rules/package-parse.js';
import { queryOsv, mapOsvSeverity, fixedVersion } from '../src/osv.js';
import { rangeAllowsBelow } from '../src/util.js';

const FIXTURES = fileURLToPath(new URL('../examples/packages/', import.meta.url));

// ---------------------------------------------------------------------------
// Mock OSV API (no network in tests)
// ---------------------------------------------------------------------------

const resp = (body, status = 200) => ({ ok: status < 300, status, json: async () => body });

function mockOsv(db) {
  const calls = [];
  const fetch = async (url, init = {}) => {
    calls.push({ url, body: init.body });
    if (url.endsWith('/querybatch')) {
      const { queries } = JSON.parse(init.body);
      return resp({
        results: queries.map((q) => {
          const v = db[`${q.package.ecosystem}|${q.package.name}|${q.version}`];
          return v ? { vulns: v.map((x) => ({ id: x.id, modified: '2024-01-01T00:00:00Z' })) } : {};
        }),
      });
    }
    const id = decodeURIComponent(url.split('/').pop());
    const v = Object.values(db).flat().find((x) => x.id === id);
    return v ? resp(v) : resp({ message: 'not found' }, 404);
  };
  return { fetch, calls };
}

// Synthetic advisory: clearly fake ID, used only to exercise the mapping.
const FAKE_LODASH = {
  id: 'TEST-OSV-0001',
  aliases: ['TEST-ALIAS-0001'],
  summary: 'Synthetic test advisory',
  database_specific: { severity: 'HIGH' },
  affected: [{ package: { ecosystem: 'npm', name: 'lodash' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '4.17.21' }] }] }],
};

// ---------------------------------------------------------------------------
// Fixture contract
// ---------------------------------------------------------------------------

test('there are 11 PKG rules with complete metadata', () => {
  assert.equal(rules.length, 11);
  for (const r of rules) {
    for (const k of ['id', 'title', 'severity', 'category', 'description', 'fix', 'falsePositives', 'falseNegatives']) {
      assert.ok(typeof r[k] === 'string' && r[k].length > 0, `${r.id} missing ${k}`);
    }
  }
});

for (const rule of rules) {
  const dir = path.join(FIXTURES, rule.id);
  test(`${rule.id} has vulnerable and safe fixtures`, () => {
    assert.ok(existsSync(dir), `missing examples/packages/${rule.id}/`);
    const subdirs = readdirSync(dir);
    assert.ok(subdirs.some((d) => d.startsWith('vulnerable')));
    assert.ok(subdirs.some((d) => d.startsWith('safe')));
  });
  if (!existsSync(dir) || rule.id === 'PKG011') continue; // PKG011 needs OSV, tested below

  for (const sub of readdirSync(dir)) {
    test(`${rule.id}/${sub}`, async () => {
      const { findings } = await scanPath(path.join(dir, sub));
      if (sub.startsWith('vulnerable')) {
        assert.ok(findings.some((f) => f.id === rule.id),
          `expected ${rule.id}, got: ${findings.map((f) => `${f.id}@${f.file}:${f.line}`).join(', ') || 'nothing'}`);
      } else {
        assert.deepEqual(findings.map((f) => `${f.id}@${f.file}:${f.line}: ${f.message}`), []);
      }
    });
  }
}

// ---------------------------------------------------------------------------
// PKG011 / OSV
// ---------------------------------------------------------------------------

test('PKG011 reports OSV advisories with mapped severity and fix version', async () => {
  const { fetch } = mockOsv({ 'npm|lodash|4.17.20': [FAKE_LODASH] });
  const vuln = await scanPath(path.join(FIXTURES, 'PKG011', 'vulnerable'), { online: true, fetch });
  const hits = vuln.findings.filter((f) => f.id === 'PKG011');
  assert.equal(hits.length, 1);
  assert.equal(hits[0].severity, 'high');
  assert.match(hits[0].message, /lodash@4\.17\.20: TEST-OSV-0001 \(TEST-ALIAS-0001\)/);
  assert.equal(hits[0].fix, 'Upgrade lodash to 4.17.21 or later.');
  assert.equal(hits[0].file, 'package-lock.json');
  assert.ok(hits[0].line > 1);
  assert.deepEqual(vuln.warnings, []);

  const safe = await scanPath(path.join(FIXTURES, 'PKG011', 'safe'), { online: true, fetch });
  assert.deepEqual(safe.findings, []);
});

test('OSV requests contain only ecosystem, name and version', async () => {
  const { fetch, calls } = mockOsv({});
  await scanPath(path.join(FIXTURES, 'PKG011', 'vulnerable'), { online: true, fetch });
  const batch = calls.find((c) => c.url.endsWith('/querybatch'));
  const { queries } = JSON.parse(batch.body);
  assert.deepEqual(queries, [{ package: { name: 'lodash', ecosystem: 'npm' }, version: '4.17.20' }]);
  assert.deepEqual(Object.keys(JSON.parse(batch.body)), ['queries']);
});

test('offline / failing OSV degrades to a warning and keeps offline findings', async () => {
  const fetch = async () => { throw new TypeError('fetch failed'); };
  const result = await scanPath(path.join(FIXTURES, 'PKG001', 'vulnerable-npm'), { online: true, fetch });
  assert.ok(result.findings.some((f) => f.id === 'PKG001'));
  assert.ok(!result.findings.some((f) => f.id === 'PKG011'));
  assert.equal(result.warnings.length, 1);
  assert.match(result.warnings[0], /OSV lookup failed \(fetch failed\)/);
});

test('HTTP errors from OSV degrade to a warning', async () => {
  const fetch = async () => resp({}, 503);
  const { warnings } = await queryOsv([{ ecosystem: 'npm', name: 'a', version: '1.0.0' }], { fetch });
  assert.match(warnings[0], /HTTP 503/);
});

test('advisories already reported offline (by ID or alias) are not duplicated by PKG011', async () => {
  const db = {
    'npm|@solana/web3.js|1.95.6': [
      { id: 'GHSA-jcxm-7wvp-g6p5', aliases: ['CVE-2024-54134'], database_specific: { severity: 'HIGH' } },
      { id: 'MAL-2024-11183' },
    ],
  };
  const { fetch } = mockOsv(db);
  const { findings } = await scanPath(path.join(FIXTURES, 'PKG001', 'vulnerable-npm'), { online: true, fetch });
  assert.deepEqual(findings.map((f) => f.id), ['PKG001']);
});

test('--online with no exact versions warns instead of querying', async () => {
  let called = false;
  const fetch = async () => { called = true; return resp({}); };
  const { warnings } = await scanPath(path.join(FIXTURES, 'PKG009', 'safe'), { online: true, fetch });
  assert.equal(called, false);
  assert.match(warnings[0], /no exact dependency versions/);
});

test('mapOsvSeverity and fixedVersion', () => {
  assert.equal(mapOsvSeverity({ id: 'MAL-2024-1' }), 'critical');
  assert.equal(mapOsvSeverity({ id: 'X', database_specific: { severity: 'MODERATE' } }), 'medium');
  assert.equal(mapOsvSeverity({ id: 'X', database_specific: { severity: 'LOW' } }), 'low');
  assert.equal(mapOsvSeverity({ id: 'RUSTSEC-X', affected: [{ database_specific: { informational: 'unmaintained' } }] }), 'low');
  assert.equal(mapOsvSeverity({ id: 'X' }), 'medium');
  assert.equal(fixedVersion(FAKE_LODASH, 'npm', 'lodash'), '4.17.21');
  assert.equal(fixedVersion(FAKE_LODASH, 'crates.io', 'lodash'), null);
});

test('README rule table lists every PKG rule', () => {
  const readme = readFileSync(fileURLToPath(new URL('../README.md', import.meta.url)), 'utf8');
  for (const r of rules) {
    const sev = r.id === 'PKG011' ? 'varies' : r.severity;
    assert.ok(readme.includes(`| ${r.id} | ${sev} |`), `README is missing or has a stale row for ${r.id}`);
  }
});

test('known advisory table matches the verified IDs', () => {
  assert.deepEqual(KNOWN_ADVISORIES.map((a) => a.ids[0]), ['CVE-2024-54134', 'RUSTSEC-2022-0093', 'RUSTSEC-2024-0344']);
});

// ---------------------------------------------------------------------------
// Secrets are never echoed in reports
// ---------------------------------------------------------------------------

test('PKG010 and SOL015 snippets are redacted', async () => {
  const env = await scanPath(path.join(FIXTURES, 'PKG010', 'vulnerable-env'));
  const f = env.findings.find((x) => x.id === 'PKG010');
  assert.doesNotMatch(f.snippet, /5KJvsngHeMpm/);
  assert.match(f.snippet, /PRIVATE_KEY=\*{20,}/);

  const json = await scanPath(path.join(FIXTURES, 'PKG010', 'vulnerable-json'));
  assert.doesNotMatch(json.findings[0].snippet, /174/);

  const rs = readFileSync(fileURLToPath(new URL('../examples/rust/SOL015/vulnerable.rs', import.meta.url)), 'utf8');
  for (const s of scanRust('x.rs', rs).filter((x) => x.id === 'SOL015')) {
    assert.doesNotMatch(s.snippet, /174, 47|5KJvsngHeMpm/);
  }
});

// ---------------------------------------------------------------------------
// Rule details
// ---------------------------------------------------------------------------

test('typosquatTarget', () => {
  assert.equal(typosquatTarget('@solana/web3.js'), null);
  assert.equal(typosquatTarget('@solana/anything-else'), null); // official scope
  assert.deepEqual(typosquatTarget('@solan/web3.js'), { target: '@solana/web3.js', distance: 1 });
  assert.deepEqual(typosquatTarget('@coraI-xyz/anchor'), { target: '@coral-xyz/anchor', distance: 1 });
  assert.equal(typosquatTarget('react'), null);
});

test('npm alias to a compromised version is caught', () => {
  const src = '{"dependencies": {"web3": "npm:@solana/web3.js@1.95.7"}}';
  assert.deepEqual(scanPackages('package.json', src).map((f) => f.id), ['PKG001']);
});

test('PKG009 ignores non-Solana workspaces', () => {
  const src = '[workspace]\nmembers = ["crates/*"]\n';
  assert.deepEqual(scanPackages('Cargo.toml', src), []);
  // ...but an Anchor.toml next to it makes it Solana-related
  assert.deepEqual(scanPackages('Cargo.toml', src, { files: new Set(['Cargo.toml', 'Anchor.toml']) }).map((f) => f.id), ['PKG009']);
});

test('Cargo.toml advisory check is skipped when a Cargo.lock exists in an ancestor directory', () => {
  const src = '[dependencies]\ned25519-dalek = "1.0"\n';
  assert.deepEqual(scanPackages('programs/p/Cargo.toml', src).map((f) => f.id), ['PKG007']);
  const ctx = { files: new Set(['Cargo.lock', 'programs/p/Cargo.toml']) };
  assert.deepEqual(scanPackages('programs/p/Cargo.toml', src, ctx), []);
});

test('Cargo.lock entries without a registry source (workspace crates) are ignored', () => {
  const lock = '[[package]]\nname = "ed25519-dalek"\nversion = "1.0.1"\n';
  assert.deepEqual(scanPackages('Cargo.lock', lock), []);
  assert.deepEqual(extractDependencies('Cargo.lock', lock), []);
});

test('install-time hooks only; other scripts may use curl', () => {
  const src = '{"scripts": {"download": "curl https://x | sh"}}';
  assert.deepEqual(scanPackages('package.json', src), []);
});

// ---------------------------------------------------------------------------
// Parsers
// ---------------------------------------------------------------------------

test('parseYarnLock: classic and berry', () => {
  const classic = '"@a/b@^1.0.0", "@a/b@^1.1.0":\n  version "1.2.3"\n\nc@~2:\n  version "2.0.1"\n';
  assert.deepEqual(parseYarnLock(classic).map((e) => `${e.name}@${e.version}`), ['@a/b@1.2.3', 'c@2.0.1']);
  const berry = '__metadata:\n  version: 6\n\n"@solana/web3.js@npm:^1.95.0":\n  version: 1.95.6\n  resolution: "@solana/web3.js@npm:1.95.6"\n';
  assert.deepEqual(parseYarnLock(berry).map((e) => `${e.name}@${e.version}`), ['@solana/web3.js@1.95.6']);
});

test('parsePnpmLock: v5, v6 and v9 keys', () => {
  const v5 = 'packages:\n\n  /@solana/web3.js/1.95.6:\n    resolution: {}\n  /bs58/4.0.1_peer:\n    resolution: {}\n';
  const v6 = 'packages:\n\n  /@solana/web3.js@1.95.6(encoding@0.1.13):\n    resolution: {}\n';
  const v9 = "packages:\n\n  '@solana/web3.js@1.95.6':\n    resolution: {}\n";
  assert.deepEqual(parsePnpmLock(v5).map((e) => `${e.name}@${e.version}`), ['@solana/web3.js@1.95.6', 'bs58@4.0.1']);
  assert.deepEqual(parsePnpmLock(v6).map((e) => `${e.name}@${e.version}`), ['@solana/web3.js@1.95.6']);
  assert.deepEqual(parsePnpmLock(v9).map((e) => `${e.name}@${e.version}`), ['@solana/web3.js@1.95.6']);
});

test('parsePackageLock: v1 nested and v3 nested node_modules', () => {
  const v1 = '{"lockfileVersion":1,"dependencies":{"a":{"version":"1.0.0","dependencies":{"b":{"version":"2.0.0"}}}}}';
  assert.deepEqual(parsePackageLock(v1).map((e) => `${e.name}@${e.version}`), ['a@1.0.0', 'b@2.0.0']);
  const v3 = '{"packages":{"":{},"node_modules/a":{"version":"1.0.0"},"node_modules/a/node_modules/@s/b":{"version":"2.0.0"},"node_modules/l":{"link":true}}}';
  assert.deepEqual(parsePackageLock(v3).map((e) => `${e.name}@${e.version}`), ['a@1.0.0', '@s/b@2.0.0']);
  assert.deepEqual(parsePackageLock('not json'), []);
});

test('parseCargoLock and parseCargoToml', () => {
  const lock = '[[package]]\nname = "a"\nversion = "1.0.0"\nsource = "registry+https://x"\n\n[[package]]\nname = "local"\nversion = "0.1.0"\n';
  assert.deepEqual(parseCargoLock(lock).map((e) => [e.name, e.version, e.source]), [['a', '1.0.0', 'registry+https://x'], ['local', '0.1.0', null]]);

  const toml = [
    '[dependencies]',
    'a = "1.2"  # comment',
    'b = { version = "0.3", features = ["x"] }',
    'c.workspace = true',
    'renamed = { package = "real-name", version = "2" }',
    '[dependencies.d]',
    'git = "https://g/d"',
    'rev = "abc"',
    '[profile.release]',
    'overflow-checks = true',
  ].join('\n');
  const t = parseCargoToml(toml);
  assert.deepEqual(t.deps.map((d) => [d.name, d.req, d.workspace, d.git, d.rev]), [
    ['a', '1.2', false, null, null],
    ['b', '0.3', false, null, null],
    ['c', null, true, null, null],
    ['real-name', '2', false, null, null],
    ['d', null, false, 'https://g/d', 'abc'],
  ]);
  assert.equal(t.sections.get('profile.release').entries['overflow-checks'], true);
});

test('npmSpecKind', () => {
  const k = (s) => npmSpecKind(s, 'x').kind;
  assert.equal(k('1.2.3'), 'exact');
  assert.equal(k('=1.2.3'), 'exact');
  assert.equal(k('^1.2.3'), 'range');
  assert.equal(k('*'), 'wildcard');
  assert.equal(k(''), 'wildcard');
  assert.equal(k('latest'), 'tag');
  assert.equal(k('github:a/b'), 'git');
  assert.equal(k('a/b'), 'git');
  assert.equal(k('git+https://github.com/a/b.git'), 'git');
  assert.equal(k('https://x/y.tgz'), 'url');
  assert.equal(k('workspace:*'), 'local');
  assert.equal(k('file:../x'), 'local');
  assert.equal(npmSpecKind('github:a/b#3f2a1c9b8e7d6f5a4b3c2d1e0f9a8b7c6d5e4f3a', 'x').pinnedCommit, true);
  assert.deepEqual(npmSpecKind('npm:@solana/web3.js@1.95.6', 'web3'), { name: '@solana/web3.js', spec: '1.95.6', kind: 'exact' });
});

test('rangeAllowsBelow', () => {
  assert.equal(rangeAllowsBelow('1.0', '2.0.0', { cargo: true }), true);
  assert.equal(rangeAllowsBelow('2.1', '2.0.0', { cargo: true }), false);
  assert.equal(rangeAllowsBelow('>=4.1.3', '4.1.3'), false);
  assert.equal(rangeAllowsBelow('>=4.0, <5', '4.1.3', { cargo: true }), true);
  assert.equal(rangeAllowsBelow('=4.1.3', '4.1.3', { cargo: true }), false);
  assert.equal(rangeAllowsBelow('*', '4.1.3'), true);
  assert.equal(rangeAllowsBelow('latest', '4.1.3'), null);
});
