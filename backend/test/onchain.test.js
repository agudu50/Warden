import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { checkProgram, displayRpc, rules, OnchainError } from '../src/onchain.js';
import { base58Decode, base58Encode, parsePubkey, isOnCurve, findProgramAddress, UPGRADEABLE_LOADER } from '../src/solana.js';
import { main } from '../src/cli.js';

// ---------------------------------------------------------------------------
// Fixtures: synthetic loader accounts in the exact on-chain byte layout
// ---------------------------------------------------------------------------

const PROGRAM = 'JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4';
const PROGRAM_DATA = '4Ec7ZxZS6Sbdg5UGSLHbAnM7GQHp2eFd4KYWRexAipQT'; // recorded from mainnet

function walletKey() {
  const der = generateKeyPairSync('ed25519').publicKey.export({ format: 'der', type: 'spki' });
  return base58Encode(der.subarray(der.length - 32)); // raw 32-byte public key: always on-curve
}
const WALLET = walletKey();
const PDA = base58Encode(findProgramAddress([Buffer.from('multisig')], parsePubkey(PROGRAM))[0]);

const b64 = (buf) => [Buffer.from(buf).toString('base64'), 'base64'];
function programAccount(programData) {
  const b = Buffer.alloc(36);
  b.writeUInt32LE(2, 0);
  Buffer.from(parsePubkey(programData)).copy(b, 4);
  return b;
}
function programDataHeader(slot, authority) {
  const b = Buffer.alloc(45);
  b.writeUInt32LE(3, 0);
  b.writeBigUInt64LE(BigInt(slot), 4);
  if (authority) {
    b[12] = 1;
    Buffer.from(parsePubkey(authority)).copy(b, 13);
  }
  return b;
}

const resp = (body, status = 200) => ({ ok: status < 300, status, json: async () => body });

/**
 * Mock RPC: `accounts` maps address -> {owner, executable, data}; `extra`
 * maps other methods to results. Records every call.
 */
function mockRpc(accounts, { blockTime = 1700000000, verify = null } = {}) {
  const calls = [];
  const fetch = async (url, init = {}) => {
    if (url.includes('/status/')) {
      calls.push({ url, method: 'verify' });
      if (verify instanceof Error) throw verify;
      return resp(verify ?? { is_verified: false, message: 'On chain program not verified' });
    }
    const req = JSON.parse(init.body);
    calls.push({ url, method: req.method, params: req.params });
    if (req.method === 'getAccountInfo') {
      const acc = accounts[req.params[0]];
      const slice = req.params[1].dataSlice;
      if (!acc) return resp({ jsonrpc: '2.0', id: 1, result: { context: { slot: 1 }, value: null } });
      const data = slice ? acc.data.subarray(slice.offset, slice.offset + slice.length) : acc.data;
      return resp({ jsonrpc: '2.0', id: 1, result: { context: { slot: 1 }, value: { owner: acc.owner, executable: acc.executable, lamports: 1, data: b64(data), space: acc.data.length } } });
    }
    if (req.method === 'getBlockTime') {
      if (blockTime === null) return resp({ jsonrpc: '2.0', id: 1, error: { code: -32009, message: 'Slot was skipped or pruned' } });
      return resp({ jsonrpc: '2.0', id: 1, result: blockTime });
    }
    return resp({ jsonrpc: '2.0', id: 1, error: { code: -32601, message: 'Method not found' } });
  };
  return { fetch, calls };
}

const upgradeable = (authority) => ({
  [PROGRAM]: { owner: UPGRADEABLE_LOADER, executable: true, data: programAccount(PROGRAM_DATA) },
  [PROGRAM_DATA]: { owner: UPGRADEABLE_LOADER, executable: false, data: programDataHeader(470226883, authority) },
});

// ---------------------------------------------------------------------------
// solana.js primitives
// ---------------------------------------------------------------------------

test('base58 round-trips, including leading zeros', () => {
  for (const s of [PROGRAM, '11111111111111111111111111111111', UPGRADEABLE_LOADER, WALLET]) {
    assert.equal(base58Encode(base58Decode(s)), s);
  }
  assert.equal(base58Decode('11111111111111111111111111111111').length, 32);
  assert.equal(base58Decode('0OIl'), null);
  assert.equal(parsePubkey('abc'), null);
});

test('isOnCurve: wallets on, PDAs off', () => {
  assert.equal(isOnCurve(parsePubkey(WALLET)), true);
  assert.equal(isOnCurve(new Uint8Array(32)), true); // the all-zero key decodes to a valid point
  assert.equal(isOnCurve(parsePubkey(PDA)), false);
});

test('findProgramAddress matches the ProgramData address recorded from mainnet', () => {
  const [addr, bump] = findProgramAddress([parsePubkey(PROGRAM)], parsePubkey(UPGRADEABLE_LOADER));
  assert.equal(base58Encode(addr), PROGRAM_DATA);
  assert.equal(bump, 254);
});

test('displayRpc removes credentials and query strings', () => {
  assert.equal(displayRpc('https://mainnet.helius-rpc.com/?api-key=SECRET'), 'https://mainnet.helius-rpc.com?…');
  assert.equal(displayRpc('https://user:pass@rpc.example.com/v1/KEY'), 'https://rpc.example.com/v1/KEY');
  assert.equal(displayRpc('not a url'), '(invalid RPC URL)');
});

// ---------------------------------------------------------------------------
// checkProgram
// ---------------------------------------------------------------------------

test('upgradeable by a single wallet key -> ONC002 (medium)', async () => {
  const { fetch, calls } = mockRpc(upgradeable(WALLET));
  const r = await checkProgram(PROGRAM, { fetch });
  assert.equal(r.loaderName, 'bpf-upgradeable');
  assert.equal(r.upgradeable, true);
  assert.equal(r.authority, WALLET);
  assert.equal(r.authorityKind, 'wallet');
  assert.equal(r.programData, PROGRAM_DATA);
  assert.equal(r.lastDeploySlot, 470226883);
  assert.equal(r.lastDeployTime, '2023-11-14T22:13:20.000Z');
  assert.deepEqual(r.findings.map((f) => [f.id, f.severity]), [['ONC002', 'medium']]);
  assert.equal(r.findings[0].file, `onchain://mainnet/${PROGRAM}`);
  // ProgramData is fetched as a 45-byte slice, never in full.
  const pdCall = calls.find((c) => c.method === 'getAccountInfo' && c.params[0] === PROGRAM_DATA);
  assert.deepEqual(pdCall.params[1].dataSlice, { offset: 0, length: 45 });
});

test('upgradeable by a PDA -> ONC003 (low)', async () => {
  const { fetch } = mockRpc(upgradeable(PDA));
  const r = await checkProgram(PROGRAM, { fetch });
  assert.equal(r.authorityKind, 'pda');
  assert.deepEqual(r.findings.map((f) => f.id), ['ONC003']);
});

test('authority removed -> ONC001 (info), immutable', async () => {
  const { fetch } = mockRpc(upgradeable(null));
  const r = await checkProgram(PROGRAM, { fetch });
  assert.equal(r.upgradeable, false);
  assert.equal(r.authority, null);
  assert.deepEqual(r.findings.map((f) => [f.id, f.severity]), [['ONC001', 'info']]);
});

test('non-upgradeable loader v2 -> immutable, no ProgramData lookup', async () => {
  const { fetch, calls } = mockRpc({ [PROGRAM]: { owner: 'BPFLoader2111111111111111111111111111111111', executable: true, data: Buffer.from('ELF') } });
  const r = await checkProgram(PROGRAM, { fetch, network: 'devnet' });
  assert.equal(r.network, 'devnet');
  assert.equal(r.loaderName, 'bpf-loader-v2');
  assert.deepEqual(r.findings.map((f) => f.id), ['ONC001']);
  assert.equal(calls.filter((c) => c.method === 'getAccountInfo').length, 1);
  assert.match(calls[0].url, /api\.devnet\.solana\.com/);
});

test('native, loader v4 and unknown loaders produce warnings, not findings', async () => {
  for (const [owner, re] of [
    ['NativeLoader1111111111111111111111111111111', /native/],
    ['LoaderV411111111111111111111111111111111111', /Loader v4/],
    [WALLET, /Unknown loader/],
  ]) {
    const { fetch } = mockRpc({ [PROGRAM]: { owner, executable: true, data: Buffer.alloc(0) } });
    const r = await checkProgram(PROGRAM, { fetch });
    assert.deepEqual(r.findings, []);
    assert.match(r.warnings[0], re);
  }
});

test('closed program (ProgramData gone) is a warning', async () => {
  const accounts = upgradeable(WALLET);
  delete accounts[PROGRAM_DATA];
  const { fetch } = mockRpc(accounts);
  const r = await checkProgram(PROGRAM, { fetch });
  assert.deepEqual(r.findings, []);
  assert.match(r.warnings[0], /appears to be closed/);
});

test('pruned block time is tolerated', async () => {
  const { fetch } = mockRpc(upgradeable(WALLET), { blockTime: null });
  const r = await checkProgram(PROGRAM, { fetch });
  assert.equal(r.lastDeploySlot, 470226883);
  assert.equal(r.lastDeployTime, null);
});

test('errors: invalid address, missing account, not executable, ProgramData passed', async () => {
  const { fetch } = mockRpc({
    ...upgradeable(WALLET),
    [WALLET]: { owner: '11111111111111111111111111111111', executable: false, data: Buffer.alloc(0) },
  });
  await assert.rejects(checkProgram('not-base58!', { fetch }), (e) => e instanceof OnchainError && /not a valid Solana address/.test(e.message));
  await assert.rejects(checkProgram(PDA, { fetch }), /no account found/);
  await assert.rejects(checkProgram(WALLET, { fetch }), /not an executable program/);
  await assert.rejects(checkProgram(PROGRAM_DATA, { fetch }), /ProgramData account, not a program/);
  await assert.rejects(checkProgram(PROGRAM, { fetch, network: 'moonnet' }), /unknown network/);
});

test('RPC failures become clear errors without leaking API keys', async () => {
  const rpc = 'https://rpc.example.com/?api-key=SECRET';
  const cases = [
    [async () => { throw new TypeError('fetch failed'); }, /could not reach RPC https:\/\/rpc\.example\.com\?… \(fetch failed\)/],
    [async () => resp({}, 429), /rate limiting/],
    [async () => resp({}, 502), /HTTP 502/],
    [async () => ({ ok: true, status: 200, json: async () => { throw new SyntaxError('bad'); } }), /not JSON/],
    [async () => resp({ jsonrpc: '2.0', id: 1, error: { code: -32602, message: 'Invalid param' } }), /RPC error -32602: Invalid param/],
  ];
  for (const [fetch, re] of cases) {
    await assert.rejects(checkProgram(PROGRAM, { fetch, rpc }), (e) => {
      assert.match(e.message, re);
      assert.doesNotMatch(e.message, /SECRET/);
      return true;
    });
  }
});

test('--verify: unverified -> ONC004, verified -> no finding, API down -> warning', async () => {
  let m = mockRpc(upgradeable(PDA));
  let r = await checkProgram(PROGRAM, { fetch: m.fetch, verify: true });
  assert.deepEqual(r.findings.map((f) => f.id), ['ONC003', 'ONC004']);
  assert.equal(r.verifiedBuild.isVerified, false);

  m = mockRpc(upgradeable(PDA), { verify: { is_verified: true, repo_url: 'https://github.com/x/y', commit: 'abc' } });
  r = await checkProgram(PROGRAM, { fetch: m.fetch, verify: true });
  assert.deepEqual(r.findings.map((f) => f.id), ['ONC003']);
  assert.deepEqual(r.verifiedBuild, { isVerified: true, repoUrl: 'https://github.com/x/y', commit: 'abc', message: null });

  m = mockRpc(upgradeable(PDA), { verify: new TypeError('fetch failed') });
  r = await checkProgram(PROGRAM, { fetch: m.fetch, verify: true });
  assert.equal(r.verifiedBuild, null);
  assert.match(r.warnings[0], /Verified-build lookup failed/);

  // without --verify, the registry is never contacted
  m = mockRpc(upgradeable(PDA));
  await checkProgram(PROGRAM, { fetch: m.fetch });
  assert.ok(!m.calls.some((c) => c.method === 'verify'));
});

test('ONC rules have complete metadata and are documented in the README', async () => {
  const { readFileSync } = await import('node:fs');
  const readme = readFileSync(new URL('../README.md', import.meta.url), 'utf8');
  assert.equal(rules.length, 4);
  for (const r of rules) {
    for (const k of ['falsePositives', 'falseNegatives']) assert.ok(r[k], `${r.id} ${k}`);
    assert.ok(readme.includes(`| ${r.id} | ${r.severity} |`), `README missing ${r.id}`);
  }
});

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

function capture() {
  let out = '';
  let err = '';
  return {
    io: { stdout: { write: (s) => { out += s; } }, stderr: { write: (s) => { err += s; } } },
    get out() { return out; },
    get err() { return err; },
  };
}

test('warden program: text and JSON output, exit codes follow --fail-on', async () => {
  const { fetch } = mockRpc(upgradeable(WALLET));
  let c = capture();
  assert.equal(await main(['program', PROGRAM], { ...c.io, fetch }), 0); // medium < default high
  assert.match(c.out, /Upgradeable +yes, by a single wallet key/);
  assert.match(c.out, /\[MEDIUM\] ONC002/);

  c = capture();
  assert.equal(await main(['program', PROGRAM, '--fail-on', 'medium'], { ...c.io, fetch }), 1);

  c = capture();
  assert.equal(await main(['program', PROGRAM, '-f', 'json'], { ...c.io, fetch }), 0);
  const json = JSON.parse(c.out);
  assert.equal(json.program.authorityKind, 'wallet');
  assert.equal(json.summary.medium, 1);
  assert.equal(json.findings[0].id, 'ONC002');
});

test('warden program: usage and runtime errors exit 2', async () => {
  const { fetch } = mockRpc({});
  for (const args of [['program'], ['program', 'a', 'b'], ['program', PROGRAM, '-f', 'sarif'], ['program', PROGRAM, '--rpc', 'nope'], ['program', 'bad!']]) {
    const c = capture();
    assert.equal(await main(args, { ...c.io, fetch }), 2, args.join(' '));
    assert.match(c.err, /^warden: /);
  }
});
