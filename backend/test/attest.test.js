import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { createHash } from 'node:crypto';
import path from 'node:path';
import http from 'node:http';
import {
  ATTESTATION_DISCRIMINATOR, ATTESTATION_SIZE, CLOSE_ATTESTATION_DISCRIMINATOR, DEFAULT_ATTEST_PROGRAM_ID,
  RECORD_ATTESTATION_DISCRIMINATOR, SYSTEM_PROGRAM_ID, attestationAddress, buildRecordAttestationTx,
  decodeAttestation, encodeRecordAttestation, listAttestations, prepareAttestation, severityCounts, targetHash,
} from '../src/attest.js';
import { base58Decode, base58Encode } from '../src/solana.js';
import { validateConfig } from '../src/config.js';
import { createWardenServer } from '../src/server.js';

const hex = (b) => Buffer.from(b).toString('hex');
const COUNTS = { critical: 1, high: 2, medium: 3, low: 4, info: 5 };
const WALLET = '11111111111111111111111111111112';
const BLOCKHASH = base58Encode(new Uint8Array(32).fill(9));

// ---------------------------------------------------------------------------
// Wire format: the same vectors are asserted by the program's Rust tests
// (smart-contract/programs/warden-attest/src/lib.rs, mod tests).
// ---------------------------------------------------------------------------

test('discriminators match the program', () => {
  assert.equal(hex(RECORD_ATTESTATION_DISCRIMINATOR), '942be14d0f86d936');
  assert.equal(hex(CLOSE_ATTESTATION_DISCRIMINATOR), 'f954851730affcdd');
  assert.equal(hex(ATTESTATION_DISCRIMINATOR), '987db75624927949');
});

test('record_attestation instruction data matches the program', () => {
  const data = encodeRecordAttestation(new Uint8Array(32).fill(1), new Uint8Array(32).fill(2), COUNTS);
  assert.equal(hex(data), `942be14d0f86d936${'01'.repeat(32)}${'02'.repeat(32)}0100000002000000030000000400000005000000`);
});

test('Attestation account bytes decode like the program serializes them', () => {
  const bytes = Buffer.from(`987db75624927949${'07'.repeat(32)}${'01'.repeat(32)}${'02'.repeat(32)}010000000200000003000000040000000500000000f1536500000000fe01${'00'.repeat(32)}`, 'hex');
  assert.equal(bytes.length, ATTESTATION_SIZE);
  assert.deepEqual(decodeAttestation(bytes), {
    scanner: base58Encode(new Uint8Array(32).fill(7)),
    reportHash: '01'.repeat(32),
    targetHash: '02'.repeat(32),
    counts: COUNTS,
    createdAt: '2023-11-14T22:13:20.000Z',
    bump: 254,
    version: 1,
  });
  assert.equal(decodeAttestation(bytes.subarray(1)), null);
  const wrong = Buffer.from(bytes);
  wrong[0] ^= 1;
  assert.equal(decodeAttestation(wrong), null);
});

test('attestation PDA matches Pubkey::find_program_address', () => {
  assert.deepEqual(attestationAddress(WALLET, new Uint8Array(32).fill(1)), { address: '4rJhKRE3yFBJK19qrN1r3oB3wH5S2B4ViSSKaSnVdqHb', bump: 255 });
});

/** Minimal legacy-transaction parser, written independently of the builder. */
function parseTx(bytes) {
  let i = 0;
  const u16 = () => { let v = 0; let s = 0; for (;;) { const b = bytes[i++]; v |= (b & 0x7f) << s; if (!(b & 0x80)) return v; s += 7; } };
  const sigs = u16();
  const signatures = Array.from({ length: sigs }, () => bytes.slice(i, (i += 64)));
  const header = [bytes[i++], bytes[i++], bytes[i++]];
  const keys = Array.from({ length: u16() }, () => base58Encode(bytes.slice(i, (i += 32))));
  const blockhash = base58Encode(bytes.slice(i, (i += 32)));
  const instructions = Array.from({ length: u16() }, () => {
    const programIndex = bytes[i++];
    const accounts = Array.from({ length: u16() }, () => bytes[i++]);
    const len = u16();
    return { programIndex, accounts, data: bytes.slice(i, (i += len)) };
  });
  return { signatures, header, keys, blockhash, instructions, rest: bytes.length - i };
}

test('unsigned transaction: wallet pays and signs, one record_attestation with the right accounts', () => {
  const rh = new Uint8Array(32).fill(1);
  const th = new Uint8Array(32).fill(2);
  const { transaction, attestation } = buildRecordAttestationTx({ scanner: WALLET, reportHash: rh, targetHash: th, counts: COUNTS, blockhash: BLOCKHASH });
  const tx = parseTx(transaction);
  assert.equal(tx.rest, 0);
  assert.equal(tx.signatures.length, 1);
  assert.ok(tx.signatures[0].every((b) => b === 0));
  assert.deepEqual(tx.header, [1, 0, 2]);
  assert.deepEqual(tx.keys, [WALLET, attestation, SYSTEM_PROGRAM_ID, DEFAULT_ATTEST_PROGRAM_ID]);
  assert.equal(tx.blockhash, BLOCKHASH);
  assert.equal(tx.instructions.length, 1);
  const ix = tx.instructions[0];
  assert.equal(tx.keys[ix.programIndex], DEFAULT_ATTEST_PROGRAM_ID);
  assert.deepEqual(ix.accounts.map((k) => tx.keys[k]), [attestation, WALLET, SYSTEM_PROGRAM_ID]);
  assert.equal(hex(ix.data), hex(encodeRecordAttestation(rh, th, COUNTS)));
  assert.throws(() => buildRecordAttestationTx({ scanner: 'not-a-key', reportHash: rh, targetHash: th, counts: COUNTS, blockhash: BLOCKHASH }), /invalid public key/);
});

test('targetHash and severityCounts', () => {
  const sha = (s) => createHash('sha256').update(s).digest('hex');
  assert.equal(hex(targetHash({ git: { commit: 'abc', dirty: false } })), sha('warden-target:v1:git:abc'));
  assert.equal(hex(targetHash({ git: { commit: 'abc', dirty: true } })), sha('warden-target:v1:git:abc:dirty'));
  assert.equal(hex(targetHash({ git: null, target: '/home/me/proj' })), sha('warden-target:v1:path:proj'));
  assert.deepEqual(severityCounts({ critical: 2, high: -1, medium: 1.7, total: 9 }), { critical: 2, high: 0, medium: 1, low: 0, info: 0 });
});

// ---------------------------------------------------------------------------
// RPC flows (mocked)
// ---------------------------------------------------------------------------

function rpc(handlers) {
  const calls = [];
  const fetch = async (url, init) => {
    const body = JSON.parse(init.body);
    calls.push({ url, ...body });
    const result = handlers[body.method]?.(body.params);
    return { ok: true, status: 200, json: async () => (result instanceof Error ? { error: { code: -1, message: result.message } } : { result }) };
  };
  return { fetch, calls };
}

const REPORT = { gate: 'check', verdict: 'PASS', summary: { critical: 0, high: 1, medium: 2, low: 0, info: 0, total: 3 }, git: { commit: 'c0ffee', dirty: false } };
const REPORT_BYTES = Buffer.from(JSON.stringify(REPORT, null, 2) + '\n');

test('prepareAttestation: refuses when the program is not deployed', async () => {
  const { fetch } = rpc({ getAccountInfo: () => ({ value: null }) });
  await assert.rejects(prepareAttestation({ wallet: WALLET, reportBytes: REPORT_BYTES, report: REPORT, network: 'devnet', fetch }), /not deployed at Fg6Pa.* on devnet/);
  await assert.rejects(prepareAttestation({ wallet: 'bad', reportBytes: REPORT_BYTES, report: REPORT, network: 'devnet', fetch }), /invalid wallet/);
});

test('prepareAttestation: unsigned tx for a new report, existing attestation otherwise', async () => {
  const rh = createHash('sha256').update(REPORT_BYTES).digest();
  const { address } = attestationAddress(WALLET, rh);
  let existing = null;
  const { fetch, calls } = rpc({
    getAccountInfo: ([addr]) => (addr === DEFAULT_ATTEST_PROGRAM_ID ? { value: { executable: true, data: ['', 'base64'] } } : { value: existing }),
    getLatestBlockhash: () => ({ value: { blockhash: BLOCKHASH, lastValidBlockHeight: 1234 } }),
  });
  const p = await prepareAttestation({ wallet: WALLET, reportBytes: REPORT_BYTES, report: REPORT, network: 'devnet', fetch });
  assert.equal(calls[0].url, 'https://api.devnet.solana.com');
  assert.equal(p.alreadyAttested, false);
  assert.equal(p.chain, 'solana:devnet');
  assert.equal(p.attestation, address);
  assert.equal(p.reportHash, rh.toString('hex'));
  assert.deepEqual(p.counts, { critical: 0, high: 1, medium: 2, low: 0, info: 0 });
  const tx = parseTx(Buffer.from(p.transaction, 'base64'));
  assert.equal(tx.keys[0], WALLET);
  assert.equal(tx.blockhash, BLOCKHASH);

  const acct = Buffer.alloc(ATTESTATION_SIZE);
  Buffer.from(ATTESTATION_DISCRIMINATOR).copy(acct, 0);
  Buffer.from(base58Decode(WALLET)).copy(acct, 8);
  rh.copy(acct, 40);
  existing = { data: [acct.toString('base64'), 'base64'] };
  const again = await prepareAttestation({ wallet: WALLET, reportBytes: REPORT_BYTES, report: REPORT, network: 'devnet', fetch });
  assert.equal(again.alreadyAttested, true);
  assert.equal(again.transaction, undefined);
  assert.equal(again.onchain.reportHash, rh.toString('hex'));
});

test('listAttestations: filtered by discriminator and scanner, newest first', async () => {
  const acct = (scanner, t) => {
    const b = Buffer.alloc(ATTESTATION_SIZE);
    Buffer.from(ATTESTATION_DISCRIMINATOR).copy(b, 0);
    Buffer.from(base58Decode(scanner)).copy(b, 8);
    b.writeBigInt64LE(BigInt(t), 124);
    return { pubkey: `pda${t}`, account: { data: [b.toString('base64'), 'base64'] } };
  };
  const other = base58Encode(new Uint8Array(32).fill(3));
  const { fetch, calls } = rpc({ getProgramAccounts: () => [acct(WALLET, 100), acct(WALLET, 200), acct(other, 300)] });
  const list = await listAttestations({ wallet: WALLET, network: 'devnet', fetch });
  assert.deepEqual(list.map((a) => a.address), ['pda200', 'pda100']);
  const [programId, cfg] = calls[0].params;
  assert.equal(programId, DEFAULT_ATTEST_PROGRAM_ID);
  assert.deepEqual(cfg.filters, [
    { dataSize: 166 },
    { memcmp: { offset: 0, bytes: base58Encode(ATTESTATION_DISCRIMINATOR) } },
    { memcmp: { offset: 8, bytes: WALLET } },
  ]);
});

test('config: attest.programId must be an address', () => {
  assert.equal(validateConfig({}).attest.programId, null);
  assert.equal(validateConfig({ attest: { programId: DEFAULT_ATTEST_PROGRAM_ID } }).attest.programId, DEFAULT_ATTEST_PROGRAM_ID);
  assert.throws(() => validateConfig({ attest: { programId: 'nope' } }), /attest.programId/);
  assert.throws(() => validateConfig({ attest: { cluster: 'x' } }), /attest\.cluster/);
});

// ---------------------------------------------------------------------------
// Server endpoints
// ---------------------------------------------------------------------------

function request(port, method, p, body) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, path: p, method, headers: { host: `127.0.0.1:${port}`, ...(body ? { 'content-type': 'application/json' } : {}) } }, (r) => {
      let data = '';
      r.on('data', (d) => { data += d; });
      r.on('end', () => resolve({ status: r.statusCode, body: JSON.parse(data) }));
    });
    req.on('error', reject);
    req.end(body ? JSON.stringify(body) : undefined);
  });
}

test('POST /api/attest/prepare and GET /api/attestations', async () => {
  const projectDir = await mkdtemp(path.join(tmpdir(), 'warden-attest-'));
  await mkdir(path.join(projectDir, '.warden/reports'), { recursive: true });
  await writeFile(path.join(projectDir, 'warden.config.json'), JSON.stringify({ network: 'devnet' }));
  const name = '2026-11-28T10-00-00-000Z-check.json';
  await writeFile(path.join(projectDir, '.warden/reports', name), REPORT_BYTES);
  const rh = createHash('sha256').update(REPORT_BYTES).digest();

  const acct = Buffer.alloc(ATTESTATION_SIZE);
  Buffer.from(ATTESTATION_DISCRIMINATOR).copy(acct, 0);
  Buffer.from(base58Decode(WALLET)).copy(acct, 8);
  rh.copy(acct, 40);
  const { fetch } = rpc({
    getAccountInfo: ([addr]) => (addr === DEFAULT_ATTEST_PROGRAM_ID ? { value: { executable: true, data: ['', 'base64'] } } : { value: null }),
    getLatestBlockhash: () => ({ value: { blockhash: BLOCKHASH, lastValidBlockHeight: 1 } }),
    getProgramAccounts: () => [{ pubkey: 'pda1', account: { data: [acct.toString('base64'), 'base64'] } }],
  });
  const server = createWardenServer({ projectDir, clientDir: projectDir, fetch });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  try {
    const { port } = server.address();
    let r = await request(port, 'POST', '/api/attest/prepare', { wallet: WALLET, report: name });
    assert.equal(r.status, 200);
    assert.equal(r.body.network, 'devnet');
    assert.equal(r.body.reportHash, rh.toString('hex'));
    assert.ok(r.body.transaction);

    r = await request(port, 'POST', '/api/attest/prepare', { wallet: WALLET, report: '../warden.config.json' });
    assert.equal(r.status, 400);
    r = await request(port, 'POST', '/api/attest/prepare', { wallet: WALLET, report: 'missing.json' });
    assert.equal(r.status, 404);
    r = await request(port, 'POST', '/api/attest/prepare', { wallet: WALLET, report: name, network: 'moon' });
    assert.equal(r.status, 400);

    r = await request(port, 'GET', `/api/attestations?wallet=${WALLET}`);
    assert.equal(r.status, 200);
    assert.equal(r.body.attestations[0].report, name); // matched to the local report by hash
    r = await request(port, 'GET', '/api/attestations?wallet=bad');
    assert.equal(r.status, 422);
  } finally {
    await new Promise((r) => server.close(r));
    await rm(projectDir, { recursive: true, force: true });
  }
});

test('GET /api/attest/status reports confirmation and rejects bad signatures', async () => {
  const projectDir = await mkdtemp(path.join(tmpdir(), 'warden-attest-'));
  const { fetch, calls } = rpc({ getSignatureStatuses: () => ({ value: [{ slot: 5, confirmationStatus: 'confirmed', err: null }] }) });
  const server = createWardenServer({ projectDir, clientDir: projectDir, fetch });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  try {
    const { port } = server.address();
    const sig = base58Encode(new Uint8Array(64).fill(4));
    let r = await request(port, 'GET', `/api/attest/status?signature=${sig}&network=testnet`);
    assert.equal(r.status, 200);
    assert.deepEqual(r.body, { network: 'testnet', status: { slot: 5, confirmationStatus: 'confirmed', error: null } });
    assert.equal(calls[0].url, 'https://api.testnet.solana.com');
    r = await request(port, 'GET', '/api/attest/status?signature=abc');
    assert.equal(r.status, 422);
  } finally {
    await new Promise((r) => server.close(r));
    await rm(projectDir, { recursive: true, force: true });
  }
});
