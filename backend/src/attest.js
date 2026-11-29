/**
 * On-chain scan attestations with the `warden-attest` Anchor program
 * (smart-contract/programs/warden-attest).
 *
 * Warden builds the UNSIGNED `record_attestation` transaction here; the
 * user's wallet (Phantom, via the dashboard) signs and sends it, so Warden
 * never holds a key. What is recorded:
 *
 *   report_hash  SHA-256 of the audit report file exactly as saved in
 *                .warden/reports/ (anyone with the file can recompute it)
 *   target_hash  SHA-256 of "warden-target:v1:git:<commit>" (+ ":dirty" when
 *                the tree had uncommitted changes), or of the scanned path's
 *                name when there is no git commit
 *   counts       findings per severity from the report
 *
 * No code, file names or findings go on-chain, only these hashes and counts.
 * Encoding is hand-written (no @solana/web3.js) and pinned by test vectors
 * shared with the program's Rust tests.
 */
import { createHash } from 'node:crypto';
import path from 'node:path';
import { base58Decode, base58Encode, findProgramAddress, parsePubkey } from './solana.js';
import { NETWORKS, OnchainError, displayRpc } from './onchain.js';

/** The program id in `declare_id!` (replace after `anchor keys sync` + deploy, or set attest.programId). */
export const DEFAULT_ATTEST_PROGRAM_ID = 'Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS';
export const SYSTEM_PROGRAM_ID = '11111111111111111111111111111111';

const sha256 = (...parts) => {
  const h = createHash('sha256');
  for (const p of parts) h.update(p);
  return new Uint8Array(h.digest());
};

/** Anchor discriminators: first 8 bytes of sha256("global:<ix>") / sha256("account:<Name>"). */
export const RECORD_ATTESTATION_DISCRIMINATOR = sha256('global:record_attestation').slice(0, 8);
export const CLOSE_ATTESTATION_DISCRIMINATOR = sha256('global:close_attestation').slice(0, 8);
export const ATTESTATION_DISCRIMINATOR = sha256('account:Attestation').slice(0, 8);

/**
 * 8 discriminator + scanner 32 + report_hash 32 + target_hash 32 + counts 5*4 + created_at 8
 * + bump 1 + version 1 + reserved 32 (space for fields added by later program upgrades).
 */
export const ATTESTATION_SIZE = 166;
const COUNT_KEYS = ['critical', 'high', 'medium', 'low', 'info'];

export const CHAINS = Object.freeze({ mainnet: 'solana:mainnet', devnet: 'solana:devnet', testnet: 'solana:testnet', localnet: 'solana:localnet' });

const hex = (b) => Buffer.from(b).toString('hex');

// ---------------------------------------------------------------------------
// What gets attested
// ---------------------------------------------------------------------------

/** SHA-256 of the report file bytes. */
export function reportHash(fileBytes) {
  return sha256(fileBytes);
}

/** SHA-256 identifying what was scanned (see the module comment). */
export function targetHash(report) {
  const g = report.git;
  const id = g?.commit ? `git:${g.commit}${g.dirty ? ':dirty' : ''}` : `path:${path.basename(String(report.target ?? ''))}`;
  return sha256(`warden-target:v1:${id}`);
}

/** Severity counts as u32 values (clamped). */
export function severityCounts(summary = {}) {
  return Object.fromEntries(COUNT_KEYS.map((k) => [k, Math.min(0xffffffff, Math.max(0, Math.trunc(Number(summary[k]) || 0)))]));
}

// ---------------------------------------------------------------------------
// Encoding
// ---------------------------------------------------------------------------

function compactU16(n) {
  const out = [];
  let v = n;
  for (;;) {
    let b = v & 0x7f;
    v >>= 7;
    if (v) b |= 0x80;
    out.push(b);
    if (!v) return out;
  }
}

function keyBytes(k) {
  const b = typeof k === 'string' ? parsePubkey(k) : k;
  if (!b || b.length !== 32) throw new OnchainError(`invalid public key: ${typeof k === 'string' ? k : '(bytes)'}`);
  return b;
}

/** Instruction data: discriminator + report_hash + target_hash + SeverityCounts (u32 LE each). */
export function encodeRecordAttestation(reportHashBytes, targetHashBytes, counts) {
  if (reportHashBytes.length !== 32 || targetHashBytes.length !== 32) throw new Error('hashes must be 32 bytes');
  const data = Buffer.alloc(8 + 32 + 32 + 20);
  Buffer.from(RECORD_ATTESTATION_DISCRIMINATOR).copy(data, 0);
  Buffer.from(reportHashBytes).copy(data, 8);
  Buffer.from(targetHashBytes).copy(data, 40);
  COUNT_KEYS.forEach((k, i) => data.writeUInt32LE(counts[k], 72 + i * 4));
  return new Uint8Array(data);
}

/** PDA of an attestation: seeds ["attestation", scanner, report_hash]. */
export function attestationAddress(scanner, reportHashBytes, programId = DEFAULT_ATTEST_PROGRAM_ID) {
  const [addr, bump] = findProgramAddress([Buffer.from('attestation'), keyBytes(scanner), reportHashBytes], keyBytes(programId));
  return { address: base58Encode(addr), bump };
}

/**
 * Serialize an unsigned legacy transaction with one record_attestation
 * instruction. The scanner is the fee payer and only signer; the signature
 * slot is zero-filled for the wallet to fill in.
 */
export function buildRecordAttestationTx({ scanner, programId = DEFAULT_ATTEST_PROGRAM_ID, reportHash: rh, targetHash: th, counts, blockhash }) {
  const { address } = attestationAddress(scanner, rh, programId);
  // Account order: writable signer, writable non-signer, read-only non-signers.
  const keys = [keyBytes(scanner), keyBytes(address), keyBytes(SYSTEM_PROGRAM_ID), keyBytes(programId)];
  const bh = base58Decode(blockhash);
  if (!bh || bh.length !== 32) throw new OnchainError('invalid recent blockhash');
  const data = encodeRecordAttestation(rh, th, counts);
  const message = [
    1, 0, 2, // header: 1 signature, 0 read-only signed, 2 read-only unsigned
    ...compactU16(keys.length), ...keys.flatMap((k) => [...k]),
    ...bh,
    ...compactU16(1), // one instruction
    3, // program id index
    ...compactU16(3), 1, 0, 2, // RecordAttestation accounts: attestation, scanner, system_program
    ...compactU16(data.length), ...data,
  ];
  return { transaction: Uint8Array.from([...compactU16(1), ...new Array(64).fill(0), ...message]), attestation: address };
}

/** Decode an Attestation account, or null when the bytes are not one. */
export function decodeAttestation(bytes) {
  const b = Buffer.from(bytes);
  if (b.length !== ATTESTATION_SIZE || !b.subarray(0, 8).equals(Buffer.from(ATTESTATION_DISCRIMINATOR))) return null;
  return {
    scanner: base58Encode(b.subarray(8, 40)),
    reportHash: hex(b.subarray(40, 72)),
    targetHash: hex(b.subarray(72, 104)),
    counts: Object.fromEntries(COUNT_KEYS.map((k, i) => [k, b.readUInt32LE(104 + i * 4)])),
    createdAt: new Date(Number(b.readBigInt64LE(124)) * 1000).toISOString(),
    bump: b[132],
    version: b[133],
  };
}

// ---------------------------------------------------------------------------
// RPC
// ---------------------------------------------------------------------------

function rpcFor(network, rpc) {
  if (rpc) return rpc;
  if (!Object.hasOwn(NETWORKS, network)) throw new OnchainError(`unknown network "${network}"`);
  return NETWORKS[network];
}

async function call(ctx, method, params) {
  let res;
  try {
    res = await ctx.fetch(ctx.rpc, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'user-agent': 'warden' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
      signal: AbortSignal.timeout(ctx.timeoutMs ?? 20000),
    });
  } catch (err) {
    throw new OnchainError(`could not reach RPC ${displayRpc(ctx.rpc)} (${err.message})`);
  }
  if (!res.ok) throw new OnchainError(`RPC ${displayRpc(ctx.rpc)} returned HTTP ${res.status}`);
  const body = await res.json().catch(() => null);
  if (!body) throw new OnchainError(`RPC ${displayRpc(ctx.rpc)} returned a response that is not JSON`);
  if (body.error) throw new OnchainError(`RPC error ${body.error.code ?? ''}: ${body.error.message ?? 'unknown error'}`.replace(/\s+:/, ':'));
  return body.result;
}

/**
 * Everything the wallet needs to attest one saved report.
 * @param {{wallet: string, reportBytes: Uint8Array, report: object, network: string, rpc?: string, programId?: string, fetch?: typeof fetch}} o
 */
export async function prepareAttestation(o) {
  if (!parsePubkey(o.wallet)) throw new OnchainError('invalid wallet address');
  const programId = o.programId ?? DEFAULT_ATTEST_PROGRAM_ID;
  const ctx = { rpc: rpcFor(o.network, o.rpc), fetch: o.fetch ?? globalThis.fetch };
  const rh = reportHash(o.reportBytes);
  const th = targetHash(o.report);
  const counts = severityCounts(o.report.summary);
  const { address } = attestationAddress(o.wallet, rh, programId);

  const program = await call(ctx, 'getAccountInfo', [programId, { encoding: 'base64', dataSlice: { offset: 0, length: 0 } }]);
  if (!program?.value?.executable) {
    throw new OnchainError(`warden-attest is not deployed at ${programId} on ${o.network}. Deploy it first (see smart-contract/README.md) or set "attest.programId" in warden.config.json.`);
  }
  const base = { programId, network: o.network, chain: CHAINS[o.network] ?? null, attestation: address, reportHash: hex(rh), targetHash: hex(th), counts };
  const existing = await call(ctx, 'getAccountInfo', [address, { encoding: 'base64' }]);
  if (existing?.value) {
    return { ...base, alreadyAttested: true, onchain: decodeAttestation(Buffer.from(existing.value.data[0], 'base64')) };
  }
  const { value } = await call(ctx, 'getLatestBlockhash', [{ commitment: 'confirmed' }]);
  const { transaction } = buildRecordAttestationTx({ scanner: o.wallet, programId, reportHash: rh, targetHash: th, counts, blockhash: value.blockhash });
  return { ...base, alreadyAttested: false, blockhash: value.blockhash, lastValidBlockHeight: value.lastValidBlockHeight, transaction: Buffer.from(transaction).toString('base64') };
}

/** Attestations recorded by one wallet. */
export async function listAttestations({ wallet, network, rpc, programId = DEFAULT_ATTEST_PROGRAM_ID, fetch }) {
  if (!parsePubkey(wallet)) throw new OnchainError('invalid wallet address');
  const ctx = { rpc: rpcFor(network, rpc), fetch: fetch ?? globalThis.fetch };
  const accounts = await call(ctx, 'getProgramAccounts', [programId, {
    encoding: 'base64',
    commitment: 'confirmed',
    filters: [
      { dataSize: ATTESTATION_SIZE },
      { memcmp: { offset: 0, bytes: base58Encode(ATTESTATION_DISCRIMINATOR) } },
      { memcmp: { offset: 8, bytes: wallet } },
    ],
  }]);
  return (accounts ?? [])
    .map((a) => ({ address: a.pubkey, ...decodeAttestation(Buffer.from(a.account.data[0], 'base64')) }))
    .filter((a) => a.scanner === wallet)
    .sort((x, y) => y.createdAt.localeCompare(x.createdAt));
}

/** Confirmation status of a transaction signature on `network`, or null when the RPC doesn't know it. */
export async function signatureStatus({ signature, network, rpc, fetch }) {
  const raw = base58Decode(signature);
  if (!raw || raw.length !== 64) throw new OnchainError('invalid transaction signature');
  const ctx = { rpc: rpcFor(network, rpc), fetch: fetch ?? globalThis.fetch };
  const r = await call(ctx, 'getSignatureStatuses', [[signature], { searchTransactionHistory: true }]);
  const s = r?.value?.[0];
  if (!s) return null;
  return { slot: s.slot, confirmationStatus: s.confirmationStatus ?? null, error: s.err ? JSON.stringify(s.err) : null };
}
