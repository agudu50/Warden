import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  base58Encode, base64ToBytes, decodeTransaction, explorerUrl, inspectAttestationTx, signAndSend, solanaWallets, watchWallets,
} from '../src/lib/wallet.js';
// The backend builds the transactions the dashboard signs; decode them here.
import { buildRecordAttestationTx, DEFAULT_ATTEST_PROGRAM_ID } from '../../backend/src/attest.js';

const WALLET = '11111111111111111111111111111112';
const OTHER = base58Encode(new Uint8Array(32).fill(5));
const BLOCKHASH = base58Encode(new Uint8Array(32).fill(9));
const COUNTS = { critical: 0, high: 1, medium: 0, low: 0, info: 0 };

const feature = () => ({ connect: async () => ({ accounts: [] }), signAndSendTransaction: async () => [] });
const fakeWallet = (name, over = {}) => ({
  name, version: '1.0.0', icon: 'data:image/svg+xml;base64,', chains: ['solana:mainnet', 'solana:devnet'], accounts: [],
  features: { 'standard:connect': feature(), 'solana:signAndSendTransaction': feature() }, ...over,
});

test('solanaWallets keeps wallets that can connect and sign+send, Phantom first', () => {
  const list = solanaWallets([
    fakeWallet('Solflare'),
    fakeWallet('Phantom'),
    fakeWallet('Phantom'), // duplicate registration
    fakeWallet('EthOnly', { chains: ['eip155:1'] }),
    fakeWallet('NoSend', { features: { 'standard:connect': feature() } }),
  ]);
  assert.deepEqual(list.map((w) => w.name), ['Phantom', 'Solflare']);
});

test('watchWallets implements the Wallet Standard handshake both ways', () => {
  const win = new EventTarget();
  // A wallet that loaded first listens for app-ready.
  win.addEventListener('wallet-standard:app-ready', (e) => e.detail.register(fakeWallet('Phantom')));
  const seen = [];
  const stop = watchWallets((ws) => seen.push(ws.map((w) => w.name)), win);
  // A wallet that loads later dispatches register-wallet with a callback.
  let unregister;
  win.dispatchEvent(Object.assign(new Event('wallet-standard:register-wallet'), { detail: (api) => { unregister = api.register(fakeWallet('Backpack')); } }));
  // A broken wallet callback doesn't throw into the page.
  win.dispatchEvent(Object.assign(new Event('wallet-standard:register-wallet'), { detail: () => { throw new Error('boom'); } }));
  unregister();
  stop();
  assert.deepEqual(seen, [['Phantom'], ['Phantom', 'Backpack'], ['Phantom']]);
});

function prepared(scanner = WALLET) {
  const { transaction, attestation } = buildRecordAttestationTx({
    scanner, reportHash: new Uint8Array(32).fill(1), targetHash: new Uint8Array(32).fill(2), counts: COUNTS, blockhash: BLOCKHASH,
  });
  return { bytes: transaction, attestation };
}

test('inspectAttestationTx accepts the backend-built transaction', () => {
  const { bytes, attestation } = prepared();
  const r = inspectAttestationTx(bytes, { wallet: WALLET, programId: DEFAULT_ATTEST_PROGRAM_ID, attestation });
  assert.equal(r.ok, true, r.reason);
  assert.equal(r.tx.blockhash, BLOCKHASH);
  const b64 = Buffer.from(bytes).toString('base64');
  assert.deepEqual(base64ToBytes(b64), bytes);
});

test('inspectAttestationTx refuses anything else', () => {
  const { bytes, attestation } = prepared();
  const check = (b, over = {}) => inspectAttestationTx(b, { wallet: WALLET, programId: DEFAULT_ATTEST_PROGRAM_ID, attestation, ...over });
  assert.match(check(bytes, { wallet: OTHER }).reason, /fee payer is not your connected wallet/);
  assert.match(check(bytes, { programId: OTHER }).reason, /not the warden-attest program/);
  assert.match(check(bytes, { attestation: OTHER }).reason, /unexpected accounts/);
  assert.match(check(bytes.slice(0, -1)).reason, /truncated|not record_attestation/);
  assert.match(check(Uint8Array.from([...bytes, 0])).reason, /trailing bytes/);
  const tampered = Uint8Array.from(bytes);
  tampered[tampered.length - 92] ^= 0xff; // first discriminator byte
  assert.match(check(tampered).reason, /not record_attestation/);
  assert.match(check(Uint8Array.from([1])).reason, /could not decode/);
});

test('decodeTransaction rejects versioned transactions', () => {
  const { bytes } = prepared();
  const v0 = Uint8Array.from(bytes);
  v0[65] = 0x80; // message prefix of a v0 transaction
  assert.throws(() => decodeTransaction(v0), /versioned/);
});

test('signAndSend passes account, chain and bytes and returns a base58 signature', async () => {
  let input;
  const sig = new Uint8Array(64).fill(3);
  const w = fakeWallet('Phantom', { features: { 'standard:connect': feature(), 'solana:signAndSendTransaction': { signAndSendTransaction: async (i) => { input = i; return [{ signature: sig }]; } } } });
  const account = { address: WALLET, chains: ['solana:devnet'] };
  const tx = new Uint8Array([1, 2, 3]);
  assert.equal(await signAndSend(w, account, 'solana:devnet', tx), base58Encode(sig));
  assert.equal(input.account, account);
  assert.equal(input.chain, 'solana:devnet');
  assert.equal(input.transaction, tx);
});

test('explorerUrl', () => {
  assert.equal(explorerUrl('tx', 'abc', 'devnet'), 'https://explorer.solana.com/tx/abc?cluster=devnet');
  assert.equal(explorerUrl('address', 'abc', 'mainnet'), 'https://explorer.solana.com/address/abc');
});

test('rememberWallet stores only the wallet name; silent connect never prompts', async () => {
  const { rememberWallet, rememberedWallet, connectWallet } = await import('../src/lib/wallet.js');
  const store = new Map();
  const storage = { getItem: (k) => store.get(k) ?? null, setItem: (k, v) => store.set(k, v), removeItem: (k) => store.delete(k) };
  rememberWallet('Phantom', storage);
  assert.equal(rememberedWallet(storage), 'Phantom');
  assert.deepEqual([...store.values()], ['Phantom']);
  rememberWallet(null, storage);
  assert.equal(rememberedWallet(storage), null);
  assert.equal(rememberedWallet({ getItem: () => { throw new Error('blocked'); } }), null);

  let input = 'unset';
  const w = fakeWallet('Phantom', { features: { 'standard:connect': { connect: async (i) => { input = i; return { accounts: [] }; } }, 'solana:signAndSendTransaction': feature() } });
  assert.equal(await connectWallet(w, { silent: true }), null); // not approved yet: no account, no error
  assert.deepEqual(input, { silent: true });
  await assert.rejects(connectWallet(w), /did not share an account/);
  assert.equal(input, undefined); // a normal connect asks the user
});
