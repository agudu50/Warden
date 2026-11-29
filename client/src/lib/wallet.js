/**
 * Wallet connection without a wallet SDK.
 *
 * Phantom (and Solflare, Backpack, …) register themselves through the Wallet
 * Standard (https://github.com/wallet-standard/wallet-standard): the page
 * dispatches `wallet-standard:app-ready` with a `register` API, and wallets
 * dispatch `wallet-standard:register-wallet` with a callback that receives it.
 * Implementing that handshake directly keeps @solana/web3.js and the wallet
 * adapters (a large dependency tree, and the target of a real supply-chain
 * attack, CVE-2024-54134) out of the dashboard.
 *
 * Before a transaction is handed to the wallet, `inspectAttestationTx` decodes
 * it and checks it is exactly one `record_attestation` paid for and signed by
 * the connected account, so a tampered server response can't ask the wallet
 * to sign something else.
 */

const ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

export function base58Encode(bytes) {
  let n = 0n;
  for (const b of bytes) n = (n << 8n) | BigInt(b);
  let out = '';
  while (n > 0n) {
    out = ALPHABET[Number(n % 58n)] + out;
    n /= 58n;
  }
  for (const b of bytes) {
    if (b !== 0) break;
    out = '1' + out;
  }
  return out;
}

export function base64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export const REQUIRED_FEATURES = ['standard:connect', 'solana:signAndSendTransaction'];
export const SYSTEM_PROGRAM_ID = '11111111111111111111111111111111';
/** First 8 bytes of sha256("global:record_attestation"), as in the program. */
export const RECORD_ATTESTATION_DISCRIMINATOR = '942be14d0f86d936';

/** Wallets that can connect and sign+send Solana transactions; Phantom first. */
export function solanaWallets(wallets) {
  const seen = new Set();
  return wallets
    .filter((w) => w && typeof w.name === 'string' && REQUIRED_FEATURES.every((f) => w.features?.[f]))
    .filter((w) => w.chains?.some((c) => c.startsWith('solana:')))
    .filter((w) => !seen.has(w.name) && seen.add(w.name))
    .sort((a, b) => Number(/phantom/i.test(b.name)) - Number(/phantom/i.test(a.name)) || a.name.localeCompare(b.name));
}

/**
 * Listen for Wallet Standard wallets. Calls `onChange(wallets)` with every
 * registered wallet whenever one registers. Returns a stop function.
 * @param {Window} win
 */
export function watchWallets(onChange, win = window) {
  const registered = [];
  const api = {
    register(...wallets) {
      registered.push(...wallets);
      onChange(solanaWallets(registered));
      return () => {
        for (const w of wallets) {
          const i = registered.indexOf(w);
          if (i >= 0) registered.splice(i, 1);
        }
        onChange(solanaWallets(registered));
      };
    },
  };
  const onRegister = (event) => {
    try {
      event.detail?.(api);
    } catch {
      // a misbehaving wallet must not break the page
    }
  };
  win.addEventListener('wallet-standard:register-wallet', onRegister);
  // Wallets loaded before us listen for this and register in response.
  win.dispatchEvent(new CustomEvent('wallet-standard:app-ready', { detail: api }));
  return () => win.removeEventListener('wallet-standard:register-wallet', onRegister);
}

/** Connect and return the first Solana account. */
export async function connectWallet(wallet, { silent = false } = {}) {
  // silent: reconnect only if the user already approved this site; never shows a prompt.
  const { accounts } = await wallet.features['standard:connect'].connect(silent ? { silent: true } : undefined);
  const account = accounts.find((a) => a.chains?.some((c) => c.startsWith('solana:'))) ?? accounts[0];
  if (!account) {
    if (silent) return null;
    throw new Error(`${wallet.name} did not share an account.`);
  }
  return account;
}

const REMEMBER_KEY = 'warden-wallet';

/**
 * Remember which wallet the user connected (its name only, never an address
 * or key) so the next page, e.g. the dashboard after the landing page, can
 * reconnect silently. Pass null to forget it.
 */
export function rememberWallet(name, storage = globalThis.localStorage) {
  try {
    if (name) storage?.setItem(REMEMBER_KEY, name);
    else storage?.removeItem(REMEMBER_KEY);
  } catch {
    // storage blocked: the user just connects again on the next page
  }
}

export function rememberedWallet(storage = globalThis.localStorage) {
  try {
    return storage?.getItem(REMEMBER_KEY) ?? null;
  } catch {
    return null;
  }
}

export async function disconnectWallet(wallet) {
  await wallet?.features?.['standard:disconnect']?.disconnect();
}

/** Subscribe to account changes (e.g. the user switches account in Phantom). */
export function onWalletChange(wallet, cb) {
  return wallet?.features?.['standard:events']?.on('change', cb) ?? (() => {});
}

/** Minimal legacy-transaction decoder. Throws on malformed input. */
export function decodeTransaction(bytes) {
  let i = 0;
  const byte = () => {
    if (i >= bytes.length) throw new Error('transaction is truncated');
    return bytes[i++];
  };
  const take = (n) => {
    if (i + n > bytes.length) throw new Error('transaction is truncated');
    const s = bytes.slice(i, i + n);
    i += n;
    return s;
  };
  const u16 = () => {
    let v = 0;
    for (let shift = 0; shift < 21; shift += 7) {
      const b = byte();
      v |= (b & 0x7f) << shift;
      if (!(b & 0x80)) return v;
    }
    throw new Error('bad length');
  };
  const signatures = Array.from({ length: u16() }, () => take(64));
  if (bytes[i] & 0x80) throw new Error('versioned transactions are not expected here');
  const header = { required: byte(), readonlySigned: byte(), readonlyUnsigned: byte() };
  const keys = Array.from({ length: u16() }, () => base58Encode(take(32)));
  const blockhash = base58Encode(take(32));
  const instructions = Array.from({ length: u16() }, () => ({
    program: keys[byte()],
    accounts: Array.from({ length: u16() }, () => keys[byte()]),
    data: take(u16()),
  }));
  if (i !== bytes.length) throw new Error('unexpected trailing bytes');
  return { signatures, header, keys, blockhash, instructions };
}

const hex = (b) => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');

/**
 * Check a prepared attestation transaction before signing.
 * @returns {{ok: true, tx: object} | {ok: false, reason: string}}
 */
export function inspectAttestationTx(bytes, { wallet, programId, attestation }) {
  let tx;
  try {
    tx = decodeTransaction(bytes);
  } catch (err) {
    return { ok: false, reason: `could not decode the transaction: ${err.message}` };
  }
  const fail = (reason) => ({ ok: false, reason });
  if (tx.signatures.length !== 1 || tx.header.required !== 1) return fail('the transaction must need exactly one signature');
  if (tx.keys[0] !== wallet) return fail('the fee payer is not your connected wallet');
  if (tx.header.readonlySigned !== 0) return fail('unexpected read-only signer');
  if (tx.instructions.length !== 1) return fail(`expected one instruction, got ${tx.instructions.length}`);
  const ix = tx.instructions[0];
  if (ix.program !== programId) return fail(`the instruction targets ${ix.program}, not the warden-attest program ${programId}`);
  if (hex(ix.data.slice(0, 8)) !== RECORD_ATTESTATION_DISCRIMINATOR || ix.data.length !== 92) return fail('the instruction is not record_attestation');
  if (ix.accounts.length !== 3 || ix.accounts[0] !== attestation || ix.accounts[1] !== wallet || ix.accounts[2] !== SYSTEM_PROGRAM_ID) {
    return fail('unexpected accounts in record_attestation');
  }
  return { ok: true, tx };
}

/** Sign with the wallet and send; returns the base58 signature. */
export async function signAndSend(wallet, account, chain, transaction) {
  const feature = wallet.features['solana:signAndSendTransaction'];
  const [out] = await feature.signAndSendTransaction({ account, chain, transaction, options: { preflightCommitment: 'confirmed' } });
  return base58Encode(out.signature);
}

export const shortAddress = (a) => (a && a.length > 10 ? `${a.slice(0, 4)}…${a.slice(-4)}` : a ?? '');

export function explorerUrl(kind, id, network) {
  const cluster = network === 'mainnet' ? '' : network === 'localnet' ? '?cluster=custom&customUrl=http%3A%2F%2F127.0.0.1%3A8899' : `?cluster=${network}`;
  return `https://explorer.solana.com/${kind}/${id}${cluster}`;
}
