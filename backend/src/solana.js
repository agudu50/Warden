/**
 * Minimal Solana primitives with no dependencies: base58, the ed25519
 * "is this point on the curve" test, and PDA derivation.
 */
import { createHash } from 'node:crypto';

const ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

/** Decode base58, or null if the string has invalid characters. */
export function base58Decode(str) {
  if (typeof str !== 'string' || str.length === 0) return null;
  let n = 0n;
  for (const c of str) {
    const i = ALPHABET.indexOf(c);
    if (i < 0) return null;
    n = n * 58n + BigInt(i);
  }
  const bytes = [];
  while (n > 0n) {
    bytes.unshift(Number(n & 255n));
    n >>= 8n;
  }
  let leading = 0;
  while (str[leading] === '1') leading++;
  return Uint8Array.from([...new Array(leading).fill(0), ...bytes]);
}

/** Encode bytes as base58. */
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

/** Parse a base58 public key; returns 32 bytes or null. */
export function parsePubkey(str) {
  const bytes = base58Decode(str);
  return bytes && bytes.length === 32 ? bytes : null;
}

// --- ed25519 point decompression (RFC 8032, section 5.1.3) -----------------

const P = 2n ** 255n - 19n;
const mod = (a) => {
  const r = a % P;
  return r >= 0n ? r : r + P;
};
function pow(base, exp) {
  let r = 1n;
  let b = mod(base);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) r = (r * b) % P;
    b = (b * b) % P;
    e >>= 1n;
  }
  return r;
}
const D = mod(-121665n * pow(121666n, P - 2n));
const SQRT_M1 = pow(2n, (P - 1n) / 4n);

/**
 * True when 32 bytes decode to a point on the ed25519 curve, meaning the
 * address could have a private key (a wallet). PDAs are off-curve by
 * construction. Matches `PublicKey.isOnCurve` in @solana/web3.js.
 */
export function isOnCurve(bytes32) {
  if (!bytes32 || bytes32.length !== 32) return false;
  const b = Uint8Array.from(bytes32);
  const sign = b[31] >> 7;
  b[31] &= 0x7f;
  let y = 0n;
  for (let i = 31; i >= 0; i--) y = (y << 8n) | BigInt(b[i]);
  if (y >= P) return false;
  const y2 = (y * y) % P;
  const u = mod(y2 - 1n);
  const v = mod(D * y2 + 1n);
  const v3 = (((v * v) % P) * v) % P;
  const v7 = (((v3 * v3) % P) * v) % P;
  let x = (((u * v3) % P) * pow((u * v7) % P, (P - 5n) / 8n)) % P;
  const vx2 = (((v * x) % P) * x) % P;
  if (vx2 === u) {
    // x is a square root
  } else if (vx2 === mod(-u)) {
    x = (x * SQRT_M1) % P;
  } else {
    return false;
  }
  return !(x === 0n && sign === 1);
}

/**
 * Derive a program address like `PublicKey.findProgramAddressSync`.
 * @param {Uint8Array[]} seeds
 * @param {Uint8Array} programId
 * @returns {[Uint8Array, number]} address and bump
 */
export function findProgramAddress(seeds, programId) {
  for (let bump = 255; bump >= 0; bump--) {
    const h = createHash('sha256');
    for (const s of seeds) h.update(s);
    h.update(Uint8Array.of(bump));
    h.update(programId);
    h.update('ProgramDerivedAddress');
    const addr = new Uint8Array(h.digest());
    if (!isOnCurve(addr)) return [addr, bump];
  }
  throw new Error('no viable bump seed');
}

/** Well-known loader program ids. */
export const LOADERS = Object.freeze({
  'BPFLoaderUpgradeab1e11111111111111111111111': 'bpf-upgradeable',
  'BPFLoader2111111111111111111111111111111111': 'bpf-loader-v2',
  'BPFLoader1111111111111111111111111111111111': 'bpf-loader-v1',
  'LoaderV411111111111111111111111111111111111': 'loader-v4',
  'NativeLoader1111111111111111111111111111111': 'native',
});
export const UPGRADEABLE_LOADER = 'BPFLoaderUpgradeab1e11111111111111111111111';
