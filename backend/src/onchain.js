/**
 * On-chain program checks over Solana JSON-RPC (plain fetch, no SDK).
 *
 * For upgradeable programs only the 45-byte ProgramData header is fetched
 * (type tag, deploy slot, optional upgrade authority) via `dataSlice`, instead
 * of the whole program binary, which can be several MB.
 */
import { defineRule, makeFinding } from './finding.js';
import { parsePubkey, base58Encode, isOnCurve, LOADERS, UPGRADEABLE_LOADER } from './solana.js';

export const NETWORKS = Object.freeze({
  mainnet: 'https://api.mainnet-beta.solana.com',
  devnet: 'https://api.devnet.solana.com',
  testnet: 'https://api.testnet.solana.com',
  localnet: 'http://127.0.0.1:8899',
});

export const VERIFY_API = 'https://verify.osec.io';

/** Raised for problems the user should see as an error (exit code 2). */
export class OnchainError extends Error {}

// ---------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------

const META = [
  {
    id: 'ONC001', severity: 'info', category: 'upgradeability',
    title: 'Program is immutable',
    description: 'The program has no upgrade authority (or uses a non-upgradeable loader), so its code can never change.',
    fix: 'No action needed. Bugs can only be fixed by deploying a new program, so make sure users can migrate.',
    falsePositives: 'None: this is read directly from the loader account.',
    falseNegatives: 'Programs under loader v4 are not decoded yet.',
  },
  {
    id: 'ONC002', severity: 'medium', category: 'upgradeability',
    title: 'Upgradeable by a single key',
    description: 'The upgrade authority is a regular wallet (an on-curve key). Whoever holds that one private key can replace the program code at any time, for example to drain funds.',
    fix: 'Transfer the upgrade authority to a multisig (e.g. Squads) or governance program, or make the program immutable with `solana program set-upgrade-authority <PROGRAM> --final`.',
    falsePositives: 'Keys kept in hardware wallets or HSMs under strict procedures (still a single point of failure).',
    falseNegatives: 'A multisig with a single member, or a governance PDA controlled by one key, is reported as ONC003 instead.',
  },
  {
    id: 'ONC003', severity: 'low', category: 'upgradeability',
    title: 'Upgradeable by a program-controlled authority (PDA)',
    description: 'The upgrade authority is a program-derived address, so it is controlled by another program (typically a multisig such as Squads, or a governance program). Upgrades are still possible.',
    fix: 'Check which program controls the authority and its signer threshold, and that upgrades go through a timelock where possible.',
    falsePositives: 'Well-run multisigs and governance programs are the recommended setup; this is a reminder to verify them.',
    falseNegatives: 'The controlling program and its threshold are not inspected.',
  },
  {
    id: 'ONC004', severity: 'low', category: 'verification',
    title: 'No verified build',
    description: 'OtterSec\'s verified-build registry has no successful verification for this program, so there is no public proof that the deployed bytecode matches any source code.',
    fix: 'Publish a verifiable build with `solana-verify` (https://github.com/Ellipsis-Labs/solana-verifiable-build) and submit it to the registry.',
    falsePositives: 'Programs verified through other registries. Only runs with `--verify`.',
    falseNegatives: 'A verified build proves the code matches a repository, not that the code is safe.',
  },
];
export const rules = Object.freeze(META.map(defineRule));
const R = Object.fromEntries(rules.map((r) => [r.id, r]));

// ---------------------------------------------------------------------------
// RPC
// ---------------------------------------------------------------------------

/** Show an RPC URL without credentials or query strings (API keys often live there). */
export function displayRpc(url) {
  try {
    const u = new URL(url);
    return `${u.protocol}//${u.host}${u.pathname === '/' ? '' : u.pathname}${u.search ? '?…' : ''}`;
  } catch {
    return '(invalid RPC URL)';
  }
}

async function rpcCall(ctx, method, params) {
  let res;
  try {
    res = await ctx.fetch(ctx.rpc, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'user-agent': 'warden' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
      signal: AbortSignal.timeout(ctx.timeoutMs),
    });
  } catch (err) {
    const why = err.name === 'TimeoutError' ? `timed out after ${ctx.timeoutMs} ms` : err.message;
    throw new OnchainError(`could not reach RPC ${displayRpc(ctx.rpc)} (${why})`);
  }
  if (res.status === 429) {
    throw new OnchainError(`RPC ${displayRpc(ctx.rpc)} is rate limiting requests (HTTP 429); pass your own endpoint with --rpc`);
  }
  if (!res.ok) throw new OnchainError(`RPC ${displayRpc(ctx.rpc)} returned HTTP ${res.status}`);
  let body;
  try {
    body = await res.json();
  } catch {
    throw new OnchainError(`RPC ${displayRpc(ctx.rpc)} returned a response that is not JSON`);
  }
  if (body.error) throw new OnchainError(`RPC error ${body.error.code ?? ''}: ${body.error.message ?? 'unknown error'}`.replace(/\s+:/, ':'));
  return body.result;
}

async function getAccountBytes(ctx, address, length) {
  const config = { encoding: 'base64', commitment: 'confirmed' };
  if (length !== undefined) config.dataSlice = { offset: 0, length };
  const result = await rpcCall(ctx, 'getAccountInfo', [address, config]);
  const value = result?.value;
  if (!value) return null;
  const data = Array.isArray(value.data) ? Buffer.from(value.data[0] ?? '', 'base64') : Buffer.alloc(0);
  return { owner: value.owner, executable: Boolean(value.executable), lamports: value.lamports, space: value.space ?? null, data };
}

// ---------------------------------------------------------------------------
// Program check
// ---------------------------------------------------------------------------

/**
 * @typedef {Object} ProgramReport
 * @property {string} address
 * @property {string} network
 * @property {string} rpc               displayable RPC URL (credentials removed)
 * @property {string} loader            loader program id
 * @property {string} loaderName
 * @property {boolean} upgradeable
 * @property {string|null} programData
 * @property {string|null} authority
 * @property {'wallet'|'pda'|null} authorityKind
 * @property {number|null} lastDeploySlot
 * @property {string|null} lastDeployTime  ISO timestamp, when the RPC still has the block
 * @property {{isVerified: boolean, repoUrl: string|null, commit: string|null, message: string|null}|null} verifiedBuild
 * @property {import('./finding.js').Finding[]} findings
 * @property {string[]} warnings
 */

/**
 * Inspect a deployed program.
 * @param {string} address
 * @param {{network?: string, rpc?: string, verify?: boolean, verifyApi?: string, fetch?: typeof fetch, timeoutMs?: number}} [opts]
 * @returns {Promise<ProgramReport>}
 */
export async function checkProgram(address, opts = {}) {
  const network = opts.network ?? 'mainnet';
  if (!opts.rpc && !NETWORKS[network]) {
    throw new OnchainError(`unknown network "${network}" (expected ${Object.keys(NETWORKS).join(', ')}, or pass --rpc)`);
  }
  const ctx = {
    rpc: opts.rpc ?? NETWORKS[network],
    fetch: opts.fetch ?? globalThis.fetch,
    timeoutMs: opts.timeoutMs ?? 15000,
  };
  if (typeof ctx.fetch !== 'function') throw new OnchainError('fetch is not available in this Node.js version');
  if (!parsePubkey(address)) throw new OnchainError(`"${address}" is not a valid Solana address (expected 32 bytes of base58)`);

  /** @type {ProgramReport} */
  const report = {
    address, network: opts.rpc ? 'custom' : network, rpc: displayRpc(ctx.rpc),
    loader: '', loaderName: '', upgradeable: false, programData: null, authority: null, authorityKind: null,
    lastDeploySlot: null, lastDeployTime: null, verifiedBuild: null, findings: [], warnings: [],
  };
  const where = `onchain://${report.network}/${address}`;
  const add = (rule, message, extra = {}) => report.findings.push(makeFinding(rule, { file: where, line: 0, message, ...extra }));

  const account = await getAccountBytes(ctx, address, 64);
  if (!account) throw new OnchainError(`no account found at ${address} on ${report.network}`);
  report.loader = account.owner;
  report.loaderName = LOADERS[account.owner] ?? 'unknown';

  if (!account.executable) {
    if (account.owner === UPGRADEABLE_LOADER && account.data.length >= 4 && account.data.readUInt32LE(0) === 3) {
      throw new OnchainError(`${address} is a ProgramData account, not a program; pass the program address instead`);
    }
    throw new OnchainError(`${address} is not an executable program (it is an account owned by ${account.owner})`);
  }

  switch (report.loaderName) {
    case 'bpf-upgradeable': {
      if (account.data.length < 36 || account.data.readUInt32LE(0) !== 2) {
        throw new OnchainError(`unexpected program account layout for ${address}`);
      }
      report.programData = base58Encode(account.data.subarray(4, 36));
      const pd = await getAccountBytes(ctx, report.programData, 45);
      if (!pd || pd.data.length < 13 || pd.data.readUInt32LE(0) !== 3) {
        report.warnings.push(`ProgramData account ${report.programData} is missing; the program appears to be closed.`);
        break;
      }
      report.lastDeploySlot = Number(pd.data.readBigUInt64LE(4));
      if (pd.data[12] === 1 && pd.data.length >= 45) {
        const auth = pd.data.subarray(13, 45);
        report.upgradeable = true;
        report.authority = base58Encode(auth);
        report.authorityKind = isOnCurve(auth) ? 'wallet' : 'pda';
        if (report.authorityKind === 'wallet') {
          add(R.ONC002, `Upgrade authority ${report.authority} is a single wallet key; it can replace the program at any time.`);
        } else {
          add(R.ONC003, `Upgrade authority ${report.authority} is a PDA, so another program (likely a multisig or governance) controls upgrades.`);
        }
      } else {
        add(R.ONC001, 'The upgrade authority has been removed; the program is immutable.');
      }
      break;
    }
    case 'bpf-loader-v2':
    case 'bpf-loader-v1':
      add(R.ONC001, `Deployed with the non-upgradeable ${report.loaderName} loader; the program is immutable.`);
      if (report.loaderName === 'bpf-loader-v1') report.warnings.push('bpf-loader-v1 is deprecated.');
      break;
    case 'loader-v4':
      report.warnings.push('Loader v4 program: upgrade authority decoding is not supported yet.');
      break;
    case 'native':
      report.warnings.push('This is a native (builtin) program that is part of the validator; upgradeability checks do not apply.');
      break;
    default:
      report.warnings.push(`Unknown loader ${account.owner}; upgradeability was not checked.`);
  }

  if (report.lastDeploySlot !== null) {
    try {
      const t = await rpcCall(ctx, 'getBlockTime', [report.lastDeploySlot]);
      if (typeof t === 'number') report.lastDeployTime = new Date(t * 1000).toISOString();
    } catch {
      // Older slots are often pruned from public RPCs; the slot is still reported.
    }
  }

  if (opts.verify) {
    const api = opts.verifyApi ?? VERIFY_API;
    try {
      const res = await ctx.fetch(`${api}/status/${address}`, {
        headers: { 'user-agent': 'warden' },
        signal: AbortSignal.timeout(ctx.timeoutMs),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const v = await res.json();
      report.verifiedBuild = {
        isVerified: v.is_verified === true,
        repoUrl: v.repo_url || null,
        commit: v.commit || null,
        message: v.message || null,
      };
      if (!report.verifiedBuild.isVerified) {
        add(R.ONC004, `No successful verified build in the OtterSec registry${v.message ? ` (${v.message})` : ''}.`);
      }
    } catch (err) {
      report.warnings.push(`Verified-build lookup failed (${err.name === 'TimeoutError' ? 'timed out' : err.message}); skipped.`);
    }
  }

  return report;
}
