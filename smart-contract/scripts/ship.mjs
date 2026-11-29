#!/usr/bin/env node
/**
 * Build, test, deploy and upgrade warden-attest, always through the Warden gate.
 *
 *   node smart-contract/scripts/ship.mjs test                    host tests (cargo test; wire format)
 *   node smart-contract/scripts/ship.mjs build                   anchor build
 *   node smart-contract/scripts/ship.mjs deploy  [--cluster devnet]
 *       first deploy: tests, anchor keys sync (real program id), build, then
 *       `warden deploy -- anchor deploy` (runs only if the gate passes), then
 *       records the id in warden.config.json (attest.programId) and shows who
 *       can upgrade the program
 *   node smart-contract/scripts/ship.mjs upgrade [--cluster devnet]
 *       after you add or remove instructions/fields: tests, build, then
 *       `warden deploy -- anchor upgrade` with the same program id, so the
 *       address and every existing attestation stay valid
 *
 * Mainnet needs --mainnet as well as --cluster mainnet. Needs the Solana CLI
 * and Anchor (https://www.anchor-lang.com/docs/installation) for build/deploy.
 */
import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('../..', import.meta.url));
const CONTRACT = path.join(ROOT, 'smart-contract');
const WARDEN = path.join(ROOT, 'backend', 'bin', 'warden.js');
const PROGRAM = 'warden_attest';
const CLUSTERS = { devnet: 'devnet', testnet: 'testnet', localnet: 'localnet', mainnet: 'mainnet' };

const [cmd, ...rest] = process.argv.slice(2);
const arg = (name, fallback) => {
  const i = rest.indexOf(`--${name}`);
  return i >= 0 ? rest[i + 1] : fallback;
};
const cluster = arg('cluster', 'devnet');

function fail(msg) {
  console.error(`ship: ${msg}`);
  process.exit(1);
}

/** Run a command in smart-contract/, streaming its output; exit on failure. */
function run(bin, args, { allowFail = false } = {}) {
  console.log(`\n$ ${[bin, ...args].join(' ')}`);
  const r = spawnSync(bin, args, { cwd: CONTRACT, stdio: 'inherit', shell: process.platform === 'win32' });
  if (r.error?.code === 'ENOENT') fail(`${bin} is not installed or not on PATH`);
  if (r.status !== 0 && !allowFail) fail(`"${[bin, ...args].join(' ')}" failed (exit ${r.status})`);
  return r.status;
}

function need(bin, hint) {
  const r = spawnSync(bin, ['--version'], { encoding: 'utf8', shell: process.platform === 'win32' });
  if (r.status !== 0) fail(`${bin} is required for "${cmd}": ${hint}`);
  console.log(`${bin}: ${r.stdout.trim()}`);
}

/** Program id for a cluster from Anchor.toml ([programs.<cluster>] warden_attest = "..."). */
export function programIdFromAnchorToml(toml, clusterName) {
  const section = new RegExp(`\\[programs\\.${clusterName}\\]([\\s\\S]*?)(?:\\n\\[|$)`).exec(toml);
  const m = section && new RegExp(`${PROGRAM}\\s*=\\s*"([1-9A-HJ-NP-Za-km-z]{32,44})"`).exec(section[1]);
  return m ? m[1] : null;
}

function programId() {
  const id = programIdFromAnchorToml(readFileSync(path.join(CONTRACT, 'Anchor.toml'), 'utf8'), cluster === 'mainnet' ? 'mainnet' : cluster);
  if (!id) fail(`no ${PROGRAM} id under [programs.${cluster}] in Anchor.toml`);
  return id;
}

/** Point the dashboard's attestations at the deployed program. */
function recordProgramId(id) {
  const file = path.join(ROOT, 'warden.config.json');
  const cfg = existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')) : {};
  if (cfg.attest?.programId === id) return;
  cfg.attest = { ...(cfg.attest ?? {}), programId: id };
  writeFileSync(file, `${JSON.stringify(cfg, null, 2)}\n`);
  console.log(`\nSet "attest.programId": "${id}" in warden.config.json.`);
}

function main() {
  if (!CLUSTERS[cluster]) fail(`unknown --cluster "${cluster}" (devnet, testnet, localnet, mainnet)`);
  if (cluster === 'mainnet' && !rest.includes('--mainnet') && ['deploy', 'upgrade'].includes(cmd)) {
    fail('deploying to mainnet costs real SOL and is permanent for users; add --mainnet to confirm');
  }
  const anchorCluster = cluster === 'mainnet' ? 'mainnet' : cluster;

  switch (cmd) {
    case 'test':
      run('cargo', ['test']);
      break;
    case 'build':
      need('anchor', 'install it with avm: https://www.anchor-lang.com/docs/installation');
      run('anchor', ['build']);
      break;
    case 'deploy': {
      need('solana', 'install the Solana CLI: https://solana.com/docs/intro/installation');
      need('anchor', 'install it with avm: https://www.anchor-lang.com/docs/installation');
      run('cargo', ['test']);
      // Generates target/deploy/warden_attest-keypair.json on the first build and writes its id into declare_id! and Anchor.toml.
      run('anchor', ['build']);
      run('anchor', ['keys', 'sync']);
      run('anchor', ['build']);
      const id = programId();
      run('node', [WARDEN, 'deploy', '--path', '.', '--', 'anchor', 'deploy', '--provider.cluster', anchorCluster]);
      recordProgramId(id);
      run('node', [WARDEN, 'program', id, '--network', cluster], { allowFail: true });
      console.log('\nNext: the PDA test vector in programs/warden-attest/src/lib.rs (mod tests) depends on the program id; update it with the value cargo test prints.');
      break;
    }
    case 'upgrade': {
      need('solana', 'install the Solana CLI: https://solana.com/docs/intro/installation');
      need('anchor', 'install it with avm: https://www.anchor-lang.com/docs/installation');
      const id = programId();
      run('cargo', ['test']);
      run('anchor', ['build']);
      run('node', [WARDEN, 'deploy', '--path', '.', '--', 'anchor', 'upgrade', path.posix.join(process.env.CARGO_TARGET_DIR ?? 'target', 'deploy', `${PROGRAM}.so`), '--program-id', id, '--provider.cluster', anchorCluster]);
      run('node', [WARDEN, 'program', id, '--network', cluster], { allowFail: true });
      break;
    }
    default:
      console.log(readFileSync(fileURLToPath(import.meta.url), 'utf8').split('\n').slice(1, 20).map((l) => l.replace(/^ \* ?|^\/\*\*|^ \*\//, '')).join('\n'));
      process.exit(cmd ? 1 : 0);
  }

}

// Run only when executed (importable for tests).
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main();
