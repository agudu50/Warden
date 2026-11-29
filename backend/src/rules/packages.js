/**
 * Dependency and supply-chain rules for package.json, npm/yarn/pnpm lockfiles,
 * Cargo.toml, Cargo.lock, .env files and committed keypair JSON files.
 *
 * PKG011 (online OSV lookup) lives in osv.js and runs from the scanner, because
 * it needs every dependency in the scan before making one batched request.
 */
import path from 'node:path';
import { defineRule, makeFinding } from '../finding.js';
import { createLineIndex, snippet, satisfies, compareVersions, parseVersion, rangeAllowsBelow, levenshtein, redactSpan } from '../util.js';
import {
  parsePackageJson, npmSpecKind, parsePackageLock, parseYarnLock, parsePnpmLock, parseCargoLock, parseCargoToml,
} from './package-parse.js';

// ---------------------------------------------------------------------------
// Advisory data (every ID verified against api.osv.dev before being added)
// ---------------------------------------------------------------------------

/**
 * @typedef {Object} KnownAdvisory
 * @property {string} rule
 * @property {'npm'|'crates.io'} ecosystem
 * @property {string} name
 * @property {string[]} [versions]  exact affected versions (when the list is closed)
 * @property {string} fixed         first fixed version
 * @property {string[]} ids         advisory ID and aliases
 */
/** @type {KnownAdvisory[]} */
export const KNOWN_ADVISORIES = Object.freeze([
  {
    rule: 'PKG001', ecosystem: 'npm', name: '@solana/web3.js',
    versions: ['1.95.6', '1.95.7'], fixed: '1.95.8',
    ids: ['CVE-2024-54134', 'GHSA-jcxm-7wvp-g6p5', 'MAL-2024-11183'],
  },
  {
    rule: 'PKG007', ecosystem: 'crates.io', name: 'ed25519-dalek', fixed: '2.0.0',
    ids: ['RUSTSEC-2022-0093', 'CVE-2022-50237', 'GHSA-w5vr-6qhr-36cc'],
  },
  {
    rule: 'PKG008', ecosystem: 'crates.io', name: 'curve25519-dalek', fixed: '4.1.3',
    ids: ['RUSTSEC-2024-0344', 'CVE-2024-58262', 'GHSA-x4gp-pqpj-f43q'],
  },
]);
const ADVISORY = Object.fromEntries(KNOWN_ADVISORIES.map((a) => [a.rule, a]));

/** Is `version` affected by a known advisory? */
function isAffected(adv, version) {
  if (!parseVersion(version)) return false;
  if (adv.versions) return adv.versions.includes(version);
  return compareVersions(version, adv.fixed) < 0;
}

// ---------------------------------------------------------------------------
// Rule metadata
// ---------------------------------------------------------------------------

const META = [
  {
    id: 'PKG001', severity: 'critical', category: 'supply-chain',
    title: 'Compromised @solana/web3.js version (1.95.6 / 1.95.7)',
    description: 'On 3 Dec 2024, @solana/web3.js 1.95.6 and 1.95.7 were published from a compromised account with code that steals private keys (CVE-2024-54134, GHSA-jcxm-7wvp-g6p5). Any environment that installed them should be treated as compromised.',
    fix: 'Upgrade to 1.95.8 or later, regenerate the lockfile, and rotate every key that was reachable from a machine or server that ran the affected version.',
    falsePositives: 'None expected for lockfile hits: a resolved 1.95.6/1.95.7 is exactly the malicious release.',
    falseNegatives: 'Vendored or bundled copies (no lockfile entry), and caches outside the repo.',
  },
  {
    id: 'PKG002', severity: 'medium', category: 'supply-chain',
    title: '@solana/web3.js range allows compromised versions',
    description: 'The version range in package.json admits 1.95.6 or 1.95.7. npm removed those versions, but private registries, mirrors and caches may still serve them.',
    fix: 'Require a safe version, e.g. `"@solana/web3.js": "^1.95.8"`, and commit the lockfile.',
    falsePositives: 'Projects whose lockfile already resolves a safe version and which only install from the public registry.',
    falseNegatives: 'Ranges in other manifest formats (e.g. overrides/resolutions) are not checked.',
  },
  {
    id: 'PKG003', severity: 'high', category: 'supply-chain',
    title: 'Possible typosquat of a popular Solana package',
    description: 'The package name is within 2 edits of a widely used Solana package but is not that package. Typosquats are a common way to ship key-stealing malware.',
    fix: 'Check the name on npmjs.com. If it is a typo, replace it with the real package and rotate any keys the malicious one could have read.',
    falsePositives: 'Legitimate packages with similar names. Packages in the official scopes (@solana, @coral-xyz, @metaplex-foundation, @solana-program, @solana-mobile) are skipped, because only their owners can publish there.',
    falseNegatives: 'Squats more than 2 edits away (e.g. `solana-web3`), or imitating packages not in the popular list.',
  },
  {
    id: 'PKG004', severity: 'medium', category: 'supply-chain',
    title: 'Deprecated or unsafe Solana package',
    description: 'The dependency is deprecated or depends on an unmaintained on-chain program.',
    fix: 'Migrate to the maintained replacement named in the finding.',
    falsePositives: 'Code that only reads historical data.',
    falseNegatives: 'Only direct dependencies in package.json are checked, not transitive ones.',
  },
  {
    id: 'PKG005', severity: 'high', category: 'supply-chain',
    title: 'Suspicious install script',
    description: 'A preinstall/install/postinstall/prepare script downloads or decodes code (curl, wget, PowerShell, `node -e`, base64, piping into a shell). This is how most npm malware runs on install.',
    fix: 'Remove the script or replace it with a checked-in file. If it was added unexpectedly, treat the repository as compromised.',
    falsePositives: 'Legitimate setup scripts that download toolchains (e.g. fetching a Solana CLI release).',
    falseNegatives: 'Scripts that call an innocent-looking local file which then does the download.',
  },
  {
    id: 'PKG006', severity: 'medium', category: 'supply-chain',
    title: 'Unpinned dependency',
    description: 'The dependency uses `*`, a dist-tag such as `latest`, a git URL without a commit hash, or a tarball URL. Whatever is published there next gets installed.',
    fix: 'Use a semver range or exact version (npm), or pin git dependencies to a full commit hash (`#<sha>` for npm, `rev = "<sha>"` for Cargo).',
    falsePositives: 'Local monorepo links are skipped; git dependencies on repositories you control may be acceptable.',
    falseNegatives: 'Very broad ranges such as `>=1` are not flagged.',
  },
  {
    id: 'PKG007', severity: 'high', category: 'supply-chain',
    title: 'ed25519-dalek < 2.0 (RUSTSEC-2022-0093)',
    description: 'ed25519-dalek before 2.0 lets callers sign with a public key that doesn\'t match the secret key. If an attacker can choose that public key, two signatures can leak the secret key (double public key signing oracle).',
    fix: 'Upgrade to ed25519-dalek 2.x. If an older version is pulled in by another crate, check whether a newer version of that crate uses 2.x; otherwise make sure your code never signs with a caller-supplied public key.',
    falsePositives: 'Code that never signs with ed25519-dalek directly (e.g. it\'s only a transitive dependency of SDK crates and used for verification).',
    falseNegatives: 'Copies of the code vendored under another crate name.',
  },
  {
    id: 'PKG008', severity: 'medium', category: 'supply-chain',
    title: 'curve25519-dalek < 4.1.3 (RUSTSEC-2024-0344)',
    description: 'curve25519-dalek before 4.1.3 has a timing side channel in scalar subtraction. It is commonly pulled in transitively through `solana-program`.',
    fix: 'Run `cargo update -p curve25519-dalek` if your dependency tree allows 4.1.3+; otherwise upgrade the crate that pins the old version (often the Solana crates).',
    falsePositives: 'Exploiting it needs precise timing measurements of secret-key operations, which on-chain programs don\'t perform.',
    falseNegatives: 'Vendored copies.',
  },
  {
    id: 'PKG009', severity: 'medium', category: 'build-config',
    title: 'Release profile without overflow checks',
    description: 'The workspace Cargo.toml doesn\'t set `overflow-checks = true` under `[profile.release]`, so integer overflow in deployed programs wraps silently instead of failing.',
    fix: 'Add `overflow-checks = true` under `[profile.release]` in the workspace Cargo.toml (Anchor\'s template does this).',
    falsePositives: 'Rust workspaces in the repository that are not Solana programs (the rule only fires when the workspace looks Solana-related).',
    falseNegatives: 'Single-crate projects without a `[workspace]` table, and overrides in `.cargo/config.toml`.',
  },
  {
    id: 'PKG010', severity: 'critical', category: 'secrets',
    title: 'Committed private key or keypair',
    description: 'A `.env` value named like a private key/mnemonic, or a JSON file containing a 64-byte keypair array, is in the repository.',
    fix: 'Remove the file from the repository and its history, rotate the key immediately (assume it is compromised), and add the file to .gitignore.',
    falsePositives: 'Throwaway devnet/test keys (still worth removing). Obvious placeholders (`your_key_here`, `<...>`, `xxx`) are skipped.',
    falseNegatives: 'Keys under unusual variable names, or in other file types (YAML, TOML).',
  },
  {
    id: 'PKG011', severity: 'medium', category: 'supply-chain',
    title: 'Known vulnerability (OSV.dev)',
    description: 'OSV.dev lists an advisory for this exact package version. Severity varies: it comes from the advisory (malware is critical; otherwise the GitHub severity label; medium when the advisory has no label). Only runs with `--online`.',
    fix: 'Upgrade to a fixed version listed in the advisory.',
    falsePositives: 'Advisories for code paths your project doesn\'t use.',
    falseNegatives: 'Only exact versions (lockfiles, exact pins) are queried; ranges without a lockfile are skipped.',
  },
];

export const rules = Object.freeze(META.map(defineRule));
const R = Object.fromEntries(rules.map((r) => [r.id, r]));

// ---------------------------------------------------------------------------
// Detection data
// ---------------------------------------------------------------------------

export const POPULAR_PACKAGES = Object.freeze([
  '@solana/web3.js', '@solana/kit', '@solana/spl-token',
  '@solana/wallet-adapter-base', '@solana/wallet-adapter-react', '@solana/wallet-adapter-react-ui',
  '@solana/wallet-adapter-wallets', '@solana/wallet-adapter-phantom',
  '@coral-xyz/anchor', '@coral-xyz/borsh',
  '@metaplex-foundation/js', '@metaplex-foundation/umi', '@metaplex-foundation/mpl-token-metadata',
  '@metaplex-foundation/mpl-bubblegum', '@metaplex-foundation/mpl-core',
]);
const OFFICIAL_SCOPES = new Set(['@solana', '@coral-xyz', '@metaplex-foundation', '@solana-program', '@solana-mobile']);

const DEPRECATED = {
  '@project-serum/anchor': 'Renamed to `@coral-xyz/anchor`; `@project-serum/anchor` no longer receives updates.',
  '@project-serum/serum': 'The Serum DEX is unmaintained: its program upgrade key was held by FTX and treated as compromised after FTX collapsed in November 2022. The community fork is OpenBook (e.g. `@openbook-dex/openbook-v2`).',
};

const INSTALL_HOOKS = new Set(['preinstall', 'install', 'postinstall', 'prepare']);
const SUSPICIOUS_SCRIPT = [
  [/\bcurl\b/, 'curl'],
  [/\bwget\b/, 'wget'],
  [/powershell|\bpwsh\b|Invoke-WebRequest|Invoke-Expression|\biwr\b|\biex\b/i, 'PowerShell'],
  [/\bnode\s+(-e|--eval|-p|--print)\b/, '`node -e`'],
  [/base64|\batob\s*\(/i, 'base64'],
  [/\|\s*(ba|z)?sh\b/, 'piping into a shell'],
];

/** Closest popular package within 2 edits, or null. */
export function typosquatTarget(name) {
  const lower = name.toLowerCase();
  const scope = lower.startsWith('@') ? lower.split('/')[0] : null;
  if (scope && OFFICIAL_SCOPES.has(scope)) return null;
  if (POPULAR_PACKAGES.includes(lower)) return null;
  let best = null;
  for (const p of POPULAR_PACKAGES) {
    const d = levenshtein(lower, p, 2);
    if (d <= 2 && (!best || d < best.distance)) best = { target: p, distance: d };
  }
  return best;
}

// ---------------------------------------------------------------------------
// Per-file scanners
// ---------------------------------------------------------------------------

function reporter(file, source) {
  const idx = createLineIndex(source);
  const findings = [];
  const seen = new Set();
  return {
    findings,
    emit(rule, offset, message, opts = {}) {
      const line = idx.lineOf(Math.max(0, offset));
      const key = `${rule.id}:${line}:${opts.key ?? message}`;
      if (seen.has(key)) return;
      seen.add(key);
      const shown = opts.redact ? redactSpan(source, ...opts.redact) : source;
      findings.push(makeFinding(rule, { file, line, message, snippet: snippet(shown, line), fix: opts.fix, severity: opts.severity }));
    },
  };
}

function scanPackageJson(file, source, r) {
  const pkg = parsePackageJson(source);
  if (!pkg) return;
  const web3 = ADVISORY.PKG001;

  for (const dep of pkg.deps) {
    const spec = npmSpecKind(dep.spec, dep.name);
    const name = spec.name;

    if (name === web3.name) {
      if (spec.kind === 'exact' && isAffected(web3, spec.spec.replace(/^=\s*/, '').replace(/^v/, ''))) {
        r.emit(R.PKG001, dep.offset, `${name} is pinned to compromised version ${spec.spec}.`);
      } else if (spec.kind === 'range' && web3.versions.some((v) => satisfies(v, spec.spec))) {
        r.emit(R.PKG002, dep.offset, `Range "${spec.spec}" for ${name} allows the compromised versions 1.95.6/1.95.7.`);
      }
    }

    const squat = typosquatTarget(name);
    if (squat) {
      r.emit(R.PKG003, dep.offset, `"${name}" is ${squat.distance} edit(s) away from "${squat.target}". Is this the package you meant?`);
    }

    if (DEPRECATED[name]) r.emit(R.PKG004, dep.offset, `${name}: ${DEPRECATED[name]}`);

    let unpinned = null;
    if (spec.kind === 'wildcard') unpinned = `"${dep.spec || '(empty)'}" accepts any version`;
    else if (spec.kind === 'tag') unpinned = `dist-tag "${spec.spec}" moves whenever a new version is published`;
    else if (spec.kind === 'git' && !spec.pinnedCommit) unpinned = 'git dependency is not pinned to a commit hash';
    else if (spec.kind === 'url') unpinned = 'tarball URL content can change';
    if (unpinned) r.emit(R.PKG006, dep.offset, `${dep.name}: ${unpinned}.`);
  }

  for (const s of pkg.scripts) {
    if (!INSTALL_HOOKS.has(s.name)) continue;
    const hits = SUSPICIOUS_SCRIPT.filter(([re]) => re.test(s.cmd)).map(([, label]) => label);
    if (hits.length) r.emit(R.PKG005, s.offset, `"${s.name}" script uses ${hits.join(', ')}: ${s.cmd.slice(0, 160)}`);
  }
}

function scanNpmLock(entries, r) {
  const web3 = ADVISORY.PKG001;
  for (const e of entries) {
    if (e.name === web3.name && isAffected(web3, e.version)) {
      r.emit(R.PKG001, e.offset, `Lockfile resolves ${e.name}@${e.version}, the malicious release.`, { key: e.version });
    }
    const squat = typosquatTarget(e.name);
    if (squat) {
      r.emit(R.PKG003, e.offset, `Lockfile contains "${e.name}", ${squat.distance} edit(s) away from "${squat.target}".`, { key: e.name });
    }
  }
}

const CRATE_RULES = ['PKG007', 'PKG008'];

function scanCargoLock(source, r) {
  for (const e of parseCargoLock(source)) {
    for (const id of CRATE_RULES) {
      const adv = ADVISORY[id];
      if (e.name === adv.name && e.source?.startsWith('registry+') && isAffected(adv, e.version)) {
        r.emit(R[id], e.offset, `Cargo.lock resolves ${e.name} ${e.version} (fixed in ${adv.fixed}; ${adv.ids[0]}).`, { key: e.version });
      }
    }
  }
}

function hasAncestorFile(ctx, file, name) {
  if (!ctx.files) return false;
  let dir = path.posix.dirname(file);
  for (;;) {
    if (ctx.files.has(dir === '.' ? name : `${dir}/${name}`)) return true;
    if (dir === '.' || dir === '/' || dir === '') return false;
    dir = path.posix.dirname(dir);
  }
}

function scanCargoToml(file, source, ctx, r) {
  const toml = parseCargoToml(source);
  const lockPresent = hasAncestorFile(ctx, file, 'Cargo.lock');

  for (const dep of toml.deps) {
    if (!lockPresent && dep.req) {
      for (const id of CRATE_RULES) {
        const adv = ADVISORY[id];
        if (dep.name === adv.name && rangeAllowsBelow(dep.req, adv.fixed, { cargo: true })) {
          r.emit(R[id], dep.offset, `Requirement "${dep.req}" for ${dep.name} allows versions below ${adv.fixed} (${adv.ids[0]}), and no Cargo.lock was found.`);
        }
      }
    }
    if (dep.git && !dep.rev) {
      r.emit(R.PKG006, dep.offset, `${dep.name}: git dependency has no \`rev\`, so it follows a moving branch or tag.`);
    } else if (dep.req === '*') {
      r.emit(R.PKG006, dep.offset, `${dep.name}: "*" accepts any version.`);
    }
  }

  const ws = toml.sections.get('workspace');
  if (ws) {
    const dir = path.posix.dirname(file);
    const solanaish = /solana|anchor/i.test(source) || /programs\//.test(source) ||
      (ctx.files && ctx.files.has(dir === '.' ? 'Anchor.toml' : `${dir}/Anchor.toml`));
    const release = toml.sections.get('profile.release');
    if (solanaish && release?.entries['overflow-checks'] !== true) {
      r.emit(R.PKG009, (release ?? ws).offset, release
        ? '`[profile.release]` does not set `overflow-checks = true`.'
        : 'The workspace has no `[profile.release]` with `overflow-checks = true`.');
    }
  }
}

const SECRET_NAME = /(PRIVATE|SECRET)_?KEY|KEYPAIR|MNEMONIC|SEED_PHRASE|WALLET_SECRET/i;
const PLACEHOLDER = /^(x+|\*+|\.{3,}|changeme|change[_-]?me|todo|none|null|undefined|test|example.*|your[_-].*|.*[_-]here|<.*>|\$\{.*\}|replace.*)$/i;

function isKeypairArray(value) {
  return Array.isArray(value) && value.length === 64 &&
    value.every((n) => Number.isInteger(n) && n >= 0 && n <= 255) && new Set(value).size > 1;
}

function scanEnv(source, r) {
  let offset = 0;
  for (const line of source.split('\n')) {
    const m = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$/.exec(line.replace(/\r$/, ''));
    if (m) {
      const [, key, rawValue] = m;
      let value = rawValue;
      const quoted = /^(["'])(.*)\1$/.exec(value);
      value = quoted ? quoted[2] : value.replace(/\s+#.*$/, '');
      const valueAt = offset + line.indexOf(rawValue) + (quoted ? 1 : 0);
      const redact = [valueAt, valueAt + value.length];

      let parsed = null;
      if (value.startsWith('[')) {
        try { parsed = JSON.parse(value); } catch { /* not JSON */ }
      }
      if (isKeypairArray(parsed)) {
        r.emit(R.PKG010, offset, `${key} contains a 64-byte keypair array.`, { redact });
      } else if (SECRET_NAME.test(key) && value && !PLACEHOLDER.test(value)) {
        const words = value.trim().split(/\s+/).length;
        const looksLikeKey = value.length >= 32 && /^[A-Za-z0-9+/=_-]+$/.test(value);
        const looksLikeMnemonic = /MNEMONIC|SEED_PHRASE/i.test(key) && words >= 12 && words <= 24;
        if (looksLikeKey || looksLikeMnemonic) {
          r.emit(R.PKG010, offset, `${key} holds what looks like a real ${looksLikeMnemonic ? 'seed phrase' : 'private key'}.`, { redact });
        }
      }
    }
    offset += line.length + 1;
  }
}

function scanKeypairJson(source, r) {
  const trimmed = source.trim();
  if (trimmed.length > 4096 || !/^[[{]/.test(trimmed)) return;
  let value;
  try { value = JSON.parse(trimmed); } catch { return; }
  const start = source.indexOf(trimmed[0]);
  const all = [start, start + trimmed.length];
  if (isKeypairArray(value)) {
    r.emit(R.PKG010, start, 'This JSON file is a Solana keypair (64-byte secret key array).', { redact: all });
    return;
  }
  if (value && typeof value === 'object' && !Array.isArray(value)) {
    for (const [k, v] of Object.entries(value)) {
      if (/secret|private/i.test(k) && (isKeypairArray(v) || (typeof v === 'string' && /^[1-9A-HJ-NP-Za-km-z]{80,90}$/.test(v)))) {
        r.emit(R.PKG010, Math.max(0, source.indexOf(`"${k}"`)), `"${k}" holds a secret key.`, { redact: all });
      }
    }
  }
}

/**
 * Run the PKG rules on one file.
 * @param {string} file
 * @param {string} source
 * @param {{files?: Set<string>}} [ctx]  relative paths of all scanned files (for sibling lookups)
 */
export function scanPackages(file, source, ctx = {}) {
  const base = path.posix.basename(file);
  const r = reporter(file, source);
  if (base === 'package.json') scanPackageJson(file, source, r);
  else if (base === 'package-lock.json' || base === 'npm-shrinkwrap.json') scanNpmLock(parsePackageLock(source), r);
  else if (base === 'yarn.lock') scanNpmLock(parseYarnLock(source), r);
  else if (base === 'pnpm-lock.yaml') scanNpmLock(parsePnpmLock(source), r);
  else if (base === 'Cargo.lock') scanCargoLock(source, r);
  else if (base === 'Cargo.toml') scanCargoToml(file, source, ctx, r);
  else if (/^\.env(\..*)?$/i.test(base)) scanEnv(source, r);
  else if (base.toLowerCase().endsWith('.json')) scanKeypairJson(source, r);
  return r.findings;
}

/**
 * Exact dependency versions in a file, for the OSV lookup.
 * @returns {{ecosystem: 'npm'|'crates.io', name: string, version: string, file: string, line: number}[]}
 */
export function extractDependencies(file, source) {
  const base = path.posix.basename(file);
  const idx = createLineIndex(source);
  const out = [];
  const add = (ecosystem, name, version, offset) => {
    if (parseVersion(version)) out.push({ ecosystem, name, version, file, line: idx.lineOf(Math.max(0, offset)) });
  };
  if (base === 'package.json') {
    for (const d of parsePackageJson(source)?.deps ?? []) {
      const s = npmSpecKind(d.spec, d.name);
      if (s.kind === 'exact') add('npm', s.name, s.spec.replace(/^=\s*/, '').replace(/^v/, ''), d.offset);
    }
  } else if (base === 'package-lock.json' || base === 'npm-shrinkwrap.json') {
    for (const e of parsePackageLock(source)) add('npm', e.name, e.version, e.offset);
  } else if (base === 'yarn.lock') {
    for (const e of parseYarnLock(source)) add('npm', e.name, e.version, e.offset);
  } else if (base === 'pnpm-lock.yaml') {
    for (const e of parsePnpmLock(source)) add('npm', e.name, e.version, e.offset);
  } else if (base === 'Cargo.lock') {
    for (const e of parseCargoLock(source)) {
      if (e.source?.startsWith('registry+')) add('crates.io', e.name, e.version, e.offset);
    }
  }
  return out;
}
