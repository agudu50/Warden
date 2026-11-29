/**
 * Walks a directory (or takes a single file), classifies each file and routes
 * it to the matching rule set. Never executes scanned code.
 */
import { readdir, readFile, lstat } from 'node:fs/promises';
import path from 'node:path';
import { compareFindings } from './finding.js';
import { toPosix } from './util.js';
import * as rust from './rules/rust.js';
import * as packages from './rules/packages.js';
import * as client from './rules/client.js';
import { osvFindings } from './osv.js';
import { inlineSuppressions } from './ignore.js';
import { rules as onchainRules } from './onchain.js';
import { findAstBinary, runAst } from './rules/rust-ast.js';

/** @typedef {'rust'|'package'|'client'} FileKind */

/** Directories never worth scanning (build output, vendored deps, VCS). */
export const SKIP_DIRS = new Set([
  'node_modules', '.git', 'target', 'dist', 'build', '.next', 'coverage', '.anchor', '.turbo',
  '.warden', // Warden's own audit reports
]);

/** Files larger than this are skipped and reported in `skipped`. */
export const MAX_FILE_BYTES = 2 * 1024 * 1024;

const PACKAGE_FILES = new Set([
  'package.json', 'package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock',
  'pnpm-lock.yaml', 'Cargo.toml', 'Cargo.lock',
]);
const CLIENT_EXT = new Set(['.js', '.mjs', '.cjs', '.jsx', '.ts', '.mts', '.cts', '.tsx']);

const SCANNERS = {
  rust: rust.scanRust,
  package: packages.scanPackages,
  client: client.scanClient,
};

/** Every rule known to the engine (used by SARIF and docs). */
export function allRules() {
  return [...rust.rules, ...packages.rules, ...client.rules, ...onchainRules];
}

/**
 * Decide which rule set handles a file, or null to ignore it.
 * @param {string} filePath
 * @returns {FileKind|null}
 */
export function classifyFile(filePath) {
  const base = path.basename(filePath);
  const lower = base.toLowerCase();
  if (PACKAGE_FILES.has(base)) return 'package';
  if (lower === '.env' || lower.startsWith('.env.')) return 'package';
  const ext = path.extname(lower);
  if (ext === '.json') return 'package'; // committed keypair files (PKG010)
  if (ext === '.rs') return 'rust';
  if (CLIENT_EXT.has(ext) && !lower.endsWith('.d.ts') && !lower.includes('.min.')) return 'client';
  return null;
}

/**
 * Scan in-memory source (used by the dashboard's paste-code mode and tests).
 * @param {{file: string, source: string, kind?: FileKind}} input
 * @returns {import('./finding.js').Finding[]}
 */
export function scanSource({ file, source, kind, ctx = {} }) {
  const k = kind ?? classifyFile(file);
  if (!k) return [];
  return SCANNERS[k](file, source, ctx);
}

/**
 * Recursively list files under `root`. Symlinks are not followed, which avoids
 * loops and escaping the scan root. Returns the scannable files plus every
 * file's path (rules use the latter to look for siblings like Anchor.toml).
 */
async function walk(root, ignore) {
  const files = [];
  const all = [];
  const stack = [root];
  while (stack.length) {
    const dir = stack.pop();
    const entries = await readdir(dir, { withFileTypes: true });
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const full = path.join(dir, entry.name);
      if (ignore?.isPathIgnored(full)) continue;
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) stack.push(full);
      } else if (entry.isFile()) {
        all.push(full);
        if (classifyFile(entry.name)) files.push(full);
      }
    }
  }
  return { files: files.sort(), all };
}

/**
 * @typedef {Object} ScanResult
 * @property {string} target        absolute path that was scanned
 * @property {number} filesScanned
 * @property {{file: string, reason: string}[]} skipped
 * @property {string[]} warnings    non-fatal problems (e.g. OSV unreachable)
 * @property {(import('./finding.js').Finding & {suppressedBy: string})[]} suppressed  findings removed by ignores
 * @property {import('./finding.js').Finding[]} findings  sorted, most severe first
 */

/**
 * @typedef {Object} ScanOptions
 * @property {boolean} [online]  query OSV.dev for every exact dependency version (PKG011)
 * @property {typeof fetch} [fetch]  injectable for tests
 * @property {ReturnType<typeof import('./ignore.js').createIgnore>} [ignore]  path/rule ignores
 * @property {'auto'|'ast'|'regex'} [engine]  Rust parser: syn helper, heuristic, or AST when built (default)
 * @property {boolean} [keepSources]  keep every Rust file's text in `result.sources` (for the contract explainer), not only files with findings
 */

/**
 * Scan a directory or a single file.
 * @param {string} target
 * @param {ScanOptions} [options]
 * @returns {Promise<ScanResult>}
 */
export async function scanPath(target, options = {}) {
  const root = path.resolve(target);
  let info;
  try {
    info = await lstat(root);
  } catch (err) {
    if (err.code === 'ENOENT') throw new Error(`path not found: ${target}`);
    throw err;
  }

  const isDir = info.isDirectory();
  const base = isDir ? root : path.dirname(root);
  const { files, all } = isDir ? await walk(root, options.ignore) : { files: [root], all: [root] };
  const relOf = (full) => toPosix(path.relative(base, full)) || path.basename(full);
  const ctx = { files: new Set(all.map(relOf)) };
  const deps = [];

  /** @type {ScanResult} */
  const result = { target: root, filesScanned: 0, skipped: [], warnings: [], findings: [], suppressed: [] };
  const sources = new Map(); // rel -> source, only for files with findings (inline ignores)
  const absOf = new Map();
  const preread = new Map();
  for (const full of files) {
    if (classifyFile(full) !== 'rust') continue;
    try {
      if ((await lstat(full)).size <= MAX_FILE_BYTES) preread.set(full, await readFile(full, 'utf8'));
    } catch {
      // reported in the main loop
    }
  }
  prepareEngine(ctx, result, [...preread].map(([full, content]) => ({ rel: relOf(full), content })), options.engine);

  for (const full of files) {
    const rel = relOf(full);
    const kind = classifyFile(full);
    if (!kind) {
      result.skipped.push({ file: rel, reason: 'unsupported file type' });
      continue;
    }
    try {
      const { size } = await lstat(full);
      if (size > MAX_FILE_BYTES) {
        result.skipped.push({ file: rel, reason: `larger than ${MAX_FILE_BYTES} bytes` });
        continue;
      }
      const source = preread.get(full) ?? await readFile(full, 'utf8');
      const found = SCANNERS[kind](rel, source, ctx);
      absOf.set(rel, full);
      if (found.length || (options.keepSources && kind === 'rust')) sources.set(rel, source);
      result.findings.push(...found);
      if (options.online && kind === 'package') deps.push(...packages.extractDependencies(rel, source));
      result.filesScanned++;
    } catch (err) {
      result.skipped.push({ file: rel, reason: err.code ?? err.message });
    }
  }

  if (options.online) {
    if (deps.length) {
      const { findings, warnings } = await osvFindings(deps, result.findings, { fetch: options.fetch });
      result.findings.push(...findings);
      result.warnings.push(...warnings);
    } else {
      result.warnings.push('--online: no exact dependency versions found (lockfiles or exact pins), so OSV was not queried.');
    }
  }

  result.engine = ctx.engineStats;
  applySuppressions(result, sources, absOf, options.ignore);
  // Source text of files with findings, for AI context. Not included in reports.
  Object.defineProperty(result, 'sources', { value: sources, enumerable: false });
  result.findings.sort(compareFindings);
  return result;
}

/**
 * Normalise an uploaded path: forward slashes, no leading slash or drive,
 * no "." / ".." segments. Returns null for paths that can't be used.
 */
export function cleanUploadPath(p) {
  const parts = String(p).replace(/\\/g, '/').replace(/^[a-zA-Z]:/, '').split('/')
    .filter((s) => s && s !== '.');
  if (!parts.length || parts.some((s) => s === '..' || s.includes('\0'))) return null;
  return parts.join('/');
}

/**
 * Scan files held in memory (dashboard uploads, pasted code). Nothing is
 * written to disk and nothing is executed. Same rules, OSV lookup and inline
 * suppressions as scanPath; directories in SKIP_DIRS are skipped.
 *
 * @param {{path: string, content: string}[]} files
 * @param {ScanOptions & {target?: string}} [options]
 * @returns {Promise<ScanResult>}
 */
export async function scanFiles(files, options = {}) {
  const result = { target: options.target ?? '(upload)', filesScanned: 0, skipped: [], warnings: [], findings: [], suppressed: [] };
  const sources = new Map();
  const entries = [];
  const seen = new Set();
  for (const f of files) {
    const rel = cleanUploadPath(f.path);
    if (!rel) {
      result.skipped.push({ file: String(f.path), reason: 'invalid path' });
      continue;
    }
    if (rel.split('/').slice(0, -1).some((d) => SKIP_DIRS.has(d))) continue;
    if (seen.has(rel)) {
      result.skipped.push({ file: rel, reason: 'duplicate path' });
      continue;
    }
    seen.add(rel);
    entries.push({ rel, content: typeof f.content === 'string' ? f.content : '' });
  }
  const ctx = { files: new Set(entries.map((e) => e.rel)) };
  const deps = [];
  prepareEngine(ctx, result, entries.filter((e) => classifyFile(e.rel) === 'rust' && Buffer.byteLength(e.content, 'utf8') <= MAX_FILE_BYTES), options.engine);

  for (const { rel, content } of entries) {
    const kind = classifyFile(rel);
    if (!kind) {
      result.skipped.push({ file: rel, reason: 'unsupported file type' });
      continue;
    }
    if (Buffer.byteLength(content, 'utf8') > MAX_FILE_BYTES) {
      result.skipped.push({ file: rel, reason: `larger than ${MAX_FILE_BYTES} bytes` });
      continue;
    }
    const found = SCANNERS[kind](rel, content, ctx);
    if (found.length || (options.keepSources && kind === 'rust')) sources.set(rel, content);
    result.findings.push(...found);
    if (options.online && kind === 'package') deps.push(...packages.extractDependencies(rel, content));
    result.filesScanned++;
  }

  if (options.online) {
    if (deps.length) {
      const { findings, warnings } = await osvFindings(deps, result.findings, { fetch: options.fetch });
      result.findings.push(...findings);
      result.warnings.push(...warnings);
    } else {
      result.warnings.push('--online: no exact dependency versions found (lockfiles or exact pins), so OSV was not queried.');
    }
  }

  result.engine = ctx.engineStats;
  applySuppressions(result, sources, new Map(), null);
  Object.defineProperty(result, 'sources', { value: sources, enumerable: false });
  result.findings.sort(compareFindings);
  return result;
}

/**
 * Move suppressed findings (inline comments, rule ignores) out of
 * result.findings into result.suppressed, recording why.
 */
function applySuppressions(result, sources, absOf, ignore) {
  const inlineCache = new Map();
  const kept = [];
  for (const f of result.findings) {
    let by = null;
    const src = sources.get(f.file);
    if (src && f.line) {
      if (!inlineCache.has(f.file)) inlineCache.set(f.file, inlineSuppressions(src));
      if (inlineCache.get(f.file).get(f.line)?.has(f.id)) by = 'inline comment';
    }
    if (!by && ignore) by = ignore.ruleIgnoredAt(f.id, absOf.get(f.file));
    if (by) result.suppressed.push({ ...f, suppressedBy: by });
    else kept.push(f);
  }
  result.findings = kept;
}

/**
 * Run warden-ast once for all Rust files and attach its output to ctx.ast.
 * 'auto' falls back to the heuristic parser when the helper isn't built or
 * fails; 'ast' makes that an error. Files syn can't parse always fall back.
 */
function prepareEngine(ctx, result, rustEntries, engine = 'auto') {
  ctx.engineStats = { ast: 0, regex: 0, parseErrors: [] };
  if (engine === 'regex' || !rustEntries.length) return;
  const bin = findAstBinary();
  if (!bin) {
    if (engine === 'ast') throw new Error('--engine ast: warden-ast is not built (run: npm run build:ast --workspace backend)');
    return;
  }
  try {
    ctx.ast = runAst(rustEntries.map((e) => ({ path: e.rel, source: e.content })), { bin });
  } catch (err) {
    if (engine === 'ast') throw err;
    result.warnings.push(`warden-ast failed (${err.message}); Rust files were analyzed with the heuristic parser.`);
    return;
  }
  for (const [file, out] of ctx.ast) {
    if (!out.ok) ctx.engineStats.parseErrors.push({ file, line: out.line ?? 0, error: out.error });
  }
}
