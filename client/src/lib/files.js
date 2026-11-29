/**
 * Which uploaded files are worth sending to the scanner, and reading them.
 * Mirrors the backend's classifyFile/SKIP_DIRS so the browser never uploads
 * node_modules, build output, images or binaries.
 */

export const SKIP_DIRS = new Set([
  'node_modules', '.git', 'target', 'dist', 'build', '.next', 'coverage', '.anchor', '.turbo', '.warden',
]);
const PACKAGE_FILES = new Set([
  'package.json', 'package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', 'Cargo.toml', 'Cargo.lock',
]);
const CLIENT_EXT = ['.js', '.mjs', '.cjs', '.jsx', '.ts', '.mts', '.cts', '.tsx'];

export const LIMITS = Object.freeze({
  maxFileBytes: 2 * 1024 * 1024,
  maxTotalBytes: 20 * 1024 * 1024,
  maxFiles: 5000,
});

/** Normalised path, or null if it is in a skipped directory or not scannable. */
export function scannablePath(raw) {
  const parts = String(raw).replace(/\\/g, '/').split('/').filter((s) => s && s !== '.');
  if (!parts.length || parts.includes('..')) return null;
  if (parts.slice(0, -1).some((d) => SKIP_DIRS.has(d))) return null;
  const base = parts[parts.length - 1];
  const lower = base.toLowerCase();
  const ok = PACKAGE_FILES.has(base) ||
    lower === '.env' || lower.startsWith('.env.') ||
    lower.endsWith('.rs') || lower.endsWith('.json') ||
    (CLIENT_EXT.some((e) => lower.endsWith(e)) && !lower.endsWith('.d.ts') && !lower.includes('.min.'));
  return ok ? parts.join('/') : null;
}

export const isZip = (file) => /\.zip$/i.test(file.name) || file.type === 'application/zip' || file.type === 'application/x-zip-compressed';

/**
 * Read the scannable files of a FileList / File[] (folder picker or drop).
 * @param {Iterable<File & {webkitRelativePath?: string}>} fileList
 * @returns {Promise<{files: {path: string, content: string}[], skipped: {path: string, reason: string}[], totalBytes: number}>}
 */
export async function collectFiles(fileList) {
  const files = [];
  const skipped = [];
  let totalBytes = 0;
  for (const f of fileList) {
    const raw = f.webkitRelativePath || f.name;
    const p = scannablePath(raw);
    if (!p) continue; // silently ignore images, binaries, node_modules...
    if (f.size > LIMITS.maxFileBytes) {
      skipped.push({ path: p, reason: 'larger than 2 MB' });
      continue;
    }
    if (totalBytes + f.size > LIMITS.maxTotalBytes) {
      skipped.push({ path: p, reason: 'upload limit (20 MB) reached' });
      continue;
    }
    if (files.length >= LIMITS.maxFiles) {
      skipped.push({ path: p, reason: `more than ${LIMITS.maxFiles} files` });
      continue;
    }
    totalBytes += f.size;
    files.push({ path: p, content: await f.text() });
  }
  return { files, skipped, totalBytes };
}

/** Languages offered for pasted code, mapped to the file name the scanner routes on. */
export const PASTE_TYPES = Object.freeze([
  { id: 'rust', label: 'Rust program (.rs)', path: 'pasted/lib.rs' },
  { id: 'ts', label: 'TypeScript (.ts)', path: 'pasted/client.ts' },
  { id: 'js', label: 'JavaScript (.js)', path: 'pasted/client.js' },
  { id: 'package.json', label: 'package.json', path: 'package.json' },
  { id: 'Cargo.toml', label: 'Cargo.toml', path: 'Cargo.toml' },
  { id: 'Cargo.lock', label: 'Cargo.lock', path: 'Cargo.lock' },
  { id: 'env', label: '.env', path: '.env' },
]);

export function pastedFile(typeId, content) {
  const t = PASTE_TYPES.find((x) => x.id === typeId) ?? PASTE_TYPES[0];
  return { path: t.path, content };
}
