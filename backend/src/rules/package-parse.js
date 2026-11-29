/**
 * Minimal, dependency-free parsers for package manifests and lockfiles.
 * Each returns entries with an `offset` into the source so findings can point
 * at a line. They are tolerant: malformed input yields fewer entries, never a throw.
 */
import { parseVersion, parseRange } from '../util.js';

const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** Offset of the first match of `needle` (string or RegExp) at or after `from`, else -1. */
function locate(source, needle, from = 0) {
  if (typeof needle === 'string') return source.indexOf(needle, from);
  const re = new RegExp(needle.source, needle.flags.includes('g') ? needle.flags : needle.flags + 'g');
  re.lastIndex = from;
  const m = re.exec(source);
  return m ? m.index : -1;
}

function safeJson(source) {
  try {
    return JSON.parse(source);
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// npm
// ---------------------------------------------------------------------------

const DEP_SECTIONS = ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies'];

/**
 * @typedef {{name: string, spec: string, section: string, offset: number}} ManifestDep
 * @returns {{deps: ManifestDep[], scripts: {name: string, cmd: string, offset: number}[]} | null}
 */
export function parsePackageJson(source) {
  const pkg = safeJson(source);
  if (!pkg || typeof pkg !== 'object' || Array.isArray(pkg)) return null;
  const deps = [];
  for (const section of DEP_SECTIONS) {
    const block = pkg[section];
    if (!block || typeof block !== 'object') continue;
    const sectionAt = Math.max(0, locate(source, `"${section}"`));
    for (const [name, spec] of Object.entries(block)) {
      if (typeof spec !== 'string') continue;
      const at = locate(source, new RegExp(`"${escapeRe(name)}"\\s*:`), sectionAt);
      deps.push({ name, spec, section, offset: at < 0 ? sectionAt : at });
    }
  }
  const scripts = [];
  if (pkg.scripts && typeof pkg.scripts === 'object') {
    const scriptsAt = Math.max(0, locate(source, '"scripts"'));
    for (const [name, cmd] of Object.entries(pkg.scripts)) {
      if (typeof cmd !== 'string') continue;
      const at = locate(source, new RegExp(`"${escapeRe(name)}"\\s*:`), scriptsAt);
      scripts.push({ name, cmd, offset: at < 0 ? scriptsAt : at });
    }
  }
  return { deps, scripts };
}

/**
 * Classify an npm dependency spec.
 * @returns {{kind: 'exact'|'range'|'wildcard'|'tag'|'git'|'url'|'local'|'unknown', name?: string, spec: string, pinnedCommit?: boolean}}
 */
export function npmSpecKind(spec, name) {
  let s = String(spec).trim();
  let realName = name;
  if (s.startsWith('npm:')) {
    const inner = s.slice(4);
    const at = inner.lastIndexOf('@');
    if (at > 0) {
      realName = inner.slice(0, at);
      s = inner.slice(at + 1);
    } else {
      realName = inner;
      s = '';
    }
  }
  const base = { name: realName, spec: s };
  if (/^(workspace|file|link|portal|patch):/.test(s)) return { ...base, kind: 'local' };
  if (/^(git\+|git:|github:|gitlab:|bitbucket:)/.test(s) || /^[\w.-]+\/[\w.-]+(#.*)?$/.test(s)) {
    return { ...base, kind: 'git', pinnedCommit: /#[0-9a-f]{40}$/i.test(s) };
  }
  if (/^https?:\/\//i.test(s)) return { ...base, kind: 'url' };
  if (s === '' || s === '*' || /^[xX]$/.test(s)) return { ...base, kind: 'wildcard' };
  if (/^=?\s*v?\d+\.\d+\.\d+(-[\w.-]+)?$/.test(s) && parseVersion(s.replace(/^=\s*/, ''))) return { ...base, kind: 'exact' };
  if (parseRange(s)) return { ...base, kind: 'range' };
  if (/^[a-z][\w.-]*$/i.test(s)) return { ...base, kind: 'tag' };
  return { ...base, kind: 'unknown' };
}

/** @typedef {{name: string, version: string, offset: number}} LockEntry */

/** package-lock.json / npm-shrinkwrap.json, lockfileVersion 1, 2 and 3. @returns {LockEntry[]} */
export function parsePackageLock(source) {
  const lock = safeJson(source);
  if (!lock || typeof lock !== 'object') return [];
  const out = [];
  if (lock.packages && typeof lock.packages === 'object') {
    for (const [key, info] of Object.entries(lock.packages)) {
      if (!key || !info || info.link || typeof info.version !== 'string') continue;
      const idx = key.lastIndexOf('node_modules/');
      const name = info.name && idx < 0 ? info.name : key.slice(idx + 'node_modules/'.length);
      if (!name) continue;
      const at = locate(source, `"${key}"`);
      out.push({ name, version: info.version, offset: Math.max(0, at) });
    }
    return out;
  }
  // lockfileVersion 1: nested "dependencies"
  const walk = (deps) => {
    if (!deps || typeof deps !== 'object') return;
    for (const [name, info] of Object.entries(deps)) {
      if (info && typeof info.version === 'string') {
        const at = locate(source, new RegExp(`"${escapeRe(name)}"\\s*:\\s*\\{`));
        out.push({ name, version: info.version, offset: Math.max(0, at) });
        walk(info.dependencies);
      }
    }
  };
  walk(lock.dependencies);
  return out;
}

function nameFromYarnSpec(spec) {
  const s = spec.trim().replace(/^"|"$/g, '');
  const at = s.indexOf('@', 1);
  return at > 0 ? s.slice(0, at) : s;
}

/** yarn.lock, classic (v1) and berry (v2+). @returns {LockEntry[]} */
export function parseYarnLock(source) {
  const out = [];
  let offset = 0;
  let current = null;
  for (const line of source.split('\n')) {
    const text = line.replace(/\r$/, '');
    if (/^\S/.test(text) && !text.startsWith('#') && text.trimEnd().endsWith(':')) {
      const names = [...new Set(text.trimEnd().slice(0, -1).split(/,\s*/).map(nameFromYarnSpec))]
        .filter((n) => n && !n.startsWith('__'));
      current = names.length ? { names, offset } : null;
    } else if (current) {
      const v = /^\s+version:?\s+"?([^"\s]+)"?/.exec(text);
      if (v) {
        for (const name of current.names) out.push({ name, version: v[1], offset: current.offset });
        current = null;
      }
    }
    offset += line.length + 1;
  }
  return out;
}

/** pnpm-lock.yaml, lockfile v5, v6 and v9. @returns {LockEntry[]} */
export function parsePnpmLock(source) {
  const out = [];
  const seen = new Set();
  const RE = /^ {2}['"]?\/?((?:@[^/@\s'"]+\/)?[^/@\s'"(:]+)[@/](\d+\.\d+\.\d+[^\s'"():_]*)/;
  let offset = 0;
  for (const line of source.split('\n')) {
    const m = RE.exec(line);
    if (m && !seen.has(`${m[1]}@${m[2]}`)) {
      seen.add(`${m[1]}@${m[2]}`);
      out.push({ name: m[1], version: m[2], offset });
    }
    offset += line.length + 1;
  }
  return out;
}

// ---------------------------------------------------------------------------
// Cargo
// ---------------------------------------------------------------------------

/**
 * Cargo.lock. `source` is null for workspace/path crates, which aren't on crates.io.
 * @returns {(LockEntry & {source: string|null})[]}
 */
export function parseCargoLock(source) {
  const out = [];
  const starts = [...source.matchAll(/^\[\[package\]\]/gm)].map((m) => m.index);
  starts.forEach((start, i) => {
    const block = source.slice(start, starts[i + 1] ?? source.length);
    const name = /^name\s*=\s*"([^"]+)"/m.exec(block);
    const version = /^version\s*=\s*"([^"]+)"/m.exec(block);
    const src = /^source\s*=\s*"([^"]+)"/m.exec(block);
    if (name && version) {
      out.push({ name: name[1], version: version[1], source: src ? src[1] : null, offset: start + name.index });
    }
  });
  return out;
}

function stripTomlComment(line) {
  let inStr = false;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (c === '"' && line[i - 1] !== '\\') inStr = !inStr;
    else if (c === '#' && !inStr) return line.slice(0, i);
  }
  return line;
}

function parseTomlValue(raw) {
  const v = raw.trim();
  const str = /^"([^"]*)"$/.exec(v) || /^'([^']*)'$/.exec(v);
  if (str) return str[1];
  if (v === 'true') return true;
  if (v === 'false') return false;
  if (v.startsWith('{')) {
    const obj = {};
    for (const m of v.matchAll(/([\w-]+)\s*=\s*("([^"]*)"|'([^']*)'|true|false|[\w.+-]+)/g)) {
      obj[m[1]] = m[3] ?? m[4] ?? (m[2] === 'true' ? true : m[2] === 'false' ? false : m[2]);
    }
    return obj;
  }
  return v;
}

const DEP_TABLE = /^(?:target\..+\.)?(dependencies|dev-dependencies|build-dependencies)$|^workspace\.dependencies$/;

/**
 * Cargo.toml, enough for dependency and profile checks. Handles inline tables,
 * dotted keys (`foo.workspace = true`) and `[dependencies.foo]` tables.
 * Multi-line inline tables are not supported.
 * @returns {{
 *   sections: Map<string, {offset: number, entries: Record<string, any>}>,
 *   deps: {name: string, section: string, req: string|null, git: string|null, rev: string|null, workspace: boolean, offset: number}[]
 * }}
 */
export function parseCargoToml(source) {
  const sections = new Map();
  const tableDeps = new Map();
  const deps = [];
  let section = '';
  sections.set('', { offset: 0, entries: {} });
  let offset = 0;

  for (const rawLine of source.split('\n')) {
    const line = stripTomlComment(rawLine.replace(/\r$/, ''));
    const header = /^\s*\[\[?\s*([^\]]+?)\s*\]\]?\s*$/.exec(line);
    if (header) {
      section = header[1].replace(/"/g, '');
      if (!sections.has(section)) sections.set(section, { offset, entries: {} });
      const tbl = /^(.*)\.([^.]+)$/.exec(section);
      if (tbl && DEP_TABLE.test(tbl[1])) {
        const dep = { name: tbl[2], section: tbl[1], req: null, git: null, rev: null, workspace: false, offset };
        tableDeps.set(section, dep);
        deps.push(dep);
      }
    } else {
      const kv = /^\s*([A-Za-z0-9_.\-"']+)\s*=\s*(.+)$/.exec(line);
      if (kv) {
        const key = kv[1].replace(/["']/g, '');
        const value = parseTomlValue(kv[2]);
        sections.get(section).entries[key] = value;

        if (DEP_TABLE.test(section)) {
          const dotted = /^(.+)\.(version|git|rev|workspace|branch|tag)$/.exec(key);
          const name = dotted ? dotted[1] : key;
          let dep = deps.find((d) => d.section === section && d.name === name);
          if (!dep) {
            dep = { name, section, req: null, git: null, rev: null, workspace: false, offset };
            deps.push(dep);
          }
          if (dotted) applyDepField(dep, dotted[2], value);
          else if (typeof value === 'string') dep.req = value;
          else if (value && typeof value === 'object') {
            for (const [k, v] of Object.entries(value)) applyDepField(dep, k, v);
            if (typeof value.package === 'string') dep.name = value.package;
          }
        } else if (tableDeps.has(section)) {
          applyDepField(tableDeps.get(section), key, value);
        }
      }
    }
    offset += rawLine.length + 1;
  }
  return { sections, deps };
}

function applyDepField(dep, key, value) {
  if (key === 'version' && typeof value === 'string') dep.req = value;
  else if (key === 'git' && typeof value === 'string') dep.git = value;
  else if (key === 'rev' && typeof value === 'string') dep.rev = value;
  else if (key === 'workspace' && value === true) dep.workspace = true;
}
