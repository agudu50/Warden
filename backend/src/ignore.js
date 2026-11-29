/**
 * Suppressions: config `ignore`, `.wardenignore`, and inline comments.
 *
 * .wardenignore format (one entry per line, `#` starts a comment):
 *   examples/            ignore a path (gitignore-style glob) for every rule
 *   SOL018               ignore a rule everywhere
 *   SOL010 legacy/**     ignore a rule only under matching paths
 *
 * Inline (same line, or a comment-only line directly above):
 *   // warden-ignore SOL010            (Rust, JS/TS)
 *   # warden-ignore PKG006, PKG004     (TOML, .env, YAML)
 *
 * Every suppressed finding is still recorded in the report, so reviewers can
 * see what was skipped and why.
 */
import path from 'node:path';
import { toPosix } from './util.js';

const RULE_ID = /^[A-Z]{3}\d{3}$/;

/** Convert a gitignore-style glob to a RegExp over posix relative paths. */
export function globToRegExp(glob) {
  let g = glob.trim();
  const anchored = g.startsWith('/') || g.replace(/\/$/, '').includes('/');
  g = g.replace(/^\//, '').replace(/\/$/, '');
  let re = '';
  for (let i = 0; i < g.length; i++) {
    const c = g[i];
    if (c === '*') {
      if (g[i + 1] === '*') {
        const slashAfter = g[i + 2] === '/';
        re += slashAfter ? '(?:.*/)?' : '.*';
        i += slashAfter ? 2 : 1;
      } else {
        re += '[^/]*';
      }
    } else if (c === '?') {
      re += '[^/]';
    } else {
      re += c.replace(/[.+^${}()|[\]\\]/g, '\\$&');
    }
  }
  return new RegExp(`^${anchored ? '' : '(?:.*/)?'}${re}$`);
}

/** Does the glob match this path or any of its parent directories? */
function matchesPathOrParent(re, rel) {
  const parts = rel.split('/');
  for (let i = parts.length; i > 0; i--) {
    if (re.test(parts.slice(0, i).join('/'))) return true;
  }
  return false;
}

/**
 * Parse .wardenignore text.
 * @returns {{rule: string|null, glob: string|null, line: number}[]}
 */
export function parseIgnoreFile(text) {
  const entries = [];
  text.split(/\r?\n/).forEach((raw, i) => {
    const line = raw.replace(/\s+#.*$/, '').trim();
    if (!line || line.startsWith('#')) return;
    if (line.startsWith('!')) throw new Error(`line ${i + 1}: negated patterns ("!") are not supported`);
    const [first, ...rest] = line.split(/\s+/);
    if (RULE_ID.test(first)) entries.push({ rule: first, glob: rest.join(' ') || null, line: i + 1 });
    else entries.push({ rule: null, glob: line, line: i + 1 });
  });
  return entries;
}

/**
 * Build a matcher from entries, each relative to its own base directory.
 * @param {{base: string, rule: string|null, glob: string|null, source: string}[]} entries
 */
export function createIgnore(entries) {
  const compiled = entries.map((e) => ({ ...e, re: e.glob ? globToRegExp(e.glob) : null }));
  const relTo = (base, abs) => toPosix(path.relative(base, abs));
  const inside = (rel) => rel && !rel.startsWith('../') && rel !== '..';

  return {
    entries: compiled,
    /** Whole path excluded from scanning (entries without a rule). */
    isPathIgnored(abs) {
      return compiled.some((e) => {
        if (e.rule || !e.re) return false;
        const rel = relTo(e.base, abs);
        return inside(rel) && matchesPathOrParent(e.re, rel);
      });
    },
    /** Source of the entry that ignores `ruleId` at `abs`, or null. */
    ruleIgnoredAt(ruleId, abs) {
      for (const e of compiled) {
        if (e.rule !== ruleId) continue;
        if (!e.re) return e.source;
        const rel = abs ? relTo(e.base, abs) : '';
        if (inside(rel) && matchesPathOrParent(e.re, rel)) return e.source;
      }
      return null;
    },
  };
}

const INLINE = /(?:\/\/+|#|\/\*|--)\s*warden-ignore\b:?\s*((?:[A-Z]{3}\d{3}[\s,]*)+)/;
const COMMENT_ONLY = /^\s*(?:\/\/|#|\/\*|--)/;

/**
 * Inline suppressions in a file.
 * @returns {Map<number, Set<string>>}  1-based line -> rule IDs suppressed on it
 */
export function inlineSuppressions(source) {
  const map = new Map();
  const add = (line, ids) => {
    if (!map.has(line)) map.set(line, new Set());
    for (const id of ids) map.get(line).add(id);
  };
  source.split('\n').forEach((text, i) => {
    const m = INLINE.exec(text);
    if (!m) return;
    const ids = m[1].match(/[A-Z]{3}\d{3}/g);
    add(i + 1, ids);
    if (COMMENT_ONLY.test(text)) add(i + 2, ids); // a comment on its own line covers the next line
  });
  return map;
}
