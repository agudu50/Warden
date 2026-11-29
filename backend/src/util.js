/**
 * Shared helpers: comment stripping, line lookup, snippets, semver, Levenshtein.
 * No dependencies.
 */

// ---------------------------------------------------------------------------
// Comment stripping
// ---------------------------------------------------------------------------

/**
 * Replace comments with spaces, leaving string literals intact. The output has
 * exactly the same length and newline positions as the input, so any offset or
 * line number found in the stripped text is valid in the original.
 *
 * Heuristic lexer, not a full tokenizer. Known limits:
 *  - js: regex literals are recognised by the preceding character only, so a
 *    regex right after a keyword (`return /x/`) is not detected; template
 *    literals with nested backticks inside `${}` are mis-lexed.
 *
 * With `maskStrings`, the contents of string and char literals are blanked too
 * (quotes are kept), so brackets or keywords inside strings can't confuse
 * structural matching.
 *
 * @param {string} source
 * @param {'rust'|'js'} [lang]
 * @param {{maskStrings?: boolean}} [opts]
 * @returns {string}
 */
export function stripComments(source, lang = 'rust', { maskStrings = false } = {}) {
  if (lang === 'rust') return stripRust(source, maskStrings);
  if (lang === 'js') return stripJs(source, maskStrings);
  throw new Error(`stripComments: unsupported language "${lang}"`);
}

function blank(out, from, to) {
  for (let k = from; k < to; k++) {
    if (out[k] !== '\n' && out[k] !== '\r') out[k] = ' ';
  }
}

function isIdentChar(ch) {
  return ch !== undefined && /[A-Za-z0-9_]/.test(ch);
}

/** Return the index just past a quoted literal starting at `i`. */
function skipQuoted(src, i, quote, stopAtNewline = false) {
  let j = i + 1;
  while (j < src.length) {
    const ch = src[j];
    if (ch === '\\') j += 2;
    else if (ch === quote) return j + 1;
    else if (stopAtNewline && ch === '\n') return j;
    else j++;
  }
  return src.length;
}

function stripRust(src, mask) {
  const out = src.split('');
  const n = src.length;
  let i = 0;
  while (i < n) {
    const c = src[i];
    const d = src[i + 1];

    // Line comment (includes /// and //! doc comments).
    if (c === '/' && d === '/') {
      let j = i;
      while (j < n && src[j] !== '\n') j++;
      blank(out, i, j);
      i = j;
      continue;
    }

    // Block comment. Rust block comments nest.
    if (c === '/' && d === '*') {
      let depth = 1;
      let j = i + 2;
      while (j < n && depth > 0) {
        if (src[j] === '/' && src[j + 1] === '*') { depth++; j += 2; }
        else if (src[j] === '*' && src[j + 1] === '/') { depth--; j += 2; }
        else j++;
      }
      blank(out, i, j);
      i = j;
      continue;
    }

    // Raw strings: r"..", r#".."#, br#".."#. Not raw identifiers like r#type.
    if ((c === 'r' || (c === 'b' && d === 'r')) && !isIdentChar(src[i - 1])) {
      const start = c === 'b' ? i + 2 : i + 1;
      let k = start;
      while (src[k] === '#') k++;
      if (src[k] === '"') {
        const close = '"' + '#'.repeat(k - start);
        const end = src.indexOf(close, k + 1);
        if (mask) blank(out, k + 1, end < 0 ? n : end);
        i = end < 0 ? n : end + close.length;
        continue;
      }
    }

    // Normal (or byte) string. Rust strings may span lines.
    if (c === '"') {
      const j = skipQuoted(src, i, '"');
      if (mask) blank(out, i + 1, src[j - 1] === '"' && j - 1 > i ? j - 1 : j);
      i = j;
      continue;
    }

    // Char literal vs lifetime / loop label.
    if (c === "'") {
      if (d === '\\') {
        const end = src.indexOf("'", i + 3);
        if (mask) blank(out, i + 1, end < 0 ? n : end);
        i = end < 0 ? n : end + 1;
        continue;
      }
      if (src[i + 2] === "'") {
        if (mask) blank(out, i + 1, i + 2);
        i += 3;
        continue;
      }
      i++; // lifetime such as 'a or 'info
      continue;
    }

    i++;
  }
  return out.join('');
}

const REGEX_PRECEDERS = '(,=:[!&|?{};+-*%<>~^';

function skipRegex(src, i) {
  let j = i + 1;
  let inClass = false;
  while (j < src.length) {
    const ch = src[j];
    if (ch === '\\') j += 2;
    else if (ch === '\n') return i + 1; // not a regex after all
    else if (ch === '[') { inClass = true; j++; }
    else if (ch === ']') { inClass = false; j++; }
    else if (ch === '/' && !inClass) {
      j++;
      while (j < src.length && /[a-z]/i.test(src[j])) j++;
      return j;
    } else j++;
  }
  return i + 1;
}

function stripJs(src, mask) {
  const out = src.split('');
  const n = src.length;
  let i = 0;
  let prev = ''; // last significant (non-space, non-comment) character
  while (i < n) {
    const c = src[i];
    const d = src[i + 1];

    if (c === '/' && d === '/') {
      let j = i;
      while (j < n && src[j] !== '\n') j++;
      blank(out, i, j);
      i = j;
      continue;
    }
    if (c === '/' && d === '*') {
      const end = src.indexOf('*/', i + 2);
      const j = end < 0 ? n : end + 2;
      blank(out, i, j);
      i = j;
      continue;
    }
    if (c === '"' || c === "'" || c === '`') {
      const j = skipQuoted(src, i, c, c !== '`');
      if (mask) blank(out, i + 1, src[j - 1] === c && j - 1 > i ? j - 1 : j);
      i = j;
      prev = c;
      continue;
    }
    if (c === '/' && (prev === '' || REGEX_PRECEDERS.includes(prev))) {
      const j = skipRegex(src, i);
      if (j > i + 1) {
        i = j;
        prev = '/';
        continue;
      }
    }
    if (!/\s/.test(c)) prev = c;
    i++;
  }
  return out.join('');
}

// ---------------------------------------------------------------------------
// Line numbers and snippets
// ---------------------------------------------------------------------------

/**
 * Precompute line starts for fast offset-to-line lookups.
 * @param {string} source
 */
export function createLineIndex(source) {
  const starts = [0];
  for (let i = 0; i < source.length; i++) {
    if (source.charCodeAt(i) === 10) starts.push(i + 1);
  }
  return {
    lineCount: starts.length,
    /** 1-based line number containing `offset`. */
    lineOf(offset) {
      let lo = 0;
      let hi = starts.length - 1;
      while (lo < hi) {
        const mid = (lo + hi + 1) >> 1;
        if (starts[mid] <= offset) lo = mid;
        else hi = mid - 1;
      }
      return lo + 1;
    },
    /** Offset of the first character of a 1-based line (-1 if out of range). */
    lineStart(line) {
      return starts[line - 1] ?? -1;
    },
    /** Text of a 1-based line, without the line terminator. */
    lineText(line) {
      const s = starts[line - 1];
      if (s === undefined) return '';
      const e = line < starts.length ? starts[line] - 1 : source.length;
      return source.slice(s, e).replace(/\r$/, '');
    },
  };
}

/** 1-based line number of `offset` in `source`. */
export function lineOf(source, offset) {
  return createLineIndex(source).lineOf(offset);
}

const MAX_SNIPPET_LINE = 200;

/**
 * Excerpt around `line`, with line numbers and a `>` marker on the target.
 * @param {string} source
 * @param {number} line 1-based
 * @param {number} [context] lines before and after
 */
export function snippet(source, line, context = 2) {
  const idx = createLineIndex(source);
  if (line < 1 || line > idx.lineCount) return '';
  const from = Math.max(1, line - context);
  const to = Math.min(idx.lineCount, line + context);
  const width = String(to).length;
  const lines = [];
  for (let l = from; l <= to; l++) {
    let text = idx.lineText(l);
    if (text.length > MAX_SNIPPET_LINE) text = text.slice(0, MAX_SNIPPET_LINE) + '…';
    lines.push(`${l === line ? '>' : ' '} ${String(l).padStart(width)} | ${text}`);
  }
  return lines.join('\n');
}

/**
 * Replace `source[start, end)` with asterisks (newlines kept), so snippets
 * around a detected secret never reprint it.
 */
export function redactSpan(source, start, end) {
  return source.slice(0, start) + source.slice(start, end).replace(/[^\r\n]/g, '*') + source.slice(end);
}

/** Normalise a path to forward slashes (SARIF and report output use these). */
export function toPosix(p) {
  return p.split('\\').join('/');
}

// ---------------------------------------------------------------------------
// Levenshtein distance
// ---------------------------------------------------------------------------

/**
 * Edit distance between two strings. When `max` is given, returns `max + 1` as
 * soon as the distance is known to exceed it (cheap rejection for typosquats).
 * @param {string} a
 * @param {string} b
 * @param {number} [max]
 */
export function levenshtein(a, b, max = Infinity) {
  if (a === b) return 0;
  if (Math.abs(a.length - b.length) > max) return max + 1;
  let prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const cur = [i];
    let rowMin = i;
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost);
      if (cur[j] < rowMin) rowMin = cur[j];
    }
    if (rowMin > max) return max + 1;
    prev = cur;
  }
  return prev[b.length];
}

// ---------------------------------------------------------------------------
// Semver (npm ranges + Cargo requirements)
// ---------------------------------------------------------------------------

/**
 * @typedef {{major: number, minor: number, patch: number, prerelease: string[]}} Version
 */

const VERSION_RE = /^[v=]?\s*(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/;
const PARTIAL_RE = /^v?(\d+|[xX*])(?:\.(\d+|[xX*]))?(?:\.(\d+|[xX*]))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/;

/**
 * Parse an exact version like "1.95.6" or "v2.0.0-beta.1".
 * @param {string} str
 * @returns {Version|null}
 */
export function parseVersion(str) {
  const m = VERSION_RE.exec(String(str).trim());
  if (!m) return null;
  return {
    major: Number(m[1]),
    minor: Number(m[2]),
    patch: Number(m[3]),
    prerelease: m[4] ? m[4].split('.') : [],
  };
}

function V(major, minor, patch, prerelease = []) {
  return { major, minor, patch, prerelease };
}

function comparePre(a, b) {
  if (!a.length && !b.length) return 0;
  if (!a.length) return 1; // 1.0.0 > 1.0.0-anything
  if (!b.length) return -1;
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    if (a[i] === undefined) return -1;
    if (b[i] === undefined) return 1;
    const an = /^\d+$/.test(a[i]);
    const bn = /^\d+$/.test(b[i]);
    if (an && bn) {
      const d = Number(a[i]) - Number(b[i]);
      if (d) return Math.sign(d);
    } else if (an) return -1;
    else if (bn) return 1;
    else if (a[i] !== b[i]) return a[i] < b[i] ? -1 : 1;
  }
  return 0;
}

/**
 * Compare two versions (strings or parsed). Returns -1, 0 or 1.
 * Throws on unparseable input.
 */
export function compareVersions(a, b) {
  const va = typeof a === 'string' ? parseVersion(a) : a;
  const vb = typeof b === 'string' ? parseVersion(b) : b;
  if (!va || !vb) throw new Error(`compareVersions: invalid version (${a}, ${b})`);
  return (
    Math.sign(va.major - vb.major) ||
    Math.sign(va.minor - vb.minor) ||
    Math.sign(va.patch - vb.patch) ||
    comparePre(va.prerelease, vb.prerelease)
  );
}

function parsePartial(str) {
  const m = PARTIAL_RE.exec(str);
  if (!m) return null;
  const num = (x) => (x === undefined || /^[xX*]$/.test(x) ? null : Number(x));
  const major = num(m[1]);
  const minor = major === null ? null : num(m[2]);
  const patch = minor === null ? null : num(m[3]);
  return { major, minor, patch, prerelease: m[4] ? m[4].split('.') : [] };
}

/** Desugar one operator + partial version into plain comparators. */
function expand(op, p, cargo) {
  const { major: M, minor: m, patch: pt, prerelease: pre } = p;
  if (M === null) {
    // "*" matches anything; "<*" / ">*" match nothing.
    return op === '<' || op === '>' ? [{ op: '<', v: V(0, 0, 0, ['0']) }] : [];
  }
  if (op === '' && cargo) op = '^'; // Cargo: "1.2.3" means "^1.2.3"

  switch (op) {
    case '^': {
      const lo = V(M, m ?? 0, pt ?? 0, pre);
      let hi;
      if (M > 0 || m === null) hi = V(M + 1, 0, 0, ['0']);
      else if (m > 0 || pt === null) hi = V(0, m + 1, 0, ['0']);
      else hi = V(0, 0, pt + 1, ['0']);
      return [{ op: '>=', v: lo }, { op: '<', v: hi }];
    }
    case '~': {
      const lo = V(M, m ?? 0, pt ?? 0, pre);
      const hi = m === null ? V(M + 1, 0, 0, ['0']) : V(M, m + 1, 0, ['0']);
      return [{ op: '>=', v: lo }, { op: '<', v: hi }];
    }
    case '':
    case '=': {
      if (m === null) return [{ op: '>=', v: V(M, 0, 0) }, { op: '<', v: V(M + 1, 0, 0, ['0']) }];
      if (pt === null) return [{ op: '>=', v: V(M, m, 0) }, { op: '<', v: V(M, m + 1, 0, ['0']) }];
      return [{ op: '=', v: V(M, m, pt, pre) }];
    }
    case '>': {
      if (m === null) return [{ op: '>=', v: V(M + 1, 0, 0) }];
      if (pt === null) return [{ op: '>=', v: V(M, m + 1, 0) }];
      return [{ op: '>', v: V(M, m, pt, pre) }];
    }
    case '>=':
      return [{ op: '>=', v: V(M, m ?? 0, pt ?? 0, pre) }];
    case '<': {
      const partial = m === null || pt === null;
      return [{ op: '<', v: V(M, m ?? 0, pt ?? 0, pre.length ? pre : partial ? ['0'] : []) }];
    }
    case '<=': {
      if (m === null) return [{ op: '<', v: V(M + 1, 0, 0, ['0']) }];
      if (pt === null) return [{ op: '<', v: V(M, m + 1, 0, ['0']) }];
      return [{ op: '<=', v: V(M, m, pt, pre) }];
    }
    default:
      return null;
  }
}

/**
 * Parse a range into OR-ed sets of AND-ed comparators.
 * Returns null for things that aren't ranges (git URLs, "latest", tarballs).
 * @param {string} range
 * @param {{cargo?: boolean}} [opts]
 */
export function parseRange(range, { cargo = false } = {}) {
  let r = String(range).trim();
  if (cargo) r = r.replace(/,/g, ' ');
  const sets = [];
  for (const part of r.split('||')) {
    let s = part.trim();

    const hyphen = /^(\S+)\s+-\s+(\S+)$/.exec(s);
    if (hyphen) {
      const a = parsePartial(hyphen[1]);
      const b = parsePartial(hyphen[2]);
      if (!a || !b) return null;
      sets.push([...expand('>=', a, false), ...expand('<=', b, false)]);
      continue;
    }

    s = s.replace(/(<=|>=|<|>|=|\^|~>|~)\s+/g, '$1');
    const set = [];
    if (s !== '') {
      for (const tok of s.split(/\s+/)) {
        const m = /^(<=|>=|<|>|=|\^|~>|~)?(.*)$/.exec(tok);
        const op = m[1] === '~>' ? '~' : m[1] || '';
        const p = parsePartial(m[2]);
        if (!p) return null;
        const comparators = expand(op, p, cargo);
        if (!comparators) return null;
        set.push(...comparators);
      }
    }
    sets.push(set);
  }
  return sets;
}

function testComparator(v, c) {
  const cmp = compareVersions(v, c.v);
  switch (c.op) {
    case '<': return cmp < 0;
    case '<=': return cmp <= 0;
    case '>': return cmp > 0;
    case '>=': return cmp >= 0;
    case '=': return cmp === 0;
    default: return false;
  }
}

/**
 * Can `range` resolve to some version below `fixed`? Used for advisories of
 * the form "< fixed" when only a requirement (not a resolved version) is known.
 * Returns null when the range can't be parsed.
 * @param {string} range
 * @param {string} fixed  exact version
 * @param {{cargo?: boolean}} [opts]
 */
export function rangeAllowsBelow(range, fixed, opts = {}) {
  const sets = parseRange(range, opts);
  const f = parseVersion(fixed);
  if (!sets || !f) return null;
  return sets.some((set) => {
    let lower = V(0, 0, 0);
    let upper = null;
    let upperInclusive = false;
    for (const c of set) {
      if ((c.op === '>=' || c.op === '>' || c.op === '=') && compareVersions(c.v, lower) > 0) lower = c.v;
      if ((c.op === '<' || c.op === '<=' || c.op === '=') && (!upper || compareVersions(c.v, upper) < 0)) {
        upper = c.v;
        upperInclusive = c.op !== '<';
      }
    }
    if (upper) {
      const cmp = compareVersions(upper, lower);
      if (cmp < 0 || (cmp === 0 && !upperInclusive)) return false; // empty set
    }
    return compareVersions(lower, f) < 0;
  });
}

/**
 * Does `version` satisfy `range`? Returns null when either can't be parsed,
 * so callers can tell "no" apart from "unknown".
 *
 * Supports: exact, x-ranges, ^, ~, comparators, hyphen ranges, ||.
 * With {cargo: true}: a bare version is a caret requirement and commas separate
 * comparators (Cargo semantics).
 * Simplification: npm's rule that excludes prereleases from ranges unless the
 * range names one is not applied. Prereleases are compared by precedence only.
 *
 * @param {string|Version} version
 * @param {string} range
 * @param {{cargo?: boolean}} [opts]
 * @returns {boolean|null}
 */
export function satisfies(version, range, opts = {}) {
  const v = typeof version === 'string' ? parseVersion(version) : version;
  if (!v) return null;
  const sets = parseRange(range, opts);
  if (!sets) return null;
  return sets.some((set) => set.every((c) => testComparator(v, c)));
}
