/**
 * Heuristic structural model of a Rust source file, shared by all SOL rules.
 *
 * Everything is computed on `code`: the source with comments removed AND
 * string/char contents blanked, so offsets match the original file exactly and
 * brackets inside strings can't break matching. Phase 7 replaces this with a
 * syn-based AST that produces the same shape.
 */
import { stripComments, createLineIndex } from '../util.js';
import { astModel } from './rust-ast.js';

const PAIRS = { '{': '}', '(': ')', '[': ']', '<': '>' };

/**
 * Index of the bracket that closes the one at `open`, or -1.
 * Counts only that bracket type, which is safe because strings are masked.
 */
export function findMatching(text, open) {
  const o = text[open];
  const c = PAIRS[o];
  if (!c) throw new Error(`findMatching: "${o}" is not an opening bracket`);
  let depth = 0;
  for (let i = open; i < text.length; i++) {
    if (text[i] === o) depth++;
    else if (text[i] === c && --depth === 0) return i;
  }
  return -1;
}

/**
 * Split on top-level separators, ignoring those nested in ()[]{} (and <> when
 * `angle` is set, for types). Returns trimmed parts with their start offsets.
 */
export function splitTopLevel(text, { sep = ',', angle = false } = {}) {
  const parts = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === '(' || ch === '[' || ch === '{' || (angle && ch === '<')) depth++;
    else if (ch === ')' || ch === ']' || ch === '}' || (angle && ch === '>' && text[i - 1] !== '-')) depth--;
    else if (ch === sep && depth === 0) {
      pushPart(parts, text, start, i);
      start = i + 1;
    }
  }
  pushPart(parts, text, start, text.length);
  return parts;
}

function pushPart(parts, text, from, to) {
  const raw = text.slice(from, to);
  const trimmed = raw.trim();
  if (trimmed) parts.push({ text: trimmed, offset: from + raw.indexOf(trimmed) });
}

/**
 * @typedef {{base: string, args: string[], optional: boolean, boxed: boolean}} RustType
 * @typedef {{key: string, value: string|null}} Constraint
 * @typedef {Object} AccountField
 * @property {string} name
 * @property {RustType} type
 * @property {string} typeText
 * @property {Constraint[]} constraints   items from all #[account(...)] attrs
 * @property {string[]} docs              `///` doc lines (text after the slashes)
 * @property {number} offset              offset of the field name
 * @typedef {Object} AccountsStruct
 * @property {string} name
 * @property {number} offset
 * @property {string[]} instructionArgs   names from #[instruction(...)]
 * @property {AccountField[]} fields
 * @typedef {Object} RustFn
 * @property {string} name
 * @property {{name: string, type: string}[]} params
 * @property {number} start
 * @property {number} bodyStart           offset of `{`
 * @property {number} bodyEnd             offset of matching `}`
 */

/** @returns {RustType} */
export function parseType(text) {
  let t = text.trim();
  let optional = false;
  let boxed = false;
  for (;;) {
    const m = /^(?:[\w]+::)*(Box|Option)\s*<([\s\S]*)>$/.exec(t);
    if (!m) break;
    if (m[1] === 'Box') boxed = true;
    else optional = true;
    t = m[2].trim();
  }
  const base = (/^(?:\w+::)*(\w+)/.exec(t) || [, t])[1];
  const lt = t.indexOf('<');
  let args = [];
  if (lt >= 0 && t.endsWith('>')) {
    args = splitTopLevel(t.slice(lt + 1, -1), { angle: true })
      .map((p) => p.text)
      .filter((a) => !a.startsWith("'"));
  }
  return { base, args, optional, boxed };
}

function parseConstraints(attrText) {
  // attrText is the inside of #[ ... ], e.g. `account(mut, has_one = admin)`
  const m = /^\s*account\s*\(/.exec(attrText);
  if (!m) return [];
  const open = m[0].length - 1;
  const close = findMatching(attrText, open);
  const inner = attrText.slice(open + 1, close < 0 ? attrText.length : close);
  return splitTopLevel(inner).map(({ text }) => {
    const kv = /^([\w:]+)\s*(?:=\s*([\s\S]*))?$/.exec(text);
    return kv ? { key: kv[1], value: kv[2]?.trim() ?? null } : { key: text, value: null };
  });
}

function parseFields(code, source, bodyStart, bodyEnd) {
  const fields = [];
  let i = bodyStart + 1;
  let segStart = i;
  let attrs = [];
  while (i < bodyEnd) {
    const ch = code[i];
    if (/\s/.test(ch)) { i++; continue; }
    if (ch === '#' && code[i + 1] === '[') {
      const end = findMatching(code, i + 1);
      if (end < 0 || end > bodyEnd) break;
      attrs.push(code.slice(i + 2, end));
      i = end + 1;
      continue;
    }
    if (ch === ',') { i++; segStart = i; attrs = []; continue; }

    const rest = code.slice(i, bodyEnd);
    const m = /^(?:pub(?:\s*\([^)]*\))?\s+)?([A-Za-z_]\w*)\s*:/.exec(rest);
    if (!m) { i++; continue; }
    const name = m[1];
    const nameOffset = i + m[0].lastIndexOf(name);

    // Type runs to the next top-level comma or the end of the body.
    let j = i + m[0].length;
    let depth = 0;
    for (; j < bodyEnd; j++) {
      const t = code[j];
      if (t === '<' || t === '(' || t === '[' || t === '{') depth++;
      else if ((t === '>' && code[j - 1] !== '-') || t === ')' || t === ']' || t === '}') depth--;
      else if (t === ',' && depth === 0) break;
    }
    const typeText = code.slice(i + m[0].length, j).trim();
    const docs = [...source.slice(segStart, nameOffset).matchAll(/^[ \t]*\/\/\/(.*)$/gm)].map((d) => d[1].trim());

    fields.push({
      name,
      type: parseType(typeText),
      typeText,
      constraints: attrs.flatMap(parseConstraints),
      docs,
      offset: nameOffset,
    });
    i = j + 1;
    segStart = i;
    attrs = [];
  }
  return fields;
}

function parseAccountsStructs(code, source) {
  const structs = [];
  for (const d of code.matchAll(/#\[derive\(([^)]*)\)\]/g)) {
    if (!/\bAccounts\b/.test(d[1])) continue;
    const after = code.slice(d.index);
    const s = /\bstruct\s+(\w+)/.exec(after);
    if (!s) continue;
    const structKw = d.index + s.index;
    const bodyStart = code.indexOf('{', structKw);
    const semi = code.indexOf(';', structKw);
    if (bodyStart < 0 || (semi >= 0 && semi < bodyStart)) continue;
    const bodyEnd = findMatching(code, bodyStart);
    if (bodyEnd < 0) continue;

    // #[instruction(...)] may sit before or after the derive.
    const before = Math.max(code.lastIndexOf(';', d.index), code.lastIndexOf('}', d.index)) + 1;
    const header = code.slice(before, structKw);
    const instructionArgs = [];
    const ia = /#\[instruction\s*\(/.exec(header);
    if (ia) {
      const open = before + ia.index + ia[0].length - 1;
      const close = findMatching(code, open);
      for (const p of splitTopLevel(code.slice(open + 1, close), { angle: true })) {
        const nm = /^(?:mut\s+)?(\w+)\s*:/.exec(p.text);
        if (nm) instructionArgs.push(nm[1]);
      }
    }

    structs.push({
      name: s[1],
      offset: structKw + s[0].lastIndexOf(s[1]),
      instructionArgs,
      fields: parseFields(code, source, bodyStart, bodyEnd),
    });
  }
  return structs;
}

/**
 * Serializable data types: structs/enums deriving Borsh or Anchor (de)serialization,
 * and Anchor `#[account]` structs (which get an 8-byte discriminator from Anchor).
 * @returns {{structs: {name: string, anchorAccount: boolean, fields: {name: string, type: string}[], offset: number}[], enums: Set<string>}}
 */
export function parseDataTypes(code) {
  const structs = [];
  const enums = new Set();
  const ATTRS = /((?:#\[[^\]]*\]\s*)+)(?:pub(?:\([^)]*\))?\s+)?(struct|enum)\s+(\w+)/g;
  for (const m of code.matchAll(ATTRS)) {
    const attrs = m[1];
    const borsh = /\b(BorshDeserialize|AnchorDeserialize|BorshSerialize|AnchorSerialize)\b/.test(attrs);
    const anchorAccount = /#\[account(\(|\])/.test(attrs) && !/#\[account\([^)]*\b(mut|init|seeds|has_one)\b/.test(attrs);
    if (!borsh && !anchorAccount) continue;
    if (m[2] === 'enum') {
      enums.add(m[3]);
      continue;
    }
    const open = code.indexOf('{', m.index + m[0].length);
    const semi = code.indexOf(';', m.index + m[0].length);
    if (open < 0 || (semi >= 0 && semi < open)) continue; // tuple / unit struct
    const close = findMatching(code, open);
    if (close < 0) continue;
    const fields = splitTopLevel(code.slice(open + 1, close), { angle: true })
      .map((p) => /^(?:#\[[^\]]*\]\s*)*(?:pub(?:\([^)]*\))?\s+)?(\w+)\s*:\s*([\s\S]+)$/.exec(p.text))
      .filter(Boolean)
      .map((f) => ({ name: f[1], type: f[2].trim() }));
    structs.push({ name: m[3], anchorAccount, fields, offset: m.index + m[0].lastIndexOf(m[3]) });
  }
  return { structs, enums };
}

function parseFunctions(code) {
  const fns = [];
  for (const m of code.matchAll(/\bfn\s+(\w+)/g)) {
    const paren = code.indexOf('(', m.index + m[0].length);
    if (paren < 0) continue;
    const between = code.slice(m.index + m[0].length, paren);
    if (/[;{}]/.test(between)) continue; // not a fn signature
    const pclose = findMatching(code, paren);
    if (pclose < 0) continue;
    let k = pclose + 1;
    while (k < code.length && code[k] !== '{' && code[k] !== ';') k++;
    if (code[k] !== '{') continue; // trait method declaration
    const bodyEnd = findMatching(code, k);
    if (bodyEnd < 0) continue;
    const params = splitTopLevel(code.slice(paren + 1, pclose), { angle: true })
      .map((p) => /^(?:mut\s+)?(\w+)\s*:\s*([\s\S]+)$/.exec(p.text))
      .filter(Boolean)
      .map((pm) => ({ name: pm[1], type: pm[2].trim() }));
    fns.push({ name: m[1], params, start: m.index, bodyStart: k, bodyEnd });
  }
  return fns;
}

/** Ranges covered by #[cfg(test)] items. */
function findTestRanges(code) {
  const ranges = [];
  for (const m of code.matchAll(/#\[cfg\(\s*test\s*\)\]/g)) {
    let k = m.index + m[0].length;
    while (k < code.length && code[k] !== '{' && code[k] !== ';') k++;
    if (code[k] !== '{') continue;
    const end = findMatching(code, k);
    ranges.push([m.index, end < 0 ? code.length : end]);
  }
  return ranges;
}

/** Ranges covered by attributes #[...] / #![...] (multi-line ones included). */
function findAttrRanges(code) {
  const ranges = [];
  for (const m of code.matchAll(/#!?\[/g)) {
    const open = m.index + m[0].length - 1;
    const end = findMatching(code, open);
    if (end >= 0) ranges.push([m.index, end]);
  }
  return ranges;
}

const inRanges = (ranges, offset) => ranges.some(([a, b]) => offset >= a && offset <= b);

/**
 * Build the model for one file.
 * @param {string} source
 */
export function parseRust(source, ast = null) {
  const code = stripComments(source, 'rust', { maskStrings: true });
  const stripped = stripComments(source, 'rust');
  const lines = createLineIndex(source);
  // With syn output (rust-ast.js), structure comes from the real parse tree;
  // the text views (code, stripped, attribute ranges) stay the same.
  const am = ast?.ok ? astModel(ast, lines) : null;
  const functions = am ? am.functions : parseFunctions(code);
  const testRanges = am
    ? am.testLines.map(([a, b]) => [lines.lineStart(a), b < lines.lineCount ? lines.lineStart(b + 1) - 1 : code.length])
    : findTestRanges(code);
  const attrRanges = findAttrRanges(code);
  const isAnchor = /\banchor_lang\b|#\[program\]|#\[derive\([^)]*\bAccounts\b/.test(code);
  const isProgram = isAnchor || /\b(solana_program|pinocchio)\b|\bentrypoint!\s*\(/.test(code);

  return {
    source,
    code,
    stripped,
    lines,
    structs: am ? am.structs : parseAccountsStructs(code, source),
    dataTypes: parseDataTypes(code),
    functions,
    engine: am ? 'ast' : 'regex',
    /** Expression facts from syn (null with the heuristic parser). */
    facts: am ? am.facts : null,
    isAnchor,
    isProgram,
    inTest: (offset) => inRanges(testRanges, offset),
    inAttr: (offset) => inRanges(attrRanges, offset),
    /** Innermost function whose body contains `offset`, or null. */
    enclosingFn(offset) {
      let best = null;
      for (const f of functions) {
        if (offset > f.bodyStart && offset < f.bodyEnd && (!best || f.bodyStart > best.bodyStart)) best = f;
      }
      return best;
    },
    /** Body text of a function (or the whole file when fn is null). */
    bodyOf(fn) {
      return fn ? code.slice(fn.bodyStart, fn.bodyEnd + 1) : code;
    },
  };
}
