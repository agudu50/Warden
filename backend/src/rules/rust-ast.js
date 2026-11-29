/**
 * Bridge to the `warden-ast` helper (backend/ast, built on `syn`).
 *
 * One process per scan parses every Rust file; the output is converted into
 * the same model rust-parse.js builds (structs, functions, test ranges) plus
 * per-file expression facts used by the account-aware native rules. When the
 * helper isn't built, or a file doesn't parse, rules fall back to the
 * heuristic parser.
 */
import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { parseType } from './rust-parse.js';

const DEFAULT_BIN = fileURLToPath(new URL(`../../ast/target/release/warden-ast${process.platform === 'win32' ? '.exe' : ''}`, import.meta.url));

/** Path to the helper binary, or null when it isn't built. WARDEN_AST_BIN overrides. */
export function findAstBinary(env = process.env) {
  const p = env.WARDEN_AST_BIN || DEFAULT_BIN;
  return existsSync(p) ? p : null;
}

/**
 * Run the helper on many files at once.
 * @param {{path: string, source: string}[]} files
 * @returns {Map<string, object>}  path -> raw helper output
 */
export function runAst(files, { bin = findAstBinary() } = {}) {
  if (!bin) throw new Error('warden-ast is not built (run: npm run build:ast --workspace backend)');
  if (!files.length) return new Map();
  const r = spawnSync(bin, [], { input: JSON.stringify(files), encoding: 'utf8', maxBuffer: 1024 * 1024 * 1024, windowsHide: true });
  if (r.error) throw new Error(`warden-ast failed to start: ${r.error.message}`);
  if (r.status !== 0) throw new Error(`warden-ast exited with ${r.status}: ${(r.stderr || '').trim().slice(0, 300)}`);
  const out = JSON.parse(r.stdout);
  return new Map(out.map((o) => [o.path, o]));
}

/**
 * Normalise token text from `quote` ("a . b ()") to source-like text ("a.b()"),
 * with string literal contents blanked so names inside strings never match.
 */
export function norm(tokens) {
  if (tokens === null || tokens === undefined) return null;
  return String(tokens)
    .replace(/"(?:\\.|[^"\\])*"/g, '""')
    .replace(/\s+/g, ' ')
    .replace(/\s*([.:,;()[\]{}<>&*!=@#?|^%/+-])\s*/g, '$1')
    .trim();
}

/** Root identifier of an expression: "*admin_info.key" -> "admin_info". */
export function rootIdent(expr) {
  const m = /^[&*(\s]*(?:mut\s+)?([A-Za-z_]\w*)/.exec(expr ?? '');
  return m ? m[1] : null;
}

/**
 * Older Anchor accepted a bare string as a constraint: #[account("a.key == b")].
 * Treat it as `constraint = <expr>`.
 */
function literalConstraint(c) {
  if (c.value === null && /^".*"$/.test(c.key)) {
    let expr;
    try {
      expr = JSON.parse(c.key);
    } catch {
      expr = c.key.slice(1, -1);
    }
    return { key: 'constraint', value: norm(expr) };
  }
  return { key: c.key, value: norm(c.value) };
}

/**
 * Convert helper output for one file into model overrides.
 * @param {object} ast   helper output (ok: true)
 * @param {{lineStart: (l: number) => number, lineText: (l: number) => string}} lines
 */
export function astModel(ast, lines) {
  // proc-macro2 columns count characters; JS offsets count UTF-16 units.
  const offsetAt = (line, col) => {
    const start = lines.lineStart(line);
    if (start < 0) return 0;
    const text = lines.lineText(line);
    let units = 0;
    let chars = 0;
    for (const ch of text) {
      if (chars === col) break;
      units += ch.length;
      chars++;
    }
    return start + units;
  };

  const structs = ast.structs.map((s) => ({
    name: s.name,
    offset: offsetAt(s.line, s.col),
    instructionArgs: s.instructionArgs,
    fields: s.fields.map((f) => {
      const typeText = norm(f.ty);
      return {
        name: f.name,
        type: parseType(typeText),
        typeText,
        constraints: f.constraints.map(literalConstraint),
        docs: f.docs,
        offset: offsetAt(f.line, f.col),
      };
    }),
  }));

  const functions = ast.functions.map((f) => ({
    name: f.name,
    params: f.params.map((p) => ({ name: norm(p.name), type: norm(p.ty) })),
    start: offsetAt(f.line, 0),
    bodyStart: offsetAt(f.body[0][0], f.body[0][1]),
    bodyEnd: offsetAt(f.body[1][0], f.body[1][1]),
  }));

  const testLines = ast.tests;
  const f = ast.facts;
  const facts = {
    fields: f.fields.map((x) => ({ base: norm(x.base), member: x.member, line: x.line })),
    methods: f.methods.map((x) => ({ receiver: norm(x.receiver), method: x.method, args: x.args.map(norm), line: x.line })),
    calls: f.calls.map((x) => ({ func: norm(x.func), args: x.args.map(norm), line: x.line })),
    compares: f.compares.map((x) => ({ op: x.op, left: norm(x.left), right: norm(x.right), line: x.line })),
    lets: f.lets.map((x) => ({ pat: norm(x.pat), init: norm(x.init), line: x.line })),
    macros: f.macros.map((x) => ({ path: x.path, tokens: norm(x.tokens), line: x.line })),
    structs: f.structs.map((x) => ({ path: x.path, fields: x.fields.map((y) => ({ name: y.name, value: norm(y.value) })), line: x.line })),
  };

  return { structs, functions, testLines, facts, offsetAt };
}
