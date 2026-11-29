/**
 * Rules for JS/TS client code that talks to Solana (CLI001–CLI004).
 *
 * Like the Rust rules, detection runs on two views of the file:
 *  - `code`: comments removed, string contents blanked (for structure and calls)
 *  - `stripped`: comments removed, strings kept (for literals such as URLs/keys)
 * Both have the same offsets as the original source.
 */
import { defineRule, makeFinding } from '../finding.js';
import { stripComments, createLineIndex, snippet, redactSpan } from '../util.js';
import { findMatching } from './rust-parse.js';

// ---------------------------------------------------------------------------
// Rule metadata
// ---------------------------------------------------------------------------

const META = [
  {
    id: 'CLI001', severity: 'critical', category: 'secrets',
    title: 'Hardcoded secret key in client code',
    description: 'A keypair is created from an inline byte array or base58 string, or a 64-byte key array / base58 secret appears in the source. Anyone who can read the code (or the shipped bundle) controls the account.',
    fix: 'Remove the key and rotate it immediately. Load keys at runtime (a keypair file outside the repo, an environment variable, or a secret manager), and never ship secret keys to browsers.',
    falsePositives: 'Public test vectors or throwaway keys in tests (still worth removing). Arrays of a single repeated value are skipped.',
    falseNegatives: 'Keys split across variables, hex-encoded, or fetched from a hardcoded URL.',
  },
  {
    id: 'CLI002', severity: 'low', category: 'transactions',
    title: '`skipPreflight: true`',
    description: 'Skipping preflight sends transactions without simulating them first, so failing transactions still land (and pay fees), and simulation errors that would explain the failure are lost.',
    fix: 'Leave preflight on (`skipPreflight: false`, the default). If you skip it for latency, simulate yourself first and handle the result.',
    falsePositives: 'Bots and arbitrage code that deliberately skip preflight and simulate separately.',
    falseNegatives: 'Values computed at runtime (`skipPreflight: config.fast`).',
  },
  {
    id: 'CLI003', severity: 'low', category: 'transport',
    title: 'RPC endpoint over plain HTTP/WS',
    description: 'A remote RPC endpoint uses `http://` or `ws://`, so requests and responses (account data, transaction status) can be read or altered on the network.',
    fix: 'Use `https://` and `wss://` for every remote RPC endpoint.',
    falsePositives: 'Hosts on a trusted private network that use a public-looking name. Skipped: localhost, 127.x, 0.0.0.0, [::1], 10.x, 172.16–31.x, 192.168.x, *.local, host.docker.internal and single-label hosts (Docker service names).',
    falseNegatives: 'Only flagged on lines with RPC context (Connection, rpc, endpoint, cluster…) or RPC-looking hostnames; URLs built from parts are missed.',
  },
  {
    id: 'CLI004', severity: 'medium', category: 'transactions',
    title: 'Transaction built from unvalidated request input',
    description: 'Server-side request input (body, query, params) flows into a transaction (recipient, amount, or a deserialized transaction) that the same function then signs or sends. An attacker can make the server sign transfers or arbitrary transactions. Review manually.',
    fix: 'Validate input with a schema (e.g. zod), check amounts against limits and recipients against an allowlist, and never sign transactions deserialized from requests without inspecting every instruction.',
    falsePositives: 'Validation in a helper function, or checks the heuristic doesn\'t recognise. Validated values (`.parse`, `.safeParse`, `validate…`, or an `if` guard comparing the value) are treated as safe.',
    falseNegatives: 'Browser input (forms, URL) is not tracked, because the user\'s wallet shows the transaction before signing. Data flowing through other functions or object fields is not tracked.',
  },
];

export const rules = Object.freeze(META.map(defineRule));
const R = Object.fromEntries(rules.map((r) => [r.id, r]));

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

const BYTE_ARRAY_64 = /\[\s*(?:\d{1,3}\s*,\s*){63}\d{1,3}\s*,?\s*\]/g;
const BYTE_ARRAY_32PLUS = /\[\s*(?:\d{1,3}\s*,\s*){31,}\d{1,3}\s*,?\s*\]/;
const B58_LITERAL = /(['"`])([1-9A-HJ-NP-Za-km-z]{43,90})\1/;

function isKeyArray(text) {
  const nums = text.match(/\d+/g).map(Number);
  return nums.every((n) => n <= 255) && new Set(nums).size > 1;
}

/** Index of the `(` matching the `)` at `close`, scanning backwards. */
function matchBack(code, close) {
  let depth = 0;
  for (let i = close; i >= 0; i--) {
    if (code[i] === ')') depth++;
    else if (code[i] === '(' && --depth === 0) return i;
  }
  return -1;
}

const NOT_FUNCTION = new Set(['if', 'for', 'while', 'switch', 'catch', 'with']);

/** Brace ranges of function bodies (function, method, arrow), innermost-first lookup. */
function functionRanges(code) {
  const ranges = [];
  for (let i = 0; i < code.length; i++) {
    if (code[i] !== '{') continue;
    const before = code.slice(Math.max(0, i - 300), i).replace(/\)\s*:\s*[^{};=()]+$/, ')').trimEnd();
    let isFn = before.endsWith('=>');
    if (!isFn && before.endsWith(')')) {
      const closeAt = Math.max(0, i - 300) + before.length - 1;
      const open = matchBack(code, closeAt);
      const kw = open > 0 ? /([A-Za-z_$][\w$]*)\s*$/.exec(code.slice(Math.max(0, open - 40), open)) : null;
      isFn = !kw || !NOT_FUNCTION.has(kw[1]);
    }
    if (isFn) {
      const end = findMatching(code, i);
      if (end > 0) ranges.push([i, end]);
    }
  }
  return ranges;
}

function enclosing(ranges, offset, fileLength) {
  let best = [0, fileLength];
  for (const r of ranges) {
    if (offset > r[0] && offset < r[1] && r[0] >= best[0]) best = r;
  }
  return best;
}

const TEST_PATH = /(^|\/)(test|tests|__tests__|spec)\/|\.(test|spec)\.[cm]?[jt]sx?$/i;

const mentions = (text, name) => new RegExp(`(^|[^\\w$.])${name.replace(/\$/g, '\\$')}\\b`).test(text);

// ---------------------------------------------------------------------------
// CLI003 helpers
// ---------------------------------------------------------------------------

const LOCAL_HOST = /^(localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[::1\]|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+|host\.docker\.internal|[\w-]+\.local|[\w-]+)$/i;
const RPC_CONTEXT = /Connection|rpc|endpoint|cluster|provider|createSolanaRpc|wsEndpoint|subscriptions/i;
const RPC_HOST = /rpc|solana|helius|quiknode|quicknode|alchemy|triton|syndica|ankr|shyft|extrnode/i;

// ---------------------------------------------------------------------------
// CLI004 helpers
// ---------------------------------------------------------------------------

const SOURCE = /\b(?:req|request|ctx\.request|event)\.(?:body|query|params)\b|\b(?:req|request)\.json\s*\(|\bsearchParams\.get\s*\(/;
const BUILDERS = /\b(?:SystemProgram\.transfer|createTransferInstruction|createTransferCheckedInstruction|Transaction\.from|VersionedTransaction\.deserialize|new\s+PublicKey|new\s+TransactionInstruction|getTransferSolInstruction|getTransactionDecoder\(\)\.decode)\s*\(/g;
const SINKS = /\b(?:sendAndConfirmTransaction|sendAndConfirmRawTransaction|sendTransaction|sendRawTransaction|signTransaction|signAllTransactions|signAndSendTransaction|partialSign|signTransactionMessageWithSigners)\s*\(|\.sign\s*\(/;
const SANITIZER = /(?<!JSON)\.(?:safeParse|parse|parseAsync|validate|validateSync)\s*\(|\b(?:validate|assert|sanitize)\w*\s*\(/;
const GUARD_TEST = /[<>]=?|[!=]==?|\.has\s*\(|\.includes\s*\(|isOnCurve|isValid\w*\s*\(|Number\.is\w+\s*\(/;

/** Names that carry unvalidated request input within one function body. */
function taintedNames(body) {
  const tainted = new Set();
  const DECL = /\b(?:const|let|var)\s+(\{[^}]*\}|\[[^\]]*\]|[A-Za-z_$][\w$]*)\s*(?::[^=;]+)?=\s*([^;\n]+)/g;
  for (let pass = 0; pass < 3; pass++) {
    for (const m of body.matchAll(DECL)) {
      const rhs = m[2];
      if (SANITIZER.test(rhs)) continue;
      const fromSource = SOURCE.test(rhs) || [...tainted].some((t) => mentions(rhs, t));
      if (!fromSource) continue;
      if (/^[{[]/.test(m[1])) {
        for (const part of m[1].slice(1, -1).split(',')) {
          const nm = /(?:[\w$]+\s*:\s*)?\.{0,3}([A-Za-z_$][\w$]*)\s*(?:=.*)?$/.exec(part.trim());
          if (nm) tainted.add(nm[1]);
        }
      } else {
        tainted.add(m[1]);
      }
    }
  }
  // An if-guard that tests the value (comparison, allowlist, validator) counts as validation.
  for (const t of [...tainted]) {
    for (const g of body.matchAll(/\bif\s*\(([^{};]*)\)\s*(?:return|throw|\{)/g)) {
      if (mentions(g[1], t) && GUARD_TEST.test(g[1])) tainted.delete(t);
    }
  }
  return tainted;
}

// ---------------------------------------------------------------------------
// Scanner
// ---------------------------------------------------------------------------

/**
 * @param {string} file   path relative to scan root
 * @param {string} source file contents
 * @returns {import('../finding.js').Finding[]}
 */
export function scanClient(file, source) {
  // Test files only get CLI001: a key committed in a test is still leaked, but
  // test inputs routinely contain http:// URLs, skipPreflight and fake requests.
  const testFile = TEST_PATH.test(file);
  const code = stripComments(source, 'js', { maskStrings: true });
  const stripped = stripComments(source, 'js');
  const idx = createLineIndex(source);
  const findings = [];
  const seen = new Set();
  const emit = (rule, offset, message, redact) => {
    const line = idx.lineOf(offset);
    if (seen.has(`${rule.id}:${line}`)) return;
    seen.add(`${rule.id}:${line}`);
    const shown = redact ? redactSpan(source, ...redact) : source;
    findings.push(makeFinding(rule, { file, line, message, snippet: snippet(shown, line) }));
  };

  // CLI001: keypair constructors with inline secrets, plus key-shaped literals anywhere.
  // `reported` holds secret spans already covered, so one key is reported once.
  const reported = [];
  const covered = (a, b) => reported.some(([x, y]) => a < y && b > x);
  const emitKey = (offset, message, span) => {
    if (covered(...span)) return;
    reported.push(span);
    emit(R.CLI001, offset, message, span);
  };
  const KEY_CALLS = /\b(Keypair\.fromSecretKey|Keypair\.fromSeed|createKeyPairSignerFromBytes|createKeyPairFromBytes|createKeyPairSignerFromPrivateKeyBytes|createKeyPairFromPrivateKeyBytes)\s*\(/g;
  for (const m of code.matchAll(KEY_CALLS)) {
    const open = m.index + m[0].length - 1;
    const close = findMatching(code, open);
    const args = stripped.slice(open + 1, close < 0 ? undefined : close);
    const arr = BYTE_ARRAY_32PLUS.exec(args);
    const b58 = B58_LITERAL.exec(args);
    if (arr && isKeyArray(arr[0])) {
      const at = open + 1 + arr.index;
      emitKey(m.index, `${m[1]} is called with an inline byte array.`, [at, at + arr[0].length]);
    } else if (b58) {
      const at = open + 1 + b58.index + 1;
      emitKey(m.index, `${m[1]} is called with an inline base58 secret.`, [at, at + b58[2].length]);
    }
  }
  for (const m of stripped.matchAll(BYTE_ARRAY_64)) {
    if (isKeyArray(m[0])) emitKey(m.index, 'A 64-byte array literal looks like a Solana secret key.', [m.index, m.index + m[0].length]);
  }
  for (const m of stripped.matchAll(/\b(?:bs58|base58)\.decode\s*\(\s*(['"`])([1-9A-HJ-NP-Za-km-z]{80,90})\1/g)) {
    const at = m.index + m[0].lastIndexOf(m[2]);
    emitKey(m.index, 'A base58 secret key is decoded from a string literal.', [at, at + m[2].length]);
  }

  if (testFile) return findings;

  // CLI002
  for (const m of code.matchAll(/\bskipPreflight\s*:\s*(?:true|!0)\b/g)) {
    emit(R.CLI002, m.index, 'Transactions are sent with skipPreflight: true.');
  }

  // CLI003: non-TLS remote RPC endpoints.
  for (const m of stripped.matchAll(/(['"`])((?:http|ws):\/\/([^/'"`\s:]+)[^'"`\s]*)\1/gi)) {
    const host = m[3];
    if (LOCAL_HOST.test(host)) continue; // localhost, private ranges, *.local, single-label (docker) hosts
    const lineText = idx.lineText(idx.lineOf(m.index));
    if (RPC_CONTEXT.test(lineText) || RPC_HOST.test(host)) {
      emit(R.CLI003, m.index, `RPC endpoint ${m[2]} is not encrypted; use ${m[2].startsWith('ws') ? 'wss' : 'https'}://.`);
    }
  }

  // CLI004: request input -> transaction builder, with a sign/send call in the same function.
  const ranges = functionRanges(code);
  const scopes = new Map();
  for (const m of code.matchAll(BUILDERS)) {
    const [start, end] = enclosing(ranges, m.index, code.length);
    const key = `${start}:${end}`;
    if (!scopes.has(key)) {
      const body = code.slice(start, end + 1);
      scopes.set(key, { body, tainted: taintedNames(body), hasSink: SINKS.test(body) });
    }
    const scope = scopes.get(key);
    if (!scope.hasSink) continue;
    const open = m.index + m[0].length - 1;
    const close = findMatching(code, open);
    const args = code.slice(open + 1, close < 0 ? undefined : close);
    const via = SOURCE.test(args) ? 'request input' : [...scope.tainted].find((t) => mentions(args, t));
    if (via) {
      const name = m[0].replace(/\s*\($/, '').replace(/\s+/g, ' ');
      emit(R.CLI004, m.index, `${name}(...) uses ${via === 'request input' ? 'request input' : `\`${via}\` from the request`} without validation, and this function signs or sends the transaction.`);
    }
  }

  return findings;
}
