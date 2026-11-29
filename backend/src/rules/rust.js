/**
 * Smart-contract rules for Solana programs in Rust (Anchor and native).
 * All rules run on the shared model from rust-parse.js.
 */
import { defineRule, makeFinding } from '../finding.js';
import { snippet, redactSpan } from '../util.js';
import { parseRust, findMatching, splitTopLevel } from './rust-parse.js';
import { astSignerCheck, astOwnerCheck, astCpiCheck, astHandlerCheck } from './rust-native-ast.js';

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

const VALUE_WORD = /^(amount|balance|lamports|fee|supply|reward|share|debt|collateral)s?$/i;
const PRIV_NAME = /(^|_)(authority|admin|owner|operator|manager|governor)(_|$)/i;
const SIGNER_NAME = /(^|_)(authority|admin|owner|operator|manager|governor|signer)(_|$)/i;
const UNCHECKED = new Set(['AccountInfo', 'UncheckedAccount']);
const STATE_TYPES = new Set(['Account', 'AccountLoader', 'InterfaceAccount']);
// Accounts owned by other programs (token, Metaplex) whose authority those programs enforce.
const EXTERNAL_STATE = new Set(['TokenAccount', 'Mint', 'Metadata', 'MetadataAccount', 'MasterEditionAccount', 'TokenRecord', 'EditionMarker']);
const NON_BINDING = new Set([
  'mut', 'init', 'init_if_needed', 'zero', 'bump', 'space', 'payer', 'close',
  'realloc', 'realloc::payer', 'realloc::zero', 'signer',
]);

/** True when a dotted/underscored identifier has a segment like "amount" or "lamports". */
export function hasValueWord(token) {
  return token.replace(/\([^()]*\)/g, '').split(/[._[\]*&()\s]+/).some((seg) => VALUE_WORD.test(seg));
}

const isUnchecked = (f) => UNCHECKED.has(f.type.base);
const lastPathSegment = (t) => String(t ?? '').split('::').pop();
const has = (f, key) => f.constraints.some((c) => c.key === key);
const valueOf = (f, key) => f.constraints.find((c) => c.key === key)?.value ?? null;
const mentions = (text, name) => new RegExp(`\\b${name}\\b`).test(text);
const allValues = (f) => f.constraints.map((c) => c.value ?? '').join(' ');
const bindingText = (f) => f.constraints.filter((c) => !NON_BINDING.has(c.key)).map((c) => c.value ?? '').join(' ');
const constraintValues = (f) => f.constraints.filter((c) => c.key === 'constraint').map((c) => c.value ?? '').join(' ');

function requireStatements(code) {
  const out = [];
  for (const m of code.matchAll(/\brequire(?:_keys_eq|_keys_neq|_eq|_neq|_gt|_gte)?!\s*\(/g)) {
    const open = m.index + m[0].length - 1;
    const close = findMatching(code, open);
    if (close > 0) out.push(code.slice(open + 1, close));
  }
  return out;
}

/**
 * Does the handler check `<field>.<member>` itself (e.g. `if !ctx.accounts.authority.is_signer`,
 * `if ctx.accounts.token_program.key != &spl_token::ID`)? Uses syn facts when available,
 * otherwise a comparison-shaped regex over the comment-free code.
 */
function handlerChecks(m, name, member) {
  if (!m) return false;
  if (m.facts) return astHandlerCheck(m, name, member);
  const ref = `\\b${name}\\s*\\.\\s*${member}\\b(?:\\s*\\(\\s*\\))?`;
  if (member === 'is_signer') return new RegExp(ref).test(m.code);
  return new RegExp(`${ref}\\s*[!=]=|[!=]=[^;{}]*${ref}|require\\w*!\\s*\\([^;]*${ref}|assert\\w*!\\s*\\([^;]*${ref}`).test(m.code);
}

/** Fields flagged by SOL001 / SOL004, so SOL006 doesn't report them twice. */
const isSol001 = (f, m) =>
  isUnchecked(f) && SIGNER_NAME.test(f.name) && !/^new_/.test(f.name) &&
  !has(f, 'signer') && !/is_signer/.test(constraintValues(f)) && !handlerChecks(m, f.name, 'is_signer');
const isSol004 = (f, m) =>
  isUnchecked(f) && /(^|_)program$/.test(f.name) && !has(f, 'address') &&
  !/\.key\b(?:\(\))?\s*==|==\s*[&*]?\s*[\w:.]*\.key\b|==\s*[&*]?\s*[\w:]*::(ID|id\(\))/.test(constraintValues(f)) && !handlerChecks(m, f.name, 'key');

/** Iterate over lines of `code`, yielding [lineText, lineStartOffset]. */
function* codeLines(m) {
  for (let l = 1; l <= m.lines.lineCount; l++) {
    const start = m.lines.lineStart(l);
    const end = l < m.lines.lineCount ? m.lines.lineStart(l + 1) - 1 : m.code.length;
    yield [m.code.slice(start, end), start];
  }
}

const SAFE_MATH = /\b(checked|saturating|wrapping|overflowing)_\w+\s*\(/;
const RUST_KEYWORDS = new Set(['return', 'let', 'as', 'mut', 'in', 'if', 'match', 'else', 'move', 'ref', 'const', 'static', 'where', 'dyn', 'impl']);

// ---------------------------------------------------------------------------
// Rule definitions
// ---------------------------------------------------------------------------

/**
 * @typedef {Object} RuleImpl
 * @property {import('../finding.js').Rule & {falsePositives: string, falseNegatives: string}} meta
 * @property {(m: ReturnType<typeof parseRust>, emit: (offset: number, message: string) => void) => void} check
 * @property {boolean} [includeTests]  also run inside #[cfg(test)] and tests/ files
 * @property {boolean} [anyRust]       run on non-program Rust files too
 */

/** @type {RuleImpl[]} */
const IMPLS = [
  {
    meta: {
      id: 'SOL001', severity: 'high', category: 'access-control',
      title: 'Missing signer check (Anchor)',
      description: 'An authority-like account is an unchecked AccountInfo/UncheckedAccount with no `signer` constraint, so anyone can pass the expected pubkey without holding its private key.',
      fix: 'Type the field as `Signer<\'info>`, or add `#[account(signer)]`.',
      falsePositives: 'Fields named like authorities that are only passed through as data (e.g. a recipient called `owner`). Skipped: names starting with `new_`; PDAs (`seeds`) and `address`-pinned accounts, which cannot or need not sign; fields used as another account\'s `token::`/`mint::`/`associated_token::` authority (the token program enforces signatures); and accounts whose `is_signer` is checked in the handler.',
      falseNegatives: 'Authorities with unusual names (e.g. `boss`, `key1`).',
    },
    check(m, emit) {
      for (const s of m.structs) {
        // Fields named as another account's token/mint authority are values the token program checks.
        const tokenAuthorities = new Set(s.fields.flatMap((o) => o.constraints
          .filter((c) => /^(token|mint|associated_token)::(authority|freeze_authority)$/.test(c.key))
          .map((c) => (c.value ?? '').trim())));
        for (const f of s.fields) {
          if (!isSol001(f, m)) continue;
          if (has(f, 'seeds') || has(f, 'address') || tokenAuthorities.has(f.name)) continue;
          emit(f.offset, `\`${f.name}\` is ${f.type.base} without a signer check; anyone can supply this account without its signature.`);
        }
      }
    },
  },
  {
    meta: {
      id: 'SOL002', severity: 'high', category: 'access-control',
      title: 'Missing signer check (native)',
      description: 'The program reads accounts with `next_account_info` but never checks `is_signer` anywhere in the file.',
      fix: 'For every account that authorises an action, return `ProgramError::MissingRequiredSignature` unless `account.is_signer` is true.',
      falsePositives: 'Instructions that genuinely need no signature (permissionless cranks); files where the signer check lives in another module.',
      falseNegatives: 'Any `is_signer` reference in the file silences the rule, even if it checks the wrong account.',
    },
    check(m, emit) {
      if (m.facts) return astSignerCheck(m, emit); // account-aware (syn)
      if (m.isAnchor) return;
      const first = /\bnext_account_info\s*\(/.exec(m.code);
      if (first && !/\.is_signer\b/.test(m.code)) {
        emit(first.index, 'Accounts are read with next_account_info, but `is_signer` is never checked in this file.');
      }
    },
  },
  {
    meta: {
      id: 'SOL003', severity: 'high', category: 'account-validation',
      title: 'Missing owner check',
      description: 'Account data is deserialized, but no `.owner` comparison appears in the file. An attacker can create a look-alike account owned by another program with forged data.',
      fix: 'Before deserializing, check `account.owner == program_id` (or the expected owner program). In Anchor, use `Account<\'info, T>`, which checks the owner.',
      falsePositives: 'Owner checks done in a helper in another file; accounts whose owner is checked indirectly (e.g. by a successful CPI).',
      falseNegatives: 'Any owner comparison in the file silences the rule, even for a different account. Deserialization helpers with unusual names are missed.',
    },
    check(m, emit) {
      if (m.facts) return astOwnerCheck(m, emit); // account-aware (syn)
      const OWNER_CHECK = /\.owner\s*[!=]=|[!=]=\s*[&*]*\s*[\w.]*\.owner\b|require_keys_eq!\s*\([^;]*\.owner\b|\bowned_by\b|check_program_account|\bassert_owner\w*\s*\(/;
      if (OWNER_CHECK.test(m.code)) return;
      const DESER = /\b(try_from_slice|unpack|unpack_unchecked|unpack_from_slice|deserialize|try_deserialize|try_deserialize_unchecked|from_bytes|try_from_bytes)\s*\(/g;
      for (const d of m.code.matchAll(DESER)) {
        const stmtStart = Math.max(m.code.lastIndexOf(';', d.index), m.code.lastIndexOf('{', d.index)) + 1;
        let stmtEnd = m.code.indexOf(';', d.index);
        if (stmtEnd < 0) stmtEnd = m.code.length;
        const stmt = m.code.slice(stmtStart, stmtEnd);
        if (/\bdata\b|try_borrow_data|try_borrow_mut_data|borrow_data/.test(stmt)) {
          emit(d.index, `Account data is deserialized with \`${d[1]}\`, but the account owner is never checked.`);
          return;
        }
      }
    },
  },
  {
    meta: {
      id: 'SOL004', severity: 'high', category: 'cpi',
      title: 'Arbitrary CPI target (Anchor)',
      description: 'A `*_program` account is an unchecked AccountInfo with no `address =` constraint, so the caller can substitute a malicious program for the CPI.',
      fix: 'Use `Program<\'info, T>` (e.g. `Program<\'info, Token>`), or add `#[account(address = <program>::ID)]`.',
      falsePositives: 'Programs that intentionally CPI into a caller-chosen program (plugins, routers) and validate it elsewhere.',
      falseNegatives: 'Program accounts not named `*_program`; checks in the handler body.',
    },
    check(m, emit) {
      for (const s of m.structs) {
        for (const f of s.fields) {
          if (isSol004(f, m)) emit(f.offset, `\`${f.name}\` is an unchecked ${f.type.base}; any program can be passed as the CPI target.`);
        }
      }
    },
  },
  {
    meta: {
      id: 'SOL005', severity: 'high', category: 'cpi',
      title: 'Arbitrary CPI target (native)',
      description: 'An instruction for `invoke`/`invoke_signed` takes its program id from an account passed in by the caller, and no program-id comparison appears in the file.',
      fix: 'Compare the program account\'s key against the expected program id (e.g. `if *token_program.key != spl_token::id() { return Err(ProgramError::IncorrectProgramId) }`), or build the instruction with a hard-coded id.',
      falsePositives: 'Deliberately generic CPI (routers) whose target is validated in another file.',
      falseNegatives: 'Any key comparison in the file silences the rule, even an unrelated one. Program ids taken from accounts through intermediate variables are missed.',
    },
    check(m, emit) {
      if (m.facts) return astCpiCheck(m, emit); // account-aware (syn)
      const invoke = /\binvoke(?:_signed)?(?:_unchecked)?\s*\(/.exec(m.code);
      if (!invoke) return;
      // Builders whose first argument is the program id (SPL token); system builders hardcode it.
      const FROM_ACCOUNT = /program_id\s*:\s*\*?\s*[\w.]+\.key\b|\bspl_token(?:_2022)?::instruction::\w+\s*\(\s*&?\*?\s*[\w.]+\.key\b|Instruction::new_with_\w+\s*\(\s*\*?\s*[\w.]+\.key\b/;
      const KEY_COMPARE = /\.key(?:\(\))?\s*[!=]=|[!=]=\s*[&*]*\s*[\w.:]*\.key\b|\bcheck_id\s*\(|require_keys_eq!\s*\(/;
      if (FROM_ACCOUNT.test(m.code) && !KEY_COMPARE.test(m.code)) {
        emit(invoke.index, 'CPI target program id comes from an account supplied by the caller and is never checked.');
      }
    },
  },
  {
    meta: {
      id: 'SOL006', severity: 'medium', category: 'account-validation',
      title: 'Unchecked account without constraints',
      description: 'An AccountInfo/UncheckedAccount has no address, owner, seeds, constraint or has_one check, and no other account is bound to it. Any account can be passed.',
      fix: 'Use a typed account (`Account<\'info, T>`, `Program`, `Sysvar`), or add `address =`, `owner =`, `seeds`/`bump`, or a `constraint`.',
      falsePositives: 'Accounts that really can be anything (e.g. a lamport recipient that is validated in the handler).',
      falseNegatives: 'Weak constraints (e.g. `constraint = true`) count as constraints.',
    },
    check(m, emit) {
      for (const s of m.structs) {
        for (const f of s.fields) {
          if (!isUnchecked(f) || isSol001(f, m) || isSol004(f, m)) continue;
          if (['address', 'owner', 'seeds', 'constraint', 'has_one', 'signer'].some((k) => has(f, k))) continue;
          if (['key', 'owner', 'is_signer'].some((k) => handlerChecks(m, f.name, k))) continue; // validated in the handler
          const boundElsewhere = s.fields.some((o) => o !== f && mentions(bindingText(o), f.name));
          if (!boundElsewhere) emit(f.offset, `\`${f.name}\` is an unchecked ${f.type.base} with no constraint; any account can be passed.`);
        }
      }
    },
  },
  {
    meta: {
      id: 'SOL007', severity: 'medium', category: 'account-validation',
      title: 'Unchecked account missing `/// CHECK:` doc',
      description: 'Anchor requires every AccountInfo/UncheckedAccount to carry a `/// CHECK:` doc comment explaining why it is safe. Missing ones usually mean the account was never reviewed.',
      fix: 'Add a `/// CHECK: <why this is safe>` doc comment, and make sure the reason is true.',
      falsePositives: 'Projects that disable Anchor safety checks intentionally.',
      falseNegatives: 'A `/// CHECK:` comment with a wrong justification passes.',
    },
    check(m, emit) {
      for (const s of m.structs) {
        for (const f of s.fields) {
          if (isUnchecked(f) && !f.docs.some((d) => /^CHECK\b/.test(d))) {
            emit(f.offset, `\`${f.name}\` is an unchecked ${f.type.base} without a \`/// CHECK:\` explanation.`);
          }
        }
      }
    },
  },
  {
    meta: {
      id: 'SOL008', severity: 'medium', category: 'initialization',
      title: 'Reinitialization risk (`init_if_needed`)',
      description: '`init_if_needed` runs the instruction on accounts that already exist. If the handler sets state unconditionally, an attacker can reset it.',
      fix: 'Use `init` and a separate instruction for updates, or check an `is_initialized` flag before writing initial state.',
      falsePositives: 'Handlers that already guard on initialization state. Associated token accounts (`associated_token::`) are skipped.',
      falseNegatives: 'Manual reinitialization in native programs is not covered.',
    },
    check(m, emit) {
      for (const s of m.structs) {
        for (const f of s.fields) {
          if (has(f, 'init_if_needed') && !f.constraints.some((c) => c.key.startsWith('associated_token::'))) {
            emit(f.offset, `\`${f.name}\` uses init_if_needed; make sure the handler can't reset existing state.`);
          }
        }
      }
    },
  },
  {
    meta: {
      id: 'SOL009', severity: 'medium', category: 'account-validation',
      title: 'Duplicate mutable accounts',
      description: 'Two mutable accounts of the same type have no `a.key() != b.key()` constraint. Passing the same account twice can let the last write overwrite the first (e.g. minting balance on a self-transfer).',
      fix: 'Add `constraint = a.key() != b.key()` to one of the accounts.',
      falsePositives: 'PDAs whose seeds already make them distinct; instructions where aliasing is harmless.',
      falseNegatives: 'Only Account/AccountLoader/InterfaceAccount pairs are compared; aliasing with an unchecked account is missed.',
    },
    check(m, emit) {
      for (const s of m.structs) {
        const cands = s.fields.filter((f) =>
          has(f, 'mut') && !has(f, 'init') && !has(f, 'init_if_needed') && STATE_TYPES.has(f.type.base) && f.type.args.length);
        for (let i = 0; i < cands.length; i++) {
          for (let j = i + 1; j < cands.length; j++) {
            const a = cands[i];
            const b = cands[j];
            if (a.type.args.at(-1) !== b.type.args.at(-1)) continue;
            const guard = (x, other) => /!=/.test(constraintValues(x)) && mentions(constraintValues(x), other.name);
            if (!guard(a, b) && !guard(b, a)) {
              emit(b.offset, `\`${a.name}\` and \`${b.name}\` are both mutable ${a.type.args.at(-1)} accounts and may be the same account.`);
            }
          }
        }
      }
    },
  },
  {
    meta: {
      id: 'SOL010', severity: 'medium', category: 'arithmetic',
      title: 'Unchecked arithmetic on value amounts',
      description: 'Plain `+`, `-` or `*` on amounts, balances, lamports or fees. In release builds without `overflow-checks = true`, overflow wraps silently.',
      fix: 'Use `checked_add`/`checked_sub`/`checked_mul` and return an error on `None`, and enable `overflow-checks = true` in `[profile.release]` (see PKG009).',
      falsePositives: 'Values that are bounded by construction; projects with overflow-checks enabled (overflow then panics instead of wrapping).',
      falseNegatives: 'Variables without a value-like name (e.g. `x + y`); lines that mix checked and unchecked math are skipped entirely.',
    },
    check(m, emit) {
      const TOKEN = String.raw`[A-Za-z_*][\w.\[\]]*(?:\([^()]*\))?`;
      const COMPOUND = new RegExp(String.raw`(${TOKEN})\s*(\+=|-=|\*=)\s*(${TOKEN}|\d+)?`, 'g');
      const BINARY = new RegExp(String.raw`([A-Za-z_][\w.\[\]]*(?:\([^()]*\))?)\s*([+\-*])(?![=>])\s*([A-Za-z_][\w.\[\]]*(?:\([^()]*\))?|\d[\w.]*)`, 'g');
      for (const [text, start] of codeLines(m)) {
        if (SAFE_MATH.test(text) || /^\s*(pub\s+)?(const|static)\b/.test(text)) continue;
        let hit = null;
        for (const x of text.matchAll(COMPOUND)) {
          if (hasValueWord(x[1]) || (x[3] && hasValueWord(x[3]))) { hit = x; break; }
        }
        if (!hit) {
          for (const x of text.matchAll(BINARY)) {
            if (RUST_KEYWORDS.has(x[1])) continue;
            if (hasValueWord(x[1]) || hasValueWord(x[3])) { hit = x; break; }
          }
        }
        if (hit && !m.inAttr(start + hit.index)) {
          emit(start + hit.index, `Unchecked \`${hit[2]}\` on a value amount can overflow or underflow.`);
        }
      }
    },
  },
  {
    meta: {
      id: 'SOL011', severity: 'critical', category: 'sysvar',
      title: 'Unchecked instructions sysvar (`load_instruction_at`)',
      description: '`load_instruction_at` / `load_current_index` read raw data without verifying it is the real Instructions sysvar. This is the pattern behind the 2022 Wormhole exploit: a fake sysvar account forged signature verification.',
      fix: 'Use `load_instruction_at_checked` / `load_current_index_checked`, and pin the account with `address = sysvar::instructions::ID`.',
      falsePositives: 'None expected; the unchecked functions are deprecated.',
      falseNegatives: 'Custom code that parses the sysvar bytes by hand.',
    },
    check(m, emit) {
      for (const x of m.code.matchAll(/\b(load_instruction_at|load_current_index)\s*\(/g)) {
        emit(x.index, `\`${x[1]}\` does not verify the sysvar account; use \`${x[1]}_checked\`.`);
      }
    },
  },
  {
    meta: {
      id: 'SOL012', severity: 'high', category: 'account-lifecycle',
      title: 'Insecure account closing',
      description: 'An account\'s lamports are set to 0, but its data is not wiped and it is not reassigned. Within the same transaction the account can be "revived" by refunding rent, keeping its old state.',
      fix: 'In Anchor use the `close = <destination>` constraint. Natively, zero the data (`data.fill(0)`), then `assign` to the system program and `resize(0)`.',
      falsePositives: 'Data wiped in a helper called from the same function.',
      falseNegatives: 'Closing patterns that move lamports without assigning 0 (e.g. via `sub_lamports`).',
    },
    check(m, emit) {
      const ZERO = /lamports[\w.()]*\s*=\s*0\s*;|set_lamports\s*\(\s*0\s*\)/g;
      const WIPE = /\.fill\s*\(\s*0\s*\)|sol_memset|\.realloc\s*\(\s*0|\.resize\s*\(\s*0|\.assign\s*\(|CLOSED_ACCOUNT_DISCRIMINATOR|\.close\s*\(/;
      for (const x of m.code.matchAll(ZERO)) {
        if (!WIPE.test(m.bodyOf(m.enclosingFn(x.index)))) {
          emit(x.index, 'Lamports are drained to 0, but the account data is not wiped and the owner is not reset.');
        }
      }
    },
  },
  {
    meta: {
      id: 'SOL013', severity: 'medium', category: 'pda',
      title: 'Non-canonical PDA bump',
      description: 'A PDA is derived with a bump supplied by the caller. Several bumps can produce valid addresses, so users can create multiple "unique" PDAs for the same seeds.',
      fix: 'Derive with `find_program_address`, or store the canonical bump at init and reuse it. In Anchor, use `bump` alone or `bump = account.bump`.',
      falsePositives: 'Caller-supplied bumps that are later compared to a stored canonical bump.',
      falseNegatives: 'Bumps that reach `create_program_address` through struct fields or helper functions.',
    },
    check(m, emit) {
      for (const s of m.structs) {
        for (const f of s.fields) {
          const v = valueOf(f, 'bump');
          const id = v && /^\s*(\w+)\s*$/.exec(v);
          if (id && s.instructionArgs.includes(id[1])) {
            emit(f.offset, `\`${f.name}\` uses bump \`${id[1]}\` from instruction data instead of the canonical bump.`);
          }
        }
      }
      for (const x of m.code.matchAll(/\bcreate_program_address\s*\(/g)) {
        const open = x.index + x[0].length - 1;
        const close = findMatching(m.code, open);
        const args = m.code.slice(open + 1, close < 0 ? undefined : close);
        const fn = m.enclosingFn(x.index);
        const body = m.bodyOf(fn);
        if (/\bfind_program_address\b/.test(body)) continue;
        const tainted = new Set((fn?.params ?? [])
          .filter((p) => /\bu8\b|\[u8\]|Vec<u8>/.test(p.type) && p.name !== 'program_id')
          .map((p) => p.name));
        for (let pass = 0; pass < 2; pass++) {
          for (const l of body.matchAll(/\blet\s+(?:mut\s+)?(\w+)\s*(?::[^=;]+)?=\s*([^;]*)/g)) {
            if ([...tainted].some((t) => mentions(l[2], t))) tainted.add(l[1]);
          }
        }
        const used = [...tainted].find((t) => mentions(args, t));
        if (used) emit(x.index, `create_program_address uses \`${used}\`, which comes from instruction input; the bump may not be canonical.`);
      }
    },
  },
  {
    meta: {
      id: 'SOL014', severity: 'medium', category: 'account-validation',
      title: 'Unvalidated `remaining_accounts`',
      description: '`ctx.remaining_accounts` bypasses Anchor\'s account validation. Using them without checking owner, key or type lets callers inject arbitrary accounts.',
      fix: 'Validate each account: deserialize with `Account::<T>::try_from` (checks owner and discriminator), or compare `key()`/`owner` against expected values.',
      falsePositives: 'Validation done in a helper function that receives the accounts.',
      falseNegatives: 'Any owner/key check in the same function silences the rule, even for a different account.',
    },
    check(m, emit) {
      const VALIDATE = /\.owner\b|\.key\(\)\s*[!=]=|\.key\s*[!=]=|[!=]=\s*[&*]*[\w.]*\.key\b|::try_from\s*\(|try_deserialize|require_keys_eq!|\.is_signer/;
      const seen = new Set();
      for (const x of m.code.matchAll(/\bremaining_accounts\b/g)) {
        const fn = m.enclosingFn(x.index);
        if (seen.has(fn)) continue;
        seen.add(fn);
        if (!VALIDATE.test(m.bodyOf(fn))) emit(x.index, 'remaining_accounts are used without owner, key or type validation.');
      }
    },
  },
  {
    meta: {
      id: 'SOL015', severity: 'critical', category: 'secrets',
      title: 'Hardcoded secret key',
      description: 'A 64-byte array literal or a base58 keypair string appears in the source. Anyone with access to the code can take over the account.',
      fix: 'Remove the key, rotate it immediately (treat it as compromised), and load keys at runtime from a file or secret manager.',
      falsePositives: 'Public test vectors or 64-byte constants that are not keys (e.g. a hardcoded signature). Runs on test code too.',
      falseNegatives: 'Keys split across variables, encoded in hex, or loaded from embedded files (`include_bytes!`).',
    },
    includeTests: true,
    anyRust: true,
    check(m, emit) {
      const ARRAY = /\[\s*(?:\d{1,3}\s*(?:u8)?\s*,\s*){63}\d{1,3}\s*(?:u8)?\s*,?\s*\]/g;
      for (const x of m.stripped.matchAll(ARRAY)) {
        const nums = x[0].match(/\d+(?=\s*(?:u8)?\s*[,\]])/g).map(Number);
        if (nums.length === 64 && nums.every((n) => n <= 255) && new Set(nums).size > 1) {
          emit(x.index, 'A 64-byte array literal looks like an ed25519 keypair (secret key).', { redact: [x.index, x.index + x[0].length] });
        }
      }
      const B58 = /(?:from_base58_string\s*\(\s*|(?:secret|private|keypair)\w*\s*(?::[^=;]+)?=\s*)"([1-9A-HJ-NP-Za-km-z]{80,90})"/gi;
      for (const x of m.stripped.matchAll(B58)) {
        const start = x.index + x[0].lastIndexOf(x[1]);
        emit(x.index, 'A base58 string literal looks like a secret key.', { redact: [start, start + x[1].length] });
      }
    },
  },
  {
    meta: {
      id: 'SOL016', severity: 'low', category: 'arithmetic',
      title: 'Lossy `as` cast on a value',
      description: '`as` casts silently truncate (e.g. u128 to u64) or change sign. On amounts this can turn a huge value into a small one.',
      fix: 'Use `u64::try_from(x).map_err(...)?` (or `.try_into()`) so out-of-range values return an error.',
      falsePositives: 'Casts that are widening in practice (e.g. u32 to u64); the source type is not known. Casts to u128/i128 are skipped.',
      falseNegatives: 'Casts on variables without value-like names.',
    },
    check(m, emit) {
      const TARGET = String.raw`\s+as\s+(u8|u16|u32|u64|i8|i16|i32|i64|usize|isize)\b`;
      const SIMPLE = new RegExp(String.raw`([A-Za-z_][\w.\[\]]*(?:\([^()]*\))?)` + TARGET, 'g');
      const PAREN = new RegExp(String.raw`\(([^()]*)\)` + TARGET, 'g');
      for (const [text, start] of codeLines(m)) {
        const hit = [...text.matchAll(SIMPLE), ...text.matchAll(PAREN)].find((x) => hasValueWord(x[1]));
        if (hit) emit(start + hit.index, `\`as ${hit[2]}\` may silently truncate or change the sign of a value amount.`);
      }
    },
  },
  {
    meta: {
      id: 'SOL017', severity: 'low', category: 'arithmetic',
      title: 'Division before multiplication',
      description: 'Integer division truncates. Dividing first (`a / b * c`) loses precision that multiplying first would keep, which can round fees or payouts to zero.',
      fix: 'Multiply first, usually in u128: `(a as u128).checked_mul(c)?.checked_div(b)?`.',
      falsePositives: 'Intentional rounding (e.g. `x / 100 * 100` to round down to a multiple).',
      falseNegatives: 'Division and multiplication split across statements or variables.',
    },
    check(m, emit) {
      const PATTERNS = [
        /[\w.)\]]\s*\/\s*[\w.]+(?:\([^()]*\))?\s*\*(?!=)\s*[\w(]/g,
        /\([^()]*\/[^()]*\)\s*\*\s*[\w(]/g,
        /checked_div\s*\([^;]*?checked_mul\s*\(/g,
      ];
      for (const [text, start] of codeLines(m)) {
        const hit = PATTERNS.map((re) => { re.lastIndex = 0; return re.exec(text); }).find(Boolean);
        if (hit && !m.inAttr(start + hit.index)) emit(start + hit.index, 'Division happens before multiplication, which truncates the intermediate result.');
      }
    },
  },
  {
    meta: {
      id: 'SOL018', severity: 'low', category: 'error-handling',
      title: '`unwrap`/`expect`/`panic!` in program code',
      description: 'Panics abort the transaction with an opaque error and make failures hard to diagnose. Reported once per file; `#[cfg(test)]` code is skipped.',
      fix: 'Return a program error instead: `?`, `.ok_or(ErrorCode::X)?`, or `require!`.',
      falsePositives: 'Calls that genuinely cannot fail (e.g. unwrapping a constant).',
      falseNegatives: 'Panics through indexing (`v[i]`) or arithmetic overflow are not counted.',
    },
    check(m, emit) {
      const hits = [...m.code.matchAll(/\.unwrap\s*\(\s*\)|\.expect\s*\(|\bpanic!\s*\(/g)]
        .filter((x) => !m.inTest(x.index));
      if (hits.length) {
        emit(hits[0].index, `${hits.length} unwrap/expect/panic! call(s) in program code; the first is here.`);
      }
    },
  },
  {
    meta: {
      id: 'SOL019', severity: 'high', category: 'access-control',
      title: 'Privileged signer not bound to mutable state',
      description: 'The instruction requires an authority-like signer (admin/authority/owner...) but a mutable program account has no `has_one`, `constraint` or `seeds` tying it to that signer. Any wallet can sign and modify the state.',
      fix: 'Add `has_one = <signer>` (or `constraint = state.authority == signer.key()`), or derive the account from the signer\'s key in `seeds`.',
      falsePositives: 'Mutable destination accounts that anyone may credit; authorization checks done in a helper. `require_keys_eq!`/`require!` in the file that mention both accounts are recognised.',
      falseNegatives: 'Signers with non-privileged names (`user`, `payer`) are not checked; token accounts and mints are skipped.',
    },
    check(m, emit) {
      const reqs = requireStatements(m.code);
      for (const s of m.structs) {
        const signers = s.fields.filter((f) =>
          (f.type.base === 'Signer' || (isUnchecked(f) && has(f, 'signer'))) && PRIV_NAME.test(f.name) && !/^new_/.test(f.name));
        if (!signers.length) continue;
        // A privileged signer that is bound to ANY account here (e.g. config has_one = admin)
        // has been verified; other accounts it then modifies are authorized through it.
        const verified = signers.some((p) =>
          s.fields.some((o) => o !== p && (mentions(bindingText(o), p.name) || mentions(allValues(p), o.name))) ||
          reqs.some((r) => mentions(r, p.name)));
        if (verified) continue;
        for (const st of s.fields) {
          if (!has(st, 'mut') || has(st, 'init') || has(st, 'init_if_needed')) continue;
          // InterfaceAccount only wraps token-interface types (mints, token accounts).
          if (!STATE_TYPES.has(st.type.base) || st.type.base === 'InterfaceAccount' || EXTERNAL_STATE.has(lastPathSegment(st.type.args.at(-1)))) continue;
          const bound = signers.some((p) =>
            mentions(bindingText(st), p.name) ||
            mentions(allValues(p), st.name) ||
            reqs.some((r) => new RegExp(`\\.${st.name}\\b`).test(r) && mentions(r, p.name)));
          if (!bound) {
            emit(st.offset, `\`${st.name}\` is mutable, but nothing ties it to signer \`${signers[0].name}\`; any signer can modify it.`);
          }
        }
      }
    },
  },
  {
    meta: {
      id: 'SOL020', severity: 'high', category: 'account-validation',
      title: 'Type cosplay: account data deserialized without a type check',
      description: 'Account data is deserialized into a Borsh struct that has no type discriminator, and the program defines other serializable types. An account of another type with a compatible layout (for example one whose `owner` field the attacker set) is accepted as this type, even when the account owner is checked.',
      fix: 'Use Anchor `Account<\'info, T>` (Anchor checks an 8-byte discriminator), or make the first field a type tag (an enum such as `AccountType`) and check it right after deserializing.',
      falsePositives: 'Programs where only one account type is ever stored but other Borsh structs exist (structs only ever read from instruction data are already ignored). A tag field that exists is assumed to be checked.',
      falseNegatives: 'Account types defined in other files (only the current file is seen), deserialization through generic helpers, and a tag field that exists but is never compared.',
    },
    check(m, emit) {
      const { structs, enums } = m.dataTypes;
      const borsh = structs.filter((s) => !s.anchorAccount);
      if (borsh.length < 2) return; // nothing to cosplay as
      const byName = new Map(borsh.map((s) => [s.name, s]));
      const TAG = /^(discriminator|discriminant|account_type|acct_type|account_kind|kind|tag|key|type_id)$/i;
      const dataLocals = new Set([...m.code.matchAll(/\blet\s+(?:mut\s+)?(\w+)\s*(?::[^=;]+)?=[^;]*\.(?:data\b|try_borrow_data\(|try_borrow_mut_data\()/g)].map((x) => x[1]));

      // Classify every deserialization site as account data or instruction data.
      const sites = [];
      for (const x of m.code.matchAll(/\b(\w+)\s*::\s*(try_from_slice|deserialize|try_deserialize_unchecked|unpack_unchecked)\s*\(/g)) {
        if (!byName.has(x[1])) continue;
        const open = x.index + x[0].length - 1;
        const close = findMatching(m.code, open);
        const args = m.code.slice(open + 1, close < 0 ? undefined : close);
        const fromAccount = /\.(?:data\b|try_borrow_data\(|try_borrow_mut_data\()|\bborrow_data\(/.test(args) ||
          [...dataLocals].some((l) => mentions(args, l));
        sites.push({ type: x[1], offset: x.index, fromAccount });
      }
      // Structs only ever read from instruction data are arguments, not account types.
      const instructionOnly = new Set(borsh.map((s) => s.name).filter((n) => {
        const own = sites.filter((s) => s.type === n);
        return own.length > 0 && own.every((s) => !s.fromAccount);
      }));

      for (const site of sites.filter((s) => s.fromAccount)) {
        const s = byName.get(site.type);
        const others = borsh.filter((o) => o !== s && !instructionOnly.has(o.name));
        if (!others.length) continue; // only one account type: nothing to confuse it with
        const firstType = (s.fields[0]?.type ?? '').split('::').pop();
        if (s.fields.some((f) => TAG.test(f.name)) || enums.has(firstType)) continue;
        emit(site.offset, `\`${s.name}\` is deserialized from account data without a type discriminator; an account of another type (${others.map((o) => o.name).slice(0, 3).join(', ')}) with a compatible layout would be accepted.`);
      }
    },
  },
  {
    meta: {
      id: 'SOL021', severity: 'medium', category: 'pda',
      title: 'PDA sharing: signer seeds derived only from the mint',
      description: 'A PDA signs CPIs with seeds made only of the mint (plus constants and the bump). Every pool or user of that mint shares the same signer, so an account created for one user (for example a pool the attacker sets up) can authorize transfers out of another user\'s vault.',
      fix: 'Include something unique to the pool or user in the signer seeds (for example the pool address, owner or withdraw destination), and derive the vault authority from the same seeds.',
      falsePositives: 'Programs that allow exactly one pool per mint and restrict creation, in which case a mint-only PDA is unique. Only functions that transfer, burn, approve or close tokens are checked, so per-mint PDAs that only sign account creation are not flagged.',
      falseNegatives: 'PDAs seeded only by constants (a single global authority) are not flagged. Seeds built in other functions are not traced.',
    },
    check(m, emit) {
      const SIGN = /\b(invoke_signed|invoke_signed_unchecked|with_signer|new_with_signer)\s*\(/;
      const classify = (part) => {
        const p = part.replace(/\s+/g, '');
        if (/^&?\[[^,\]]*bump[^,\]]*\]$/i.test(p) || /bump/i.test(p) && !/mint/i.test(p)) return 'bump';
        if (/^&?b?"\s*"(\.as_ref\(\))?$/.test(p) || /^&?(\w+::)*[A-Z][A-Z0-9_]*(\.as_ref\(\)|\.as_bytes\(\))?$/.test(p)) return 'literal';
        if (/(^|\.)\w*mint(\.key\(\))?(\.as_ref\(\)|\.to_bytes\(\)|\.as_bytes\(\))*$/.test(p.replace(/^&/, ''))) return 'mint';
        return 'other';
      };
      // The risk is a shared signer over funds; PDAs that only sign account creation
      // (e.g. the per-mint transfer-hook metas account) are fine.
      const MOVES_FUNDS = /\b(?:token(?:_interface)?|spl_token(?:_2022)?(?:::instruction)?)::(?:transfer|transfer_checked|burn|burn_checked|close_account|approve|approve_checked)\b|\bsystem_program::transfer\b/;
      for (const fn of m.functions) {
        const body = m.bodyOf(fn);
        if (!SIGN.test(body) || !MOVES_FUNDS.test(body)) continue;
        for (const x of body.matchAll(/&\s*\[/g)) {
          const open = fn.bodyStart + x.index + x[0].length - 1;
          const close = findMatching(m.code, open);
          if (close < 0) continue;
          const parts = splitTopLevel(m.code.slice(open + 1, close)).map((p) => p.text);
          if (!parts.length || parts.some((p) => /^&?\s*\[\s*&?\s*\[/.test(p))) continue; // not a leaf seed list
          const kinds = parts.map(classify);
          if (kinds.includes('mint') && kinds.includes('bump') && !kinds.includes('other')) {
            emit(open, 'Signer seeds contain only the mint (plus constants and the bump), so every pool or user of this mint shares one signing PDA.');
          }
        }
      }
    },
  },
  {
    meta: {
      id: 'SOL022', severity: 'high', category: 'initialization',
      title: 'Manual initialization without an initialized check',
      description: 'An `init*` instruction deserializes an account\'s data, overwrites it and writes it back without checking whether the account is already initialized. Calling it again on an existing account resets its state, for example to make the attacker its authority.',
      fix: 'Check an `is_initialized` flag (or discriminator) and return `AccountAlreadyInitialized` before writing, or let Anchor create the account with `#[account(init, ...)]`.',
      falsePositives: 'Instructions where the account is created in the same transaction by a CPI to the system program (so it cannot already hold state), or where the check is done in a helper.',
      falseNegatives: 'Initializers not named `init*`/`initialize*`, and writes through helpers.',
    },
    check(m, emit) {
      const FLAG = '(is_initiali[sz]ed|initiali[sz]ed|is_init\\w*|discriminat\\w*|state|status|version)';
      for (const fn of m.functions) {
        if (!/^(process_)?init(iali[sz]e)?(_|$)/i.test(fn.name)) continue;
        const body = m.bodyOf(fn);
        const DESER = /\blet\s+(?:mut\s+)?(\w+)\s*(?::[^=;]+)?=\s*(\w+)\s*::\s*(try_from_slice|deserialize|unpack_unchecked)\s*\(([^;]*)/g;
        for (const d of body.matchAll(DESER)) {
          const local = d[1];
          if (!/\.(?:data\b|try_borrow_data\(|try_borrow_mut_data\()|\bborrow_data\(/.test(d[4])) continue;
          const written = new RegExp(`\\b${local}\\s*\\.\\s*(serialize|pack_into_slice)\\s*\\(|\\b\\w+\\s*::\\s*pack\\s*\\(\\s*${local}\\b`).test(body);
          if (!written) continue;
          const guarded = new RegExp(`\\b(if|require\\w*!|assert\\w*!|match)\\b[^{;]*\\b${local}\\s*\\.\\s*${FLAG}\\b`).test(body) || /\bAccountAlreadyInitialized\b/.test(body);
          if (guarded) continue;
          emit(fn.bodyStart + d.index, `\`${fn.name}\` deserializes \`${local}\` from account data and writes it back without checking whether it is already initialized; calling it again re-initializes the account.`);
        }
      }
    },
  },
];

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/** Rule metadata (with falsePositives/falseNegatives docs). */
export const rules = Object.freeze(IMPLS.map((r) => defineRule(r.meta)));
const RULE_BY_ID = new Map(rules.map((r) => [r.id, r]));

const TEST_PATH = /(^|\/)(tests?|benches)\/|(^|\/)tests?\.rs$|_tests?\.rs$/;

/**
 * Run every Rust rule on one file.
 * @param {string} file   path relative to scan root
 * @param {string} source file contents
 * @returns {import('../finding.js').Finding[]}
 */
export function scanRust(file, source, ctx = {}) {
  const m = parseRust(source, ctx.ast?.get(file) ?? null);
  if (ctx.engineStats) ctx.engineStats[m.engine]++;
  const testFile = TEST_PATH.test(file);
  const findings = [];
  const seen = new Set();

  for (const impl of IMPLS) {
    if (!impl.anyRust && !m.isProgram) continue;
    if (!impl.includeTests && testFile) continue;
    const rule = RULE_BY_ID.get(impl.meta.id);
    impl.check(m, (offset, message, opts = {}) => {
      if (!impl.includeTests && m.inTest(offset)) return;
      const line = m.lines.lineOf(offset);
      const key = `${rule.id}:${line}`;
      if (seen.has(key)) return;
      seen.add(key);
      const shown = opts.redact ? redactSpan(source, ...opts.redact) : source;
      findings.push(makeFinding(rule, { file, line, message, snippet: snippet(shown, line) }));
    });
  }
  return findings;
}
