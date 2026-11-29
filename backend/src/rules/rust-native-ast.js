/**
 * Account-aware versions of the native-program rules (SOL002, SOL003, SOL005)
 * that run on syn facts from warden-ast. Each tracks WHICH account a check
 * applies to, so a check on account A no longer silences a finding on B, and
 * checks inside comments, strings or on unrelated values never count.
 */
import { rootIdent } from './rust-ast.js';

const offsetOfLine = (m, line) => Math.max(0, m.lines.lineStart(line));
const has = (text, needle) => typeof text === 'string' && text.includes(needle);
const lastSegment = (p) => (p ?? '').split('::').pop();
const plainName = (pat) => {
  const n = (pat ?? '').replace(/^mut /, '');
  return /^[A-Za-z_]\w*$/.test(n) ? n : null;
};

/** Full account path an expression refers to: "*ctx.accounts.prog.key" -> "ctx.accounts.prog". */
export function accountPath(expr, member = 'key') {
  const m = new RegExp(`^[&*(\\s]*(?:mut\\s+)?((?:[A-Za-z_]\\w*\\.)*[A-Za-z_]\\w*)\\.${member}\\b`).exec(expr ?? '');
  return m ? m[1] : null;
}

/**
 * Does the handler code check `<account>.<member>` for an Anchor field name?
 * Matches `ctx.accounts.<name>.<member>` or `<name>.<member>` in a comparison
 * or macro (require!, assert_eq!...), or any `.is_signer` access on it.
 */
export function astHandlerCheck(m, name, member) {
  const f = m.facts;
  const re = new RegExp(`(^|[^\\w])${name}\\.${member}\\b`);
  if (member === 'is_signer') return f.fields.some((x) => x.member === 'is_signer' && new RegExp(`(^|\\.)${name}$`).test(x.base));
  // Only checking macros count; msg!("{}", x.key()) merely logs the value.
  return f.compares.some((c) => re.test(c.left) || re.test(c.right)) ||
    f.macros.some((x) => CHECK_MACRO.test(x.path) && re.test(x.tokens ?? ''));
}

const CHECK_MACRO = /(^|::)(require\w*|assert\w*|check\w*)$/;

/** Is `needle` (e.g. "vault.owner") used in a comparison, a macro, or a check/assert call? */
function checkedSomewhere(m, needle) {
  const f = m.facts;
  return f.compares.some((c) => has(c.left, needle) || has(c.right, needle)) ||
    f.macros.some((x) => has(x.tokens, needle)) ||
    f.calls.some((c) => /owner|check|assert|require/i.test(c.func) && c.args.some((a) => has(a, needle))) ||
    f.methods.some((x) => has(x.receiver, needle) && /^(eq|ne|cmp)$/.test(x.method));
}

/** SOL002: accounts from next_account_info, none of which is checked with is_signer. */
export function astSignerCheck(m, emit) {
  if (m.isAnchor) return;
  const accounts = new Map();
  for (const l of m.facts.lets) {
    const name = plainName(l.pat);
    if (name && /\bnext_account_info\(/.test(l.init ?? '')) accounts.set(name, l.line);
  }
  if (!accounts.size) return;
  const checked = m.facts.fields.some((x) => x.member === 'is_signer' && accounts.has(rootIdent(x.base)));
  if (!checked) {
    const [first, line] = [...accounts][0];
    emit(offsetOfLine(m, line), `Accounts are read with next_account_info (first: \`${first}\`), but none of them is checked with \`is_signer\`.`);
  }
}

const DESER_FNS = new Set(['try_from_slice', 'unpack', 'unpack_unchecked', 'unpack_from_slice', 'deserialize', 'try_deserialize', 'try_deserialize_unchecked', 'from_bytes', 'try_from_bytes']);
// Captures the full account path, e.g. "ctx.accounts.token" in "&ctx.accounts.token.data.borrow()",
// so a check on a deserialized local that happens to be called "token" isn't
// mistaken for a check on the account itself.
const DATA_ACCESS = /((?:[A-Za-z_]\w*\.)*[A-Za-z_]\w*)\.(?:data\b|try_borrow_data\(|try_borrow_mut_data\(|borrow_data\()/;

/** SOL003: account data deserialized, but that account's owner is never checked. */
export function astOwnerCheck(m, emit) {
  const f = m.facts;
  const aliases = new Map(); // local -> account whose data it holds
  for (const l of f.lets) {
    const name = plainName(l.pat);
    const acc = DATA_ACCESS.exec(l.init ?? '');
    if (name && acc) aliases.set(name, acc[1]);
  }
  const sites = [
    ...f.calls.filter((c) => DESER_FNS.has(lastSegment(c.func))).map((c) => ({ args: c.args.join(','), line: c.line, fn: lastSegment(c.func) })),
    ...f.methods.filter((x) => DESER_FNS.has(x.method)).map((x) => ({ args: [x.receiver, ...x.args].join(','), line: x.line, fn: x.method })),
  ];
  // In Anchor, data read from a typed account (Account, InterfaceAccount, AccountLoader...)
  // was already owner-checked by Anchor; follow `x = ...<field>.to_account_info()` aliases.
  const typed = new Set(m.structs.flatMap((s) => s.fields.filter((fl) => !['AccountInfo', 'UncheckedAccount'].includes(fl.type.base)).map((fl) => fl.name)));
  const fieldOf = new Map();
  for (const l of f.lets) {
    const name = plainName(l.pat);
    const via = /(?:^|[.&*])([A-Za-z_]\w*)\.to_account_info\(\)/.exec(l.init ?? '');
    if (name && via) fieldOf.set(name, via[1]);
  }
  const anchorTyped = (accountPath) => {
    const last = accountPath.split('.').pop();
    return typed.has(fieldOf.get(last) ?? last);
  };

  const reported = new Set();
  for (const site of sites) {
    let account = DATA_ACCESS.exec(site.args)?.[1] ?? null;
    if (!account) {
      for (const tok of site.args.match(/[A-Za-z_]\w*/g) ?? []) {
        if (aliases.has(tok)) {
          account = aliases.get(tok);
          break;
        }
      }
    }
    // No account data involved (e.g. instruction data) or already reported.
    if (!account || reported.has(account)) continue;
    if (checkedSomewhere(m, `${account}.owner`)) continue;
    if (m.isAnchor && anchorTyped(account)) continue;
    reported.add(account);
    const name = account.split('.').pop();
    emit(offsetOfLine(m, site.line), `\`${name}\`'s data is deserialized with \`${site.fn}\`, but \`${account}.owner\` is never checked.`);
  }
}

const INVOKE_FNS = new Set(['invoke', 'invoke_signed', 'invoke_unchecked', 'invoke_signed_unchecked']);
const TOKEN_BUILDER = /(^|::)(spl_token(_2022)?|token_instruction)::instruction::\w+$|(^|::)token_instruction::\w+$/;

/** SOL005: CPI program id taken from an account whose key is never compared. */
export function astCpiCheck(m, emit) {
  const f = m.facts;
  if (!f.calls.some((c) => INVOKE_FNS.has(lastSegment(c.func)))) return;
  const targets = [];
  for (const st of f.structs) {
    if (lastSegment(st.path) !== 'Instruction') continue;
    const pid = st.fields.find((x) => x.name === 'program_id');
    if (pid && accountPath(pid.value)) targets.push({ account: accountPath(pid.value), line: st.line });
  }
  for (const c of f.calls) {
    // Only builders whose FIRST argument is the program id: SPL token instruction
    // builders and Instruction::new_with_*. System-program builders hardcode their id
    // (their first argument is the payer).
    const builder = TOKEN_BUILDER.test(c.func) || /Instruction::new_with_\w+$/.test(c.func);
    if (builder && accountPath(c.args[0])) targets.push({ account: accountPath(c.args[0]), line: c.line });
  }
  // Anchor Program<...>/Interface<...> fields are already checked against their program id.
  const programFields = new Set(m.structs.flatMap((s) => s.fields.filter((fl) => ['Program', 'Interface'].includes(fl.type.base)).map((fl) => fl.name)));
  const reported = new Set();
  for (const t of targets) {
    if (!t.account || reported.has(t.account)) continue;
    if (m.isAnchor && programFields.has(t.account.split('.').pop())) continue;
    const keyChecked = checkedSomewhere(m, `${t.account}.key`) ||
      f.calls.some((c) => /check_id|check_program_account/.test(c.func) && c.args.some((a) => (accountPath(a) ?? rootIdent(a)) === t.account));
    if (keyChecked) continue;
    reported.add(t.account);
    emit(offsetOfLine(m, t.line), `The CPI target program id comes from \`${t.account.split('.').pop()}\`, which is never compared with the expected program id.`);
  }
}
