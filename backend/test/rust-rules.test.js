import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { rules, scanRust, hasValueWord } from '../src/rules/rust.js';
import { parseRust, parseType, splitTopLevel } from '../src/rules/rust-parse.js';
import { findAstBinary, runAst } from '../src/rules/rust-ast.js';

const AST_BIN = findAstBinary();
/** Scan with the requested engine: 'regex' (heuristic) or 'ast' (syn helper). */
function scanWith(engine, file, source) {
  if (engine === 'regex') return scanRust(file, source);
  const ast = runAst([{ path: file, source }], { bin: AST_BIN });
  assert.ok(ast.get(file).ok, `syn failed to parse ${file}: ${ast.get(file).error}`);
  const ctx = { ast, engineStats: { ast: 0, regex: 0 } };
  const out = scanRust(file, source, ctx);
  assert.equal(ctx.engineStats.ast, 1, 'AST engine was used');
  return out;
}
const ENGINES = AST_BIN ? ['regex', 'ast'] : ['regex'];

const FIXTURES = fileURLToPath(new URL('../examples/rust/', import.meta.url));

// ---------------------------------------------------------------------------
// Fixture contract: every rule fires on each vulnerable*.rs, and every safe*.rs
// produces no findings from ANY rule.
// ---------------------------------------------------------------------------

test('there are 22 SOL rules with complete metadata', () => {
  assert.equal(rules.length, 22);
  for (const r of rules) {
    for (const k of ['id', 'title', 'severity', 'category', 'description', 'fix', 'falsePositives', 'falseNegatives']) {
      assert.ok(typeof r[k] === 'string' && r[k].length > 0, `${r.id} missing ${k}`);
    }
  }
});

for (const rule of rules) {
  const dir = path.join(FIXTURES, rule.id);
  test(`${rule.id} has fixtures`, () => {
    assert.ok(existsSync(dir), `missing examples/rust/${rule.id}/`);
    const files = readdirSync(dir);
    assert.ok(files.some((f) => f.startsWith('vulnerable')), 'no vulnerable fixture');
    assert.ok(files.some((f) => f.startsWith('safe')), 'no safe fixture');
  });
  if (!existsSync(dir)) continue;

  for (const engine of ENGINES) for (const name of readdirSync(dir).filter((f) => f.endsWith('.rs'))) {
    const rel = `examples/rust/${rule.id}/${name}`;
    const findings = scanWith(engine, rel, readFileSync(path.join(dir, name), 'utf8'));
    if (name.startsWith('vulnerable')) {
      test(`[${engine}] ${rule.id} fires on ${name}`, () => {
        assert.ok(findings.some((f) => f.id === rule.id),
          `expected ${rule.id}, got: ${findings.map((f) => `${f.id}@${f.line}`).join(', ') || 'nothing'}`);
      });
    } else if (name.startsWith('safe')) {
      test(`[${engine}] ${rule.id}/${name} is clean (no rule fires)`, () => {
        assert.deepEqual(findings.map((f) => `${f.id}@${f.line}: ${f.message}`), []);
      });
    }
  }
}

test('README rule table is up to date with rule metadata', () => {
  const readme = readFileSync(new URL('../README.md', import.meta.url), 'utf8');
  for (const r of rules) {
    assert.ok(readme.includes(`| ${r.id} | ${r.severity} |`), `README is missing or has a stale row for ${r.id}`);
  }
});

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------

const ANCHOR = `
use anchor_lang::prelude::*;
#[derive(Accounts)]
#[instruction(amount: u64, bump: u8)]
pub struct Withdraw<'info> {
    #[account(
        mut,
        has_one = authority @ ErrorCode::Unauthorized,
        seeds = [b"vault", authority.key().as_ref()],
        bump = vault.bump,
    )]
    pub vault: Box<Account<'info, Vault>>,
    /// CHECK: just a recipient
    /// second line
    #[account(mut)]
    pub recipient: UncheckedAccount<'info>,
    pub authority: Signer<'info>,
    pub maybe: Option<Account<'info, Extra>>,
}
`;

test('parser: Anchor Accounts struct fields, constraints, docs, instruction args', () => {
  const m = parseRust(ANCHOR);
  assert.equal(m.isAnchor, true);
  assert.equal(m.structs.length, 1);
  const s = m.structs[0];
  assert.equal(s.name, 'Withdraw');
  assert.deepEqual(s.instructionArgs, ['amount', 'bump']);
  assert.deepEqual(s.fields.map((f) => f.name), ['vault', 'recipient', 'authority', 'maybe']);

  const [vault, recipient, authority, maybe] = s.fields;
  assert.deepEqual(vault.type, { base: 'Account', args: ['Vault'], optional: false, boxed: true });
  assert.deepEqual(vault.constraints.map((c) => c.key), ['mut', 'has_one', 'seeds', 'bump']);
  assert.equal(vault.constraints[3].value, 'vault.bump');
  assert.deepEqual(recipient.docs, ['CHECK: just a recipient', 'second line']);
  assert.equal(recipient.type.base, 'UncheckedAccount');
  assert.equal(authority.type.base, 'Signer');
  assert.equal(maybe.type.optional, true);
  // offset points at the field name in the original source
  assert.equal(ANCHOR.slice(authority.offset, authority.offset + 9), 'authority');
});

test('parser: functions, params and test ranges', () => {
  const src = `
use solana_program::pubkey::Pubkey;
pub fn handler(program_id: &Pubkey, data: &[u8]) -> Result<(), E> { let s = "}"; inner(); }
fn inner() {}
trait T { fn decl(&self); }
#[cfg(test)]
mod tests { fn t() { x.unwrap(); } }
`;
  const m = parseRust(src);
  assert.equal(m.isProgram, true);
  assert.deepEqual(m.functions.map((f) => f.name), ['handler', 'inner', 't']);
  assert.deepEqual(m.functions[0].params, [{ name: 'program_id', type: '&Pubkey' }, { name: 'data', type: '&[u8]' }]);
  assert.equal(m.enclosingFn(src.indexOf('inner();')).name, 'handler'); // "}" in string didn't end the body
  assert.equal(m.inTest(src.indexOf('unwrap')), true);
  assert.equal(m.inTest(src.indexOf('inner();')), false);
});

test('parseType and splitTopLevel', () => {
  assert.deepEqual(parseType("Program<'info, System>"), { base: 'Program', args: ['System'], optional: false, boxed: false });
  assert.deepEqual(parseType("InterfaceAccount<'info, token_interface::Mint>").args, ['token_interface::Mint']);
  assert.deepEqual(splitTopLevel('a, f(b, c), [d, e]').map((p) => p.text), ['a', 'f(b, c)', '[d, e]']);
  assert.deepEqual(splitTopLevel("A<'a, B>, C", { angle: true }).map((p) => p.text), ["A<'a, B>", 'C']);
});

test('hasValueWord matches whole identifier segments only', () => {
  assert.equal(hasValueWord('vault.balance'), true);
  assert.equal(hasValueWord('total_amount'), true);
  assert.equal(hasValueWord('fee_bps'), true);
  assert.equal(hasValueWord('vault.lamports()'), true);
  assert.equal(hasValueWord('feed_id'), false);
  assert.equal(hasValueWord('counter'), false);
});

// ---------------------------------------------------------------------------
// Rule behaviour details
// ---------------------------------------------------------------------------

const PROGRAM_HEADER = 'use anchor_lang::prelude::*;\n';

test('patterns inside comments and strings never fire', () => {
  const src = `${PROGRAM_HEADER}
// let ix = load_instruction_at(0, &data);
/* x.unwrap() */
pub fn f() -> Result<()> { msg!("load_instruction_at( unwrap() balance + 1"); Ok(()) }
`;
  assert.deepEqual(scanRust('lib.rs', src), []);
});

test('findings carry correct line numbers and snippets', () => {
  const src = readFileSync(path.join(FIXTURES, 'SOL001', 'vulnerable.rs'), 'utf8');
  const f = scanRust('lib.rs', src).find((x) => x.id === 'SOL001');
  const expectedLine = src.split('\n').findIndex((l) => l.includes('pub admin: AccountInfo')) + 1;
  assert.equal(f.line, expectedLine);
  assert.match(f.snippet, new RegExp(`> ${expectedLine} \\| +pub admin: AccountInfo`));
  assert.equal(f.file, 'lib.rs');
  assert.equal(f.severity, 'high');
});

test('SOL018 aggregates per file and skips #[cfg(test)]', () => {
  const src = readFileSync(path.join(FIXTURES, 'SOL018', 'vulnerable.rs'), 'utf8');
  const hits = scanRust('lib.rs', src).filter((f) => f.id === 'SOL018');
  assert.equal(hits.length, 1);
  assert.match(hits[0].message, /^2 unwrap/);
});

test('files under tests/ only get SOL015', () => {
  const src = `${PROGRAM_HEADER}fn t() { let x = a.unwrap(); let b = balance + 1; }`;
  assert.deepEqual(scanRust('programs/p/tests/it.rs', src), []);
  assert.ok(scanRust('programs/p/src/lib.rs', src).length > 0);
});

test('non-program Rust files only get SOL015', () => {
  const src = 'fn main() { let total = balance + 1; x.unwrap(); }';
  assert.deepEqual(scanRust('cli/src/main.rs', src), []);
});

test('SOL001 skips new_* fields and fields with a signer constraint', () => {
  const src = `${PROGRAM_HEADER}
#[derive(Accounts)]
pub struct S<'info> {
    /// CHECK: new authority does not need to sign
    #[account(address = config.pending)]
    pub new_authority: AccountInfo<'info>,
    /// CHECK: signer attribute
    #[account(signer)]
    pub authority: AccountInfo<'info>,
}`;
  assert.deepEqual(scanRust('lib.rs', src).map((f) => f.id), []);
});

test('SOL010 ignores attribute math, constants and checked math', () => {
  const src = `${PROGRAM_HEADER}
pub const MAX_FEE: u64 = FEE_BASE * 2;
#[derive(Accounts)]
pub struct S<'info> {
    #[account(init, payer = user, space = 8 + 8 * fee_count)]
    pub vault: Account<'info, Vault>,
    #[account(mut)]
    pub user: Signer<'info>,
}
fn f(amount: u64) -> Option<u64> { amount.checked_mul(2) }
`;
  assert.deepEqual(scanRust('lib.rs', src).filter((f) => f.id === 'SOL010'), []);
});

test('SOL010 catches lamport compound assignment', () => {
  const src = `${PROGRAM_HEADER}fn f(a: &AccountInfo, amount: u64) { **a.lamports.borrow_mut() -= amount; }`;
  assert.equal(scanRust('lib.rs', src).filter((f) => f.id === 'SOL010').length, 1);
});

test('SOL015 ignores 64-byte arrays of a single repeated value', () => {
  const zeros = `const Z: [u8; 64] = [${Array(64).fill(0).join(', ')}];`;
  assert.deepEqual(scanRust('lib.rs', zeros), []);
});

test('SOL020 ignores structs only read from instruction data (single account type)', () => {
  const src = `use solana_program::{account_info::{next_account_info, AccountInfo}, entrypoint, entrypoint::ProgramResult, program_error::ProgramError, pubkey::Pubkey};
use borsh::{BorshDeserialize, BorshSerialize};
entrypoint!(process_instruction);
#[derive(BorshSerialize, BorshDeserialize)] pub struct SetLevel { pub level: u8 }
#[derive(BorshSerialize, BorshDeserialize)] pub struct Counter { pub level: u8 }
pub fn process_instruction(program_id: &Pubkey, accounts: &[AccountInfo], instruction_data: &[u8]) -> ProgramResult {
    let args = SetLevel::try_from_slice(instruction_data)?;
    let iter = &mut accounts.iter();
    let counter = next_account_info(iter)?;
    if !counter.is_signer { return Err(ProgramError::MissingRequiredSignature); }
    if counter.owner != program_id { return Err(ProgramError::IncorrectProgramId); }
    let mut state = Counter::try_from_slice(&counter.data.borrow())?;
    state.level = args.level;
    Ok(())
}`;
  assert.deepEqual(scanRust('lib.rs', src).map((f) => f.id), []);
});

test('SOL021 ignores mint-seeded PDAs that only sign account creation', () => {
  const src = `use anchor_lang::prelude::*;
pub fn create_metas(ctx: Context<CreateMetas>, bump: u8) -> Result<()> {
    let mint = ctx.accounts.mint.key();
    let signer_seeds: &[&[&[u8]]] = &[&[b"extra-account-metas", mint.as_ref(), &[bump]]];
    system_program::create_account(CpiContext::new_with_signer(ctx.accounts.system_program.to_account_info(), CreateAccount { from: ctx.accounts.payer.to_account_info(), to: ctx.accounts.metas.to_account_info() }, signer_seeds), 0, 0, &crate::ID)
}`;
  assert.ok(!scanRust('lib.rs', src).some((f) => f.id === 'SOL021'));
});
