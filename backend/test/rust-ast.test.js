import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { findAstBinary, runAst, norm, rootIdent } from '../src/rules/rust-ast.js';
import { scanRust } from '../src/rules/rust.js';
import { scanPath } from '../src/scanner.js';

const BIN = findAstBinary();
const skip = !BIN && 'warden-ast not built (npm run build:ast --workspace backend)';

function both(file, source) {
  const ast = runAst([{ path: file, source }], { bin: BIN });
  return { regex: scanRust(file, source), ast: scanRust(file, source, { ast }) };
}
const ids = (fs) => fs.map((f) => f.id);

const NATIVE_HEAD = `use solana_program::{account_info::{next_account_info, AccountInfo}, entrypoint, entrypoint::ProgramResult, program_error::ProgramError, pubkey::Pubkey};
use borsh::BorshDeserialize;
entrypoint!(process_instruction);
#[derive(BorshDeserialize)] pub struct State { pub admin: Pubkey }
`;

test('norm and rootIdent', () => {
  assert.equal(norm('config_info . data . borrow ()'), 'config_info.data.borrow()');
  assert.equal(norm('Account < \'info , Vault >'), "Account<'info,Vault>");
  assert.equal(norm('seeds = [b"admin" , user . key () . as_ref ()]'), 'seeds=[b"",user.key().as_ref()]');
  assert.equal(rootIdent('* admin_info . key'), 'admin_info');
  assert.equal(rootIdent('&mut vault.data'), 'vault');
});

test('SOL003: an owner check on account A no longer hides missing check on account B', { skip }, () => {
  const src = `${NATIVE_HEAD}
pub fn process_instruction(program_id: &Pubkey, accounts: &[AccountInfo], _d: &[u8]) -> ProgramResult {
    let iter = &mut accounts.iter();
    let config = next_account_info(iter)?;
    let vault = next_account_info(iter)?;
    if !config.is_signer { return Err(ProgramError::MissingRequiredSignature); }
    if config.owner != program_id { return Err(ProgramError::IncorrectProgramId); }
    let a = State::try_from_slice(&config.data.borrow())?;
    let vault_data = vault.try_borrow_data()?;
    let b = State::try_from_slice(&vault_data)?;
    Ok(())
}`;
  const r = both('lib.rs', src);
  assert.ok(!ids(r.regex).includes('SOL003'), 'regex: any owner check silences the rule (known false negative)');
  const f = r.ast.filter((x) => x.id === 'SOL003');
  assert.equal(f.length, 1);
  assert.match(f[0].message, /`vault`'s data is deserialized/);
  assert.equal(f[0].line, src.split('\n').findIndex((l) => l.includes('State::try_from_slice(&vault_data)')) + 1);
});

test('SOL003: owner checks inside macros count; instruction-data parsing is ignored', { skip }, () => {
  const src = `${NATIVE_HEAD}
pub fn process_instruction(program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let iter = &mut accounts.iter();
    let config = next_account_info(iter)?;
    if !config.is_signer { return Err(ProgramError::MissingRequiredSignature); }
    assert_eq!(config.owner, program_id);
    let args = State::try_from_slice(data)?;
    let s = State::try_from_slice(&config.data.borrow())?;
    Ok(())
}`;
  assert.deepEqual(ids(both('lib.rs', src).ast), []);
});

test('SOL002: is_signer on something that is not an account does not count', { skip }, () => {
  const src = `${NATIVE_HEAD}
use solana_program::instruction::AccountMeta;
pub fn process_instruction(program_id: &Pubkey, accounts: &[AccountInfo], _d: &[u8]) -> ProgramResult {
    let iter = &mut accounts.iter();
    let admin = next_account_info(iter)?;
    let meta = AccountMeta::new(*admin.key, false);
    if meta.is_signer { return Ok(()); }
    if admin.owner != program_id { return Err(ProgramError::IncorrectProgramId); }
    Ok(())
}`;
  const r = both('lib.rs', src);
  assert.ok(!ids(r.regex).includes('SOL002'), 'regex: any .is_signer silences the rule');
  assert.ok(ids(r.ast).includes('SOL002'));
});

test('SOL005: per-account key checks', { skip }, () => {
  const src = `${NATIVE_HEAD}
use solana_program::{instruction::{AccountMeta, Instruction}, program::invoke};
pub fn process_instruction(program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let iter = &mut accounts.iter();
    let user = next_account_info(iter)?;
    let memo = next_account_info(iter)?;
    let other = next_account_info(iter)?;
    if !user.is_signer { return Err(ProgramError::MissingRequiredSignature); }
    if memo.key != &spl_memo::ID { return Err(ProgramError::IncorrectProgramId); }
    invoke(&Instruction { program_id: *memo.key, accounts: vec![], data: data.to_vec() }, &[memo.clone()])?;
    invoke(&Instruction { program_id: *other.key, accounts: vec![], data: data.to_vec() }, &[other.clone()])?;
    Ok(())
}`;
  const r = both('lib.rs', src);
  assert.ok(!ids(r.regex).includes('SOL005'), 'regex: one key comparison silences every CPI');
  const f = r.ast.filter((x) => x.id === 'SOL005');
  assert.equal(f.length, 1);
  assert.match(f[0].message, /comes from `other`/);
});

test('Anchor attribute with a nested comma and a string literal parses exactly', { skip }, () => {
  const src = `use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct S<'info> {
    #[account(mut, constraint = vault.authority == admin.key() @ ErrorCode::Bad, seeds = [b"admin, not bound", other.key().as_ref()], bump)]
    pub vault: Account<'info, Vault>,
    pub admin: Signer<'info>,
}`;
  const ast = runAst([{ path: 'lib.rs', source: src }], { bin: BIN }).get('lib.rs');
  const c = ast.structs[0].fields[0].constraints.map((x) => x.key);
  assert.deepEqual(c, ['mut', 'constraint', 'seeds', 'bump']);
  assert.deepEqual(ids(scanRust('lib.rs', src, { ast: new Map([['lib.rs', ast]]) })), []);
});

test('files syn cannot parse fall back to the heuristic parser', { skip }, async () => {
  const dir = await mkdtemp(path.join(tmpdir(), 'warden-ast-'));
  try {
    await writeFile(path.join(dir, 'ok.rs'), 'use anchor_lang::prelude::*;\nfn f() {}\n');
    await writeFile(path.join(dir, 'broken.rs'), 'use anchor_lang::prelude::*;\nfn f( {\n let x = a.unwrap();\n');
    const r = await scanPath(dir, { engine: 'auto' });
    assert.equal(r.engine.ast, 1);
    assert.equal(r.engine.regex, 1);
    assert.equal(r.engine.parseErrors.length, 1);
    assert.equal(r.engine.parseErrors[0].file, 'broken.rs');
    const forced = await scanPath(dir, { engine: 'regex' });
    assert.deepEqual([forced.engine.ast, forced.engine.regex], [0, 2]);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('non-ASCII text before a field keeps offsets exact', { skip }, () => {
  const src = `use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct S<'info> {
    /// CHECK: ünïcödé 🚀 comment
    #[account(mut)] pub admin: AccountInfo<'info>,
}`;
  const ast = runAst([{ path: 'lib.rs', source: src }], { bin: BIN });
  const f = scanRust('lib.rs', src, { ast }).find((x) => x.id === 'SOL001');
  assert.equal(f.line, 5);
  assert.match(f.snippet, /> 5 \|.*pub admin/);
});
