// SOL005 safe: the target program must be the memo program.
use solana_program::{
    account_info::{next_account_info, AccountInfo},
    entrypoint,
    entrypoint::ProgramResult,
    instruction::{AccountMeta, Instruction},
    program::invoke,
    program_error::ProgramError,
    pubkey,
    pubkey::Pubkey,
};

entrypoint!(process_instruction);

const MEMO_PROGRAM_ID: Pubkey = pubkey!("MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr");

pub fn process_instruction(_program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let iter = &mut accounts.iter();
    let user = next_account_info(iter)?;
    let target_program = next_account_info(iter)?;
    if !user.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if target_program.key != &MEMO_PROGRAM_ID {
        return Err(ProgramError::IncorrectProgramId);
    }
    let ix = Instruction {
        program_id: *target_program.key,
        accounts: vec![AccountMeta::new_readonly(*user.key, true)],
        data: data.to_vec(),
    };
    invoke(&ix, &[user.clone(), target_program.clone()])?;
    Ok(())
}
