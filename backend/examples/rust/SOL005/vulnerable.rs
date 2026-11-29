// SOL005 vulnerable: the CPI goes to whatever program the caller passes in.
use solana_program::{
    account_info::{next_account_info, AccountInfo},
    entrypoint,
    entrypoint::ProgramResult,
    instruction::{AccountMeta, Instruction},
    program::invoke,
    program_error::ProgramError,
    pubkey::Pubkey,
};

entrypoint!(process_instruction);

pub fn process_instruction(_program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let iter = &mut accounts.iter();
    let user = next_account_info(iter)?;
    let target_program = next_account_info(iter)?;
    if !user.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }
    let ix = Instruction {
        program_id: *target_program.key,
        accounts: vec![AccountMeta::new_readonly(*user.key, true)],
        data: data.to_vec(),
    };
    invoke(&ix, &[user.clone(), target_program.clone()])?;
    Ok(())
}
