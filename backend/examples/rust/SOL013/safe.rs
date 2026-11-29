// SOL013 safe (native): find_program_address always returns the canonical bump.
use solana_program::{
    account_info::{next_account_info, AccountInfo},
    entrypoint,
    entrypoint::ProgramResult,
    msg,
    program_error::ProgramError,
    pubkey::Pubkey,
};

entrypoint!(process_instruction);

pub fn process_instruction(program_id: &Pubkey, accounts: &[AccountInfo], _instruction_data: &[u8]) -> ProgramResult {
    let iter = &mut accounts.iter();
    let user = next_account_info(iter)?;
    let vault = next_account_info(iter)?;
    if !user.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }
    let (expected, _bump) = Pubkey::find_program_address(&[b"vault", user.key.as_ref()], program_id);
    if expected != *vault.key {
        return Err(ProgramError::InvalidSeeds);
    }
    msg!("vault ok");
    Ok(())
}
