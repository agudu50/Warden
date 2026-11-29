// SOL013 vulnerable (native): the bump comes from instruction data, so several
// valid PDAs exist for the same user.
use solana_program::{
    account_info::{next_account_info, AccountInfo},
    entrypoint,
    entrypoint::ProgramResult,
    msg,
    program_error::ProgramError,
    pubkey::Pubkey,
};

entrypoint!(process_instruction);

pub fn process_instruction(program_id: &Pubkey, accounts: &[AccountInfo], instruction_data: &[u8]) -> ProgramResult {
    let iter = &mut accounts.iter();
    let user = next_account_info(iter)?;
    let vault = next_account_info(iter)?;
    if !user.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }
    let bump = *instruction_data.first().ok_or(ProgramError::InvalidInstructionData)?;
    let expected = Pubkey::create_program_address(&[b"vault", user.key.as_ref(), &[bump]], program_id)
        .map_err(|_| ProgramError::InvalidSeeds)?;
    if expected != *vault.key {
        return Err(ProgramError::InvalidSeeds);
    }
    msg!("vault ok");
    Ok(())
}
