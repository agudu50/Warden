// SOL003 safe: the config account must be owned by this program.
use borsh::{BorshDeserialize, BorshSerialize};
use solana_program::{
    account_info::{next_account_info, AccountInfo},
    entrypoint,
    entrypoint::ProgramResult,
    msg,
    program_error::ProgramError,
    pubkey::Pubkey,
};

entrypoint!(process_instruction);

#[derive(BorshSerialize, BorshDeserialize)]
pub struct Config {
    pub admin: Pubkey,
}

pub fn process_instruction(program_id: &Pubkey, accounts: &[AccountInfo], _data: &[u8]) -> ProgramResult {
    let iter = &mut accounts.iter();
    let config_info = next_account_info(iter)?;
    let admin_info = next_account_info(iter)?;
    if !admin_info.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if config_info.owner != program_id {
        return Err(ProgramError::IncorrectProgramId);
    }
    let config = Config::try_from_slice(&config_info.data.borrow())?;
    if config.admin != *admin_info.key {
        return Err(ProgramError::InvalidAccountData);
    }
    msg!("admin verified");
    Ok(())
}
