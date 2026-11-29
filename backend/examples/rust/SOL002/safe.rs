// SOL002 safe: the admin must have signed.
use borsh::{BorshDeserialize, BorshSerialize};
use solana_program::{
    account_info::{next_account_info, AccountInfo},
    entrypoint,
    entrypoint::ProgramResult,
    program_error::ProgramError,
    pubkey::Pubkey,
};

entrypoint!(process_instruction);

#[derive(BorshSerialize, BorshDeserialize)]
pub struct Config {
    pub admin: Pubkey,
    pub paused: bool,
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
    let mut config = Config::try_from_slice(&config_info.data.borrow())?;
    if config.admin != *admin_info.key {
        return Err(ProgramError::InvalidAccountData);
    }
    config.paused = true;
    config.serialize(&mut &mut config_info.data.borrow_mut()[..])?;
    Ok(())
}
