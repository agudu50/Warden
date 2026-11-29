// SOL003 vulnerable: config data is trusted without checking who owns the
// account. An attacker can create an account in their own program with
// `admin` set to their key.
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

pub fn process_instruction(_program_id: &Pubkey, accounts: &[AccountInfo], _data: &[u8]) -> ProgramResult {
    let iter = &mut accounts.iter();
    let config_info = next_account_info(iter)?;
    let admin_info = next_account_info(iter)?;
    if !admin_info.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }
    let config = Config::try_from_slice(&config_info.data.borrow())?;
    if config.admin != *admin_info.key {
        return Err(ProgramError::InvalidAccountData);
    }
    msg!("admin verified");
    Ok(())
}
