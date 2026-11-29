// SOL020 vulnerable: Config and Vault share a layout and carry no type tag, so a Vault
// account (whose first key the attacker controls) is accepted as the Config.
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
    pub fee_bps: u16,
}

#[derive(BorshSerialize, BorshDeserialize)]
pub struct Vault {
    pub depositor: Pubkey,
    pub tier: u16,
}

pub fn process_instruction(program_id: &Pubkey, accounts: &[AccountInfo], _data: &[u8]) -> ProgramResult {
    let iter = &mut accounts.iter();
    let config_info = next_account_info(iter)?;
    let admin = next_account_info(iter)?;
    if !admin.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if config_info.owner != program_id {
        return Err(ProgramError::IncorrectProgramId);
    }
    let config = Config::try_from_slice(&config_info.data.borrow())?;
    if config.admin != *admin.key {
        return Err(ProgramError::InvalidAccountData);
    }
    msg!("fee {}", config.fee_bps);
    Ok(())
}
