// SOL022 safe: `initialize` refuses accounts that are already initialized.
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
pub struct Vault {
    pub is_initialized: bool,
    pub authority: Pubkey,
}

pub fn process_instruction(program_id: &Pubkey, accounts: &[AccountInfo], _data: &[u8]) -> ProgramResult {
    initialize(program_id, accounts)
}

fn initialize(program_id: &Pubkey, accounts: &[AccountInfo]) -> ProgramResult {
    let iter = &mut accounts.iter();
    let vault_info = next_account_info(iter)?;
    let authority = next_account_info(iter)?;
    if !authority.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if vault_info.owner != program_id {
        return Err(ProgramError::IncorrectProgramId);
    }
    let mut vault = Vault::try_from_slice(&vault_info.data.borrow())?;
    if vault.is_initialized {
        return Err(ProgramError::AccountAlreadyInitialized);
    }
    vault.authority = *authority.key;
    vault.is_initialized = true;
    vault.serialize(&mut &mut vault_info.data.borrow_mut()[..])?;
    Ok(())
}
