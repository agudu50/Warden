// SOL012 safe: after draining, the account is reassigned and its data removed.
use anchor_lang::prelude::*;
use anchor_lang::system_program;

declare_id!("Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS");

#[program]
pub mod vaults {
    use super::*;

    pub fn close_vault(ctx: Context<CloseVault>) -> Result<()> {
        let vault = ctx.accounts.vault.to_account_info();
        let dest = ctx.accounts.authority.to_account_info();
        let dest_start = dest.lamports();
        **dest.lamports.borrow_mut() = dest_start.checked_add(vault.lamports()).ok_or(ErrorCode::Overflow)?;
        **vault.lamports.borrow_mut() = 0;
        vault.assign(&system_program::ID);
        vault.resize(0)?;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct CloseVault<'info> {
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, Vault>,
    #[account(mut)]
    pub authority: Signer<'info>,
}

#[account]
pub struct Vault {
    pub authority: Pubkey,
}

#[error_code]
pub enum ErrorCode {
    Overflow,
}
