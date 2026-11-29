// SOL013 safe (Anchor): a bare `bump` makes Anchor use the canonical bump.
use anchor_lang::prelude::*;

declare_id!("Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS");

#[program]
pub mod vaults {
    use super::*;

    pub fn touch(ctx: Context<Touch>) -> Result<()> {
        ctx.accounts.vault.touched = true;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Touch<'info> {
    #[account(mut, seeds = [b"vault", user.key().as_ref()], bump)]
    pub vault: Account<'info, Vault>,
    pub user: Signer<'info>,
}

#[account]
pub struct Vault {
    pub touched: bool,
}
