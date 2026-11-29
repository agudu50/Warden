// SOL013 vulnerable (Anchor): `bump = bump` takes the bump from instruction args.
use anchor_lang::prelude::*;

declare_id!("Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS");

#[program]
pub mod vaults {
    use super::*;

    pub fn touch(ctx: Context<Touch>, _bump: u8) -> Result<()> {
        ctx.accounts.vault.touched = true;
        Ok(())
    }
}

#[derive(Accounts)]
#[instruction(bump: u8)]
pub struct Touch<'info> {
    #[account(mut, seeds = [b"vault", user.key().as_ref()], bump = bump)]
    pub vault: Account<'info, Vault>,
    pub user: Signer<'info>,
}

#[account]
pub struct Vault {
    pub touched: bool,
}
