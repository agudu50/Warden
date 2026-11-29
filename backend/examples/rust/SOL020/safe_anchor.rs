// SOL020 safe (Anchor): Account<'info, Config> checks Anchor's 8-byte discriminator.
use anchor_lang::prelude::*;

declare_id!("Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS");

#[program]
pub mod configs {
    use super::*;

    pub fn show_fee(ctx: Context<ShowFee>) -> Result<()> {
        msg!("fee {}", ctx.accounts.config.fee_bps);
        Ok(())
    }
}

#[derive(Accounts)]
pub struct ShowFee<'info> {
    #[account(has_one = admin)]
    pub config: Account<'info, Config>,
    pub admin: Signer<'info>,
}

#[account]
pub struct Config {
    pub admin: Pubkey,
    pub fee_bps: u16,
}

#[account]
pub struct Vault {
    pub depositor: Pubkey,
    pub tier: u16,
}
