// SOL007 vulnerable: unchecked account with a plain comment instead of /// CHECK:.
use anchor_lang::prelude::*;

declare_id!("Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS");

pub const ORACLE_ID: Pubkey = pubkey!("H6ARHf6YXhGYeQfUzQNGk6rDNnLBQKrenN712K4AQJEG");

#[program]
pub mod pricing {
    use super::*;

    pub fn show(ctx: Context<Show>) -> Result<()> {
        msg!("oracle {}", ctx.accounts.price_oracle.key());
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Show<'info> {
    pub user: Signer<'info>,
    // pinned to the oracle address
    #[account(address = ORACLE_ID)]
    pub price_oracle: UncheckedAccount<'info>,
}
