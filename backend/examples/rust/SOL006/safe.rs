// SOL006 safe: the oracle account is pinned to a known address.
use anchor_lang::prelude::*;

declare_id!("Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS");

pub const ORACLE_ID: Pubkey = pubkey!("H6ARHf6YXhGYeQfUzQNGk6rDNnLBQKrenN712K4AQJEG");

#[program]
pub mod pricing {
    use super::*;

    pub fn record(ctx: Context<Record>) -> Result<()> {
        let data = ctx.accounts.price_oracle.try_borrow_data()?;
        ctx.accounts.state.last_price_byte = data[0];
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Record<'info> {
    #[account(mut, has_one = user)]
    pub state: Account<'info, State>,
    pub user: Signer<'info>,
    /// CHECK: address is pinned to ORACLE_ID
    #[account(address = ORACLE_ID)]
    pub price_oracle: UncheckedAccount<'info>,
}

#[account]
pub struct State {
    pub user: Pubkey,
    pub last_price_byte: u8,
}
