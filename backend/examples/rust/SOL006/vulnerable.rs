// SOL006 vulnerable: the "oracle" can be any account, so the caller controls the price.
use anchor_lang::prelude::*;

declare_id!("Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS");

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
    /// CHECK: trusted price oracle
    pub price_oracle: UncheckedAccount<'info>,
}

#[account]
pub struct State {
    pub user: Pubkey,
    pub last_price_byte: u8,
}
