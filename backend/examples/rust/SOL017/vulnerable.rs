// SOL017 vulnerable: dividing first rounds small trades down to zero.
use anchor_lang::prelude::*;

declare_id!("Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS");

#[program]
pub mod amm {
    use super::*;

    pub fn quote(ctx: Context<Quote>, qty_in: u64) -> Result<()> {
        let pool = &ctx.accounts.pool;
        let qty_out = qty_in / pool.reserve_in * pool.reserve_out;
        msg!("out {}", qty_out);
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Quote<'info> {
    pub pool: Account<'info, Pool>,
}

#[account]
pub struct Pool {
    pub reserve_in: u64,
    pub reserve_out: u64,
}
