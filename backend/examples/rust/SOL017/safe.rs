// SOL017 safe: multiply first in u128, then divide.
use anchor_lang::prelude::*;

declare_id!("Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS");

#[program]
pub mod amm {
    use super::*;

    pub fn quote(ctx: Context<Quote>, qty_in: u64) -> Result<()> {
        let pool = &ctx.accounts.pool;
        let qty_out = u128::from(qty_in)
            .checked_mul(u128::from(pool.reserve_out))
            .and_then(|x| x.checked_div(u128::from(pool.reserve_in)))
            .ok_or(ErrorCode::MathError)?;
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

#[error_code]
pub enum ErrorCode {
    MathError,
}
