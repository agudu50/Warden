// SOL016 safe: try_from returns an error when the value doesn't fit in u64.
use anchor_lang::prelude::*;

declare_id!("Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS");

#[program]
pub mod staking {
    use super::*;

    pub fn claim(ctx: Context<Claim>) -> Result<()> {
        let per_share = u128::from(ctx.accounts.pool.reward_per_share);
        let reward = per_share
            .checked_mul(u128::from(ctx.accounts.member.shares))
            .ok_or(ErrorCode::Overflow)?;
        ctx.accounts.member.pending = u64::try_from(reward).map_err(|_| ErrorCode::Overflow)?;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Claim<'info> {
    pub pool: Account<'info, Pool>,
    #[account(mut, seeds = [b"member", user.key().as_ref()], bump)]
    pub member: Account<'info, Member>,
    pub user: Signer<'info>,
}

#[account]
pub struct Pool {
    pub reward_per_share: u64,
}

#[account]
pub struct Member {
    pub shares: u64,
    pub pending: u64,
}

#[error_code]
pub enum ErrorCode {
    Overflow,
}
