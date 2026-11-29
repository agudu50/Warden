// SOL016 vulnerable: `reward as u64` silently truncates large u128 rewards.
use anchor_lang::prelude::*;

declare_id!("Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS");

#[program]
pub mod staking {
    use super::*;

    pub fn claim(ctx: Context<Claim>) -> Result<()> {
        let per_share = ctx.accounts.pool.reward_per_share as u128;
        let reward = per_share.checked_mul(ctx.accounts.member.shares as u128).ok_or(ErrorCode::Overflow)?;
        ctx.accounts.member.pending = reward as u64;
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
