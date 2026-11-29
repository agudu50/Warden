// SOL014 safe: each extra account is deserialized with owner and discriminator checks.
use anchor_lang::prelude::*;

declare_id!("Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS");

#[program]
pub mod rewards {
    use super::*;

    pub fn mark_rewarded(ctx: Context<MarkRewarded>) -> Result<()> {
        for acc in ctx.remaining_accounts.iter() {
            let mut member: Account<'_, Member> = Account::try_from(acc)?;
            member.rewarded = true;
            member.exit(&crate::ID)?;
        }
        Ok(())
    }
}

#[derive(Accounts)]
pub struct MarkRewarded<'info> {
    #[account(has_one = admin)]
    pub config: Account<'info, Config>,
    pub admin: Signer<'info>,
}

#[account]
pub struct Config {
    pub admin: Pubkey,
}

#[account]
pub struct Member {
    pub rewarded: bool,
}
