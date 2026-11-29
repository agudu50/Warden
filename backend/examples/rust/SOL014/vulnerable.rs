// SOL014 vulnerable: any accounts can be appended and get written to.
use anchor_lang::prelude::*;

declare_id!("Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS");

#[program]
pub mod rewards {
    use super::*;

    pub fn mark_rewarded(ctx: Context<MarkRewarded>) -> Result<()> {
        for acc in ctx.remaining_accounts.iter() {
            let mut data = acc.try_borrow_mut_data()?;
            data[8] = 1;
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
