// SOL001 vulnerable: `admin` is matched against config.admin via has_one,
// but it is an AccountInfo, so the caller never has to sign as the admin.
use anchor_lang::prelude::*;

declare_id!("Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS");

#[program]
pub mod admin_config {
    use super::*;

    pub fn set_fee(ctx: Context<SetFee>, new_fee_bps: u16) -> Result<()> {
        ctx.accounts.config.fee_bps = new_fee_bps;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct SetFee<'info> {
    #[account(mut, has_one = admin)]
    pub config: Account<'info, Config>,
    /// CHECK: compared with config.admin through has_one
    pub admin: AccountInfo<'info>,
}

#[account]
pub struct Config {
    pub admin: Pubkey,
    pub fee_bps: u16,
}
