// SOL009 vulnerable: passing the same profile as `from` and `to` makes the
// second write (to.points + n) overwrite the first, creating points out of nothing.
use anchor_lang::prelude::*;

declare_id!("Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS");

#[program]
pub mod points {
    use super::*;

    pub fn transfer_points(ctx: Context<TransferPoints>, points: u64) -> Result<()> {
        let from = &mut ctx.accounts.from;
        from.points = from.points.checked_sub(points).ok_or(ErrorCode::Insufficient)?;
        let to = &mut ctx.accounts.to;
        to.points = to.points.checked_add(points).ok_or(ErrorCode::Overflow)?;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct TransferPoints<'info> {
    #[account(mut, constraint = from.holder == sender.key())]
    pub from: Account<'info, Profile>,
    #[account(mut)]
    pub to: Account<'info, Profile>,
    pub sender: Signer<'info>,
}

#[account]
pub struct Profile {
    pub holder: Pubkey,
    pub points: u64,
}

#[error_code]
pub enum ErrorCode {
    Insufficient,
    Overflow,
}
