// SOL004 vulnerable: token_program is an unchecked AccountInfo, so a caller
// can pass a fake "token program" that pretends the transfer succeeded.
use anchor_lang::prelude::*;
use anchor_spl::token::{self, TokenAccount, Transfer};

declare_id!("Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS");

#[program]
pub mod payments {
    use super::*;

    pub fn pay(ctx: Context<Pay>, amount: u64) -> Result<()> {
        let accounts = Transfer {
            from: ctx.accounts.from.to_account_info(),
            to: ctx.accounts.to.to_account_info(),
            authority: ctx.accounts.owner.to_account_info(),
        };
        token::transfer(CpiContext::new(ctx.accounts.token_program.to_account_info(), accounts), amount)
    }
}

#[derive(Accounts)]
pub struct Pay<'info> {
    #[account(mut, token::authority = owner)]
    pub from: Account<'info, TokenAccount>,
    #[account(mut, constraint = from.key() != to.key())]
    pub to: Account<'info, TokenAccount>,
    pub owner: Signer<'info>,
    /// CHECK: passed straight to the CPI
    pub token_program: AccountInfo<'info>,
}
