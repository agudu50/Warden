// SOL021 vulnerable: the vault authority PDA is derived from the mint alone, so every pool for
// that mint shares one signer, and a pool the attacker creates can sign transfers out of yours.
use anchor_lang::prelude::*;
use anchor_spl::token::{self, Token, TokenAccount, Transfer};

declare_id!("Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS");

#[program]
pub mod pools {
    use super::*;

    pub fn withdraw(ctx: Context<Withdraw>, amount: u64) -> Result<()> {
        let pool = &ctx.accounts.pool;
        let seeds = &[b"authority".as_ref(), pool.mint.as_ref(), &[pool.authority_bump]];
        let accounts = Transfer {
            from: ctx.accounts.vault.to_account_info(),
            to: ctx.accounts.destination.to_account_info(),
            authority: ctx.accounts.pool_authority.to_account_info(),
        };
        let cpi = CpiContext::new_with_signer(ctx.accounts.token_program.to_account_info(), accounts, &[seeds]);
        token::transfer(cpi, amount)
    }
}

#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(has_one = vault, has_one = destination, has_one = owner)]
    pub pool: Account<'info, Pool>,
    #[account(mut)]
    pub vault: Account<'info, TokenAccount>,
    #[account(mut, constraint = destination.key() != vault.key())]
    pub destination: Account<'info, TokenAccount>,
    /// CHECK: PDA that signs for the vault
    #[account(seeds = [b"authority", pool.mint.as_ref()], bump = pool.authority_bump)]
    pub pool_authority: UncheckedAccount<'info>,
    pub owner: Signer<'info>,
    pub token_program: Program<'info, Token>,
}

#[account]
pub struct Pool {
    pub owner: Pubkey,
    pub mint: Pubkey,
    pub vault: Pubkey,
    pub destination: Pubkey,
    pub authority_bump: u8,
}
