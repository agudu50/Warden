// SOL018 vulnerable: unwrap/expect in program code (two calls, reported once).
use anchor_lang::prelude::*;

declare_id!("Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS");

#[program]
pub mod counter {
    use super::*;

    pub fn update(ctx: Context<Update>, value: u64) -> Result<()> {
        let clock = Clock::get().unwrap();
        let state = &mut ctx.accounts.state;
        state.value = value;
        state.updated_at = clock.unix_timestamp;
        state.version = state.version.checked_add(1).expect("version overflow");
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Update<'info> {
    #[account(mut, has_one = authority)]
    pub state: Account<'info, State>,
    pub authority: Signer<'info>,
}

#[account]
pub struct State {
    pub authority: Pubkey,
    pub value: u64,
    pub version: u64,
    pub updated_at: i64,
}
