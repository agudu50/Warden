// SOL011 vulnerable: load_instruction_at trusts whatever account is passed as
// the Instructions sysvar (the Wormhole exploit pattern).
use anchor_lang::prelude::*;
use anchor_lang::solana_program::{ed25519_program, sysvar::instructions::load_instruction_at};

declare_id!("Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS");

#[program]
pub mod verifier {
    use super::*;

    pub fn verify(ctx: Context<Verify>) -> Result<()> {
        let data = ctx.accounts.instructions.try_borrow_data()?;
        let ix = load_instruction_at(0, &data).map_err(|_| ErrorCode::BadInstruction)?;
        require_keys_eq!(ix.program_id, ed25519_program::ID, ErrorCode::BadInstruction);
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Verify<'info> {
    /// CHECK: read as the instructions sysvar
    pub instructions: UncheckedAccount<'info>,
}

#[error_code]
pub enum ErrorCode {
    BadInstruction,
}
