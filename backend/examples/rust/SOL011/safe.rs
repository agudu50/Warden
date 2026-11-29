// SOL011 safe: the checked loader verifies the sysvar, and the account is pinned.
use anchor_lang::prelude::*;
use anchor_lang::solana_program::{ed25519_program, sysvar::instructions as ix_sysvar};

declare_id!("Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS");

#[program]
pub mod verifier {
    use super::*;

    pub fn verify(ctx: Context<Verify>) -> Result<()> {
        let ix = ix_sysvar::load_instruction_at_checked(0, &ctx.accounts.instructions)
            .map_err(|_| ErrorCode::BadInstruction)?;
        require_keys_eq!(ix.program_id, ed25519_program::ID, ErrorCode::BadInstruction);
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Verify<'info> {
    /// CHECK: address is pinned to the Instructions sysvar
    #[account(address = ix_sysvar::ID)]
    pub instructions: UncheckedAccount<'info>,
}

#[error_code]
pub enum ErrorCode {
    BadInstruction,
}
