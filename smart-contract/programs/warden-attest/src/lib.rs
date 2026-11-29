//! Warden scan attestations.
//!
//! A scanner (any wallet running Warden) records one immutable account per
//! report: what was scanned, a hash of the report, and the number of findings
//! per severity. Anyone can read attestations; only the scanner that created
//! one can close it to reclaim rent. Attestations cannot be edited.
use anchor_lang::prelude::*;

/// Layout version written into every new attestation. Bump it when a later
/// upgrade starts using bytes from `reserved`, so readers can tell old
/// accounts (reserved = zeros) from new ones.
pub const ATTESTATION_VERSION: u8 = 1;

declare_id!("Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS");

#[program]
pub mod warden_attest {
    use super::*;

    /// Record a new attestation. The PDA is derived from the scanner and the
    /// report hash, so the same report can't be attested twice by one scanner.
    pub fn record_attestation(
        ctx: Context<RecordAttestation>,
        report_hash: [u8; 32],
        target_hash: [u8; 32],
        counts: SeverityCounts,
    ) -> Result<()> {
        let attestation = &mut ctx.accounts.attestation;
        attestation.scanner = ctx.accounts.scanner.key();
        attestation.report_hash = report_hash;
        attestation.target_hash = target_hash;
        attestation.counts = counts;
        attestation.created_at = Clock::get()?.unix_timestamp;
        attestation.bump = ctx.bumps.attestation;
        attestation.version = ATTESTATION_VERSION;

        emit!(AttestationRecorded {
            attestation: attestation.key(),
            scanner: attestation.scanner,
            report_hash,
            target_hash,
            counts,
        });
        Ok(())
    }

    /// Close an attestation and return its rent to the scanner that created it.
    pub fn close_attestation(_ctx: Context<CloseAttestation>) -> Result<()> {
        Ok(())
    }
}

#[derive(Accounts)]
#[instruction(report_hash: [u8; 32])]
pub struct RecordAttestation<'info> {
    #[account(
        init,
        payer = scanner,
        space = 8 + Attestation::INIT_SPACE,
        seeds = [b"attestation", scanner.key().as_ref(), report_hash.as_ref()],
        bump
    )]
    pub attestation: Account<'info, Attestation>,
    #[account(mut)]
    pub scanner: Signer<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct CloseAttestation<'info> {
    #[account(
        mut,
        has_one = scanner,
        close = scanner,
        seeds = [b"attestation", scanner.key().as_ref(), attestation.report_hash.as_ref()],
        bump = attestation.bump
    )]
    pub attestation: Account<'info, Attestation>,
    #[account(mut)]
    pub scanner: Signer<'info>,
}

/// Number of findings per severity in the attested report.
#[derive(AnchorSerialize, AnchorDeserialize, Clone, Copy, Debug, Default, PartialEq, Eq, InitSpace)]
pub struct SeverityCounts {
    pub critical: u32,
    pub high: u32,
    pub medium: u32,
    pub low: u32,
    pub info: u32,
}

#[account]
#[derive(InitSpace)]
pub struct Attestation {
    /// Wallet that ran the scan and signed the attestation.
    pub scanner: Pubkey,
    /// SHA-256 of the canonical JSON report.
    pub report_hash: [u8; 32],
    /// SHA-256 identifying what was scanned (e.g. repository URL + commit).
    pub target_hash: [u8; 32],
    pub counts: SeverityCounts,
    pub created_at: i64,
    pub bump: u8,
    /// Layout version (ATTESTATION_VERSION when created).
    pub version: u8,
    /// Zero-filled space for fields added by future upgrades, so existing
    /// accounts keep their size and stay readable without a migration.
    pub reserved: [u8; 32],
}

#[event]
pub struct AttestationRecorded {
    pub attestation: Pubkey,
    pub scanner: Pubkey,
    pub report_hash: [u8; 32],
    pub target_hash: [u8; 32],
    pub counts: SeverityCounts,
}

/// Wire-format tests. The same byte vectors are checked by Warden's JS encoder
/// (backend/test/attest.test.js), so the dashboard and the program can't drift.
#[cfg(test)]
mod tests {
    use super::*;
    use anchor_lang::{Discriminator, InstructionData};

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    const COUNTS: SeverityCounts = SeverityCounts { critical: 1, high: 2, medium: 3, low: 4, info: 5 };

    #[test]
    fn discriminators_match_the_js_encoder() {
        assert_eq!(hex(instruction::RecordAttestation::DISCRIMINATOR), "942be14d0f86d936");
        assert_eq!(hex(instruction::CloseAttestation::DISCRIMINATOR), "f954851730affcdd");
        assert_eq!(hex(Attestation::DISCRIMINATOR), "987db75624927949");
    }

    #[test]
    fn record_attestation_instruction_data() {
        let data = instruction::RecordAttestation { report_hash: [1; 32], target_hash: [2; 32], counts: COUNTS }.data();
        assert_eq!(
            hex(&data),
            "942be14d0f86d936\
             0101010101010101010101010101010101010101010101010101010101010101\
             0202020202020202020202020202020202020202020202020202020202020202\
             0100000002000000030000000400000005000000"
        );
    }

    #[test]
    fn attestation_account_layout() {
        assert_eq!(8 + Attestation::INIT_SPACE, 166);
        let a = Attestation {
            scanner: Pubkey::new_from_array([7; 32]),
            report_hash: [1; 32],
            target_hash: [2; 32],
            counts: COUNTS,
            created_at: 1_700_000_000,
            bump: 254,
            version: ATTESTATION_VERSION,
            reserved: [0; 32],
        };
        let mut bytes = Vec::new();
        a.try_serialize(&mut bytes).unwrap();
        assert_eq!(
            hex(&bytes),
            "987db75624927949\
             0707070707070707070707070707070707070707070707070707070707070707\
             0101010101010101010101010101010101010101010101010101010101010101\
             0202020202020202020202020202020202020202020202020202020202020202\
             0100000002000000030000000400000005000000\
             00f1536500000000\
             fe\
             01\
             0000000000000000000000000000000000000000000000000000000000000000"
        );
    }

    #[test]
    fn attestation_pda_matches_the_js_derivation() {
        let scanner = Pubkey::new_from_array({
            let mut k = [0u8; 32];
            k[31] = 1;
            k
        }); // 11111111111111111111111111111112
        let (pda, bump) = Pubkey::find_program_address(&[b"attestation", scanner.as_ref(), &[1; 32]], &crate::ID);
        assert_eq!(pda.to_string(), "4rJhKRE3yFBJK19qrN1r3oB3wH5S2B4ViSSKaSnVdqHb");
        assert_eq!(bump, 255);
    }
}
