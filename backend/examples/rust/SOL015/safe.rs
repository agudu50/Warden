// SOL015 safe: the keypair is loaded at runtime from a path in the environment.
use solana_sdk::signature::{read_keypair_file, Keypair};

const SEED_PREFIX: [u8; 4] = [1, 2, 3, 4];

pub fn fee_payer() -> Result<Keypair, Box<dyn std::error::Error>> {
    let path = std::env::var("FEE_PAYER_KEYPAIR")?;
    read_keypair_file(path)
}

pub fn prefix() -> [u8; 4] {
    SEED_PREFIX
}
