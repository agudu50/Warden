# smart-contract/: warden-attest

An Anchor program that records **scan attestations**. A wallet that ran Warden signs one immutable account per audit report:

| Field | What it holds |
|---|---|
| `scanner` | the wallet that signed (and paid rent) |
| `report_hash` | SHA-256 of the audit report file exactly as saved in `.warden/reports/` |
| `target_hash` | SHA-256 of `warden-target:v1:git:<commit>` (`:dirty` appended when the tree had uncommitted changes) |
| `counts` | findings per severity (critical, high, medium, low, info) |
| `created_at`, `bump` | clock timestamp and PDA bump |
| `version` | layout version (`ATTESTATION_VERSION`, 1 today) |
| `reserved` | 32 zero bytes kept free for fields added by later upgrades |

No code, file names or findings go on-chain. The account is a PDA with seeds `["attestation", scanner, report_hash]`, so a wallet can attest a given report only once. Attestations can't be edited; `close_attestation` lets the scanner close one and get its rent back (about 0.002 SOL).

Anyone holding a report can check its attestation: hash the file (`sha256sum report.json`), derive the PDA for the scanner's wallet, and read the account.

## How the dashboard uses it

1. `warden serve`, open the dashboard's **Audit trail** tab, and connect Phantom (or any Wallet Standard wallet).
2. Pick a saved report under **On-chain attestations** and click **Attest**.
3. The backend builds the unsigned `record_attestation` transaction (`backend/src/attest.js`). The dashboard decodes it and refuses to continue unless it is exactly one `record_attestation`, to this program, paid and signed by your wallet.
4. Phantom shows the transaction; you approve. The dashboard waits for confirmation and lists the wallet's attestations, matched to local reports by hash.

Warden never holds a key. The program id it uses is the `declare_id!` below, or `"attest": {"programId": "..."}` in `warden.config.json`.

## Build, test, deploy

From the repository root (Node only for `contract:test`; the Solana CLI and [Anchor](https://www.anchor-lang.com/docs/installation) for the rest):

```sh
npm run contract:test       # host tests: discriminators, instruction data, account layout, PDA (same vectors as backend/test/attest.test.js)
npm run contract:build      # anchor build
npm run contract:deploy     # first deploy to devnet
npm run contract:upgrade    # ship a changed program to the same address
```

`contract:deploy` (`scripts/ship.mjs deploy --cluster devnet`) runs the host tests, `anchor build`, `anchor keys sync` (writes the real program id into `declare_id!` and `Anchor.toml`), builds again, then `warden deploy -- anchor deploy`: **the deploy only runs if the Warden gate passes**. It then sets `"attest.programId"` in `warden.config.json` so the dashboard uses the new program, and prints who can upgrade it (`warden program <id>`). The PDA test vector in `mod tests` depends on the program id; update it afterwards.

Before the first deploy: `solana config set --url devnet`, a wallet (`solana-keygen new`) and some devnet SOL (`solana airdrop 2`).

## Changing the program later (adding or removing things)

Programs deployed with Anchor are **upgradeable**: the deploy wallet holds the upgrade authority, so you can ship new code to the same address. Edit `programs/warden-attest/src/lib.rs`, then `npm run contract:upgrade` (tests, build, gate, `anchor upgrade`, upgrade-authority report). The address and every existing attestation stay valid, as long as you follow these rules:

- **Adding an instruction:** safe. Existing instructions keep their discriminators.
- **Removing an instruction:** safe on-chain; clients calling it get an error. Remove it from `backend/src/attest.js` too.
- **Adding a field to `Attestation`:** take its bytes from `reserved` (e.g. `pub flags: u16` + `reserved: [u8; 30]`), keep the account size the same, and bump `ATTESTATION_VERSION`. Old accounts read the new field as zeros. Update the layout test and `decodeAttestation` in `backend/src/attest.js`.
- **Removing or reordering a field:** don't; it breaks every existing account. Leave it unused instead.
- **Changing an instruction's arguments:** add a new instruction (e.g. `record_attestation_v2`) and keep the old one, so old clients keep working.

Deploying to mainnet needs `node smart-contract/scripts/ship.mjs deploy --cluster mainnet --mainnet` (real SOL). Before anyone relies on mainnet attestations, move the upgrade authority to a multisig (or make the program immutable with `solana program set-upgrade-authority <id> --final`, which ends upgrades for good): a single-key upgrade authority is exactly what Warden's ONC002 rule flags.

## Layout

```
Anchor.toml
Cargo.toml                      workspace
programs/warden-attest/
  Cargo.toml                    anchor-lang only
  src/lib.rs                    instructions, accounts, wire-format tests
scripts/ship.mjs                test / build / deploy / upgrade through the Warden gate
tests/                          TypeScript `anchor test` suite (needs the Anchor CLI; not written yet)
```
