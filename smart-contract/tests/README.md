# smart-contract/tests

The TypeScript `anchor test` suite goes here. It needs the Anchor CLI and a local validator, which aren't installed on the development machine yet.

What is tested today:

- `cargo test` (in `smart-contract/`) checks the wire format: discriminators, `record_attestation` instruction data, the `Attestation` account layout and the PDA derivation, against the same vectors as `backend/test/attest.test.js`.
- `backend/test/attest.test.js` checks the transaction builder, the RPC flows (mocked) and the dashboard endpoints.
- `client/test/wallet.test.js` decodes backend-built transactions and checks that tampered ones are refused before signing.
