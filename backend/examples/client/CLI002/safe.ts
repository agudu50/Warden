// CLI002 safe: preflight stays on.
import { Connection, Transaction } from '@solana/web3.js';

export async function submit(connection: Connection, tx: Transaction) {
  return connection.sendRawTransaction(tx.serialize(), { skipPreflight: false, preflightCommitment: 'confirmed' });
}
