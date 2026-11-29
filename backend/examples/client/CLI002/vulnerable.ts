// CLI002 vulnerable: transactions are sent without simulation.
import { Connection, Transaction } from '@solana/web3.js';

export async function submit(connection: Connection, tx: Transaction) {
  return connection.sendRawTransaction(tx.serialize(), { skipPreflight: true, maxRetries: 3 });
}
