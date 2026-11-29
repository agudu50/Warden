// CLI004 safe: an explicit guard validates the amount, and the recipient is fixed.
import { Connection, Keypair, PublicKey, SystemProgram, Transaction, sendAndConfirmTransaction } from '@solana/web3.js';

const VAULT = new PublicKey('Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS');

export async function handler(request: Request, connection: Connection, treasury: Keypair) {
  const { lamports } = await request.json();
  if (!Number.isSafeInteger(lamports) || lamports <= 0 || lamports > 1_000_000) {
    return new Response('bad amount', { status: 400 });
  }
  const tx = new Transaction().add(SystemProgram.transfer({ fromPubkey: treasury.publicKey, toPubkey: VAULT, lamports }));
  return Response.json({ signature: await sendAndConfirmTransaction(connection, tx, [treasury]) });
}
