// CLI004 safe: input is schema-validated and the recipient is allowlisted.
import express from 'express';
import { z } from 'zod';
import { Connection, Keypair, PublicKey, SystemProgram, Transaction, sendAndConfirmTransaction } from '@solana/web3.js';
import { loadTreasury } from './keys';

const MAX_LAMPORTS = 1_000_000_000;
const ALLOWED = new Set<string>((process.env.PAYOUT_ALLOWLIST ?? '').split(','));
const Payout = z.object({ recipient: z.string(), lamports: z.number().int().positive().max(MAX_LAMPORTS) });

const app = express();
app.use(express.json());
const connection = new Connection(process.env.RPC_URL ?? 'https://api.devnet.solana.com');
const treasury: Keypair = loadTreasury();

app.post('/payout', async (req, res) => {
  const parsed = Payout.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid request' });
  const recipient = new PublicKey(parsed.data.recipient);
  if (!ALLOWED.has(recipient.toBase58())) return res.status(403).json({ error: 'recipient not allowed' });

  const tx = new Transaction().add(
    SystemProgram.transfer({ fromPubkey: treasury.publicKey, toPubkey: recipient, lamports: parsed.data.lamports }),
  );
  const signature = await sendAndConfirmTransaction(connection, tx, [treasury]);
  res.json({ signature });
});
