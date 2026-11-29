// CLI004 vulnerable: the server pays whoever and whatever the request says.
import express from 'express';
import { Connection, Keypair, PublicKey, SystemProgram, Transaction, sendAndConfirmTransaction } from '@solana/web3.js';
import { loadTreasury } from './keys';

const app = express();
app.use(express.json());
const connection = new Connection(process.env.RPC_URL ?? 'https://api.devnet.solana.com');
const treasury: Keypair = loadTreasury();

app.post('/payout', async (req, res) => {
  const { recipient, lamports } = req.body;
  const tx = new Transaction().add(
    SystemProgram.transfer({ fromPubkey: treasury.publicKey, toPubkey: new PublicKey(recipient), lamports }),
  );
  const signature = await sendAndConfirmTransaction(connection, tx, [treasury]);
  res.json({ signature });
});
