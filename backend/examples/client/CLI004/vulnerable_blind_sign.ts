// CLI004 vulnerable: the server co-signs any transaction the client sends.
import express from 'express';
import { Transaction } from '@solana/web3.js';
import { loadFeePayer } from './keys';

const app = express();
app.use(express.json());
const feePayer = loadFeePayer();

app.post('/cosign', (req, res) => {
  const tx = Transaction.from(Buffer.from(req.body.transaction, 'base64'));
  tx.partialSign(feePayer);
  res.json({ transaction: tx.serialize({ requireAllSignatures: false }).toString('base64') });
});
