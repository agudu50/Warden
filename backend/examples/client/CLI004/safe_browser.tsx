// CLI004 safe (browser): form input goes to the user's own wallet, which shows
// the transaction before signing. Browser input is intentionally not tracked.
import { useConnection, useWallet } from '@solana/wallet-adapter-react';
import { PublicKey, SystemProgram, Transaction } from '@solana/web3.js';
import { useState } from 'react';

export function SendSol() {
  const { connection } = useConnection();
  const { publicKey, sendTransaction } = useWallet();
  const [to, setTo] = useState('');

  async function onSend() {
    if (!publicKey) return;
    const tx = new Transaction().add(SystemProgram.transfer({ fromPubkey: publicKey, toPubkey: new PublicKey(to), lamports: 1000 }));
    await sendTransaction(tx, connection);
  }

  return (
    <form onSubmit={(e) => { e.preventDefault(); onSend(); }}>
      <input value={to} onChange={(e) => setTo(e.target.value)} placeholder="Recipient" />
      <button type="submit">Send</button>
    </form>
  );
}
