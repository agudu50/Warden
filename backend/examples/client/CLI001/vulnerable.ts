// CLI001 vulnerable: secret keys inline in client code.
// The bytes and the base58 string are random and are not real keys.
import { Keypair } from '@solana/web3.js';
import bs58 from 'bs58';

export const payer = Keypair.fromSecretKey(
  new Uint8Array([
    174, 47, 154, 16, 202, 193, 206, 113, 199, 190, 53, 133, 169, 175, 31, 56,
    222, 53, 138, 189, 224, 216, 117, 173, 10, 149, 53, 45, 73, 251, 237, 246,
    15, 185, 186, 82, 177, 240, 148, 69, 241, 227, 167, 80, 141, 89, 240, 121,
    121, 35, 172, 247, 68, 251, 226, 218, 48, 63, 176, 109, 168, 89, 238, 135,
  ]),
);

export const relayer = Keypair.fromSecretKey(
  bs58.decode('5KJvsngHeMpm884wtkJNzQGaCErckhHJBGFsvd3VyK5qMZXj3hS3vQB7B6MrGQZaxCuFg4ohYz9Xw2pLmNnRtUvW'),
);
