// CLI001 safe: keys are loaded at runtime, never written in source.
import { readFileSync } from 'node:fs';
import { Keypair, PublicKey } from '@solana/web3.js';
import bs58 from 'bs58';

const keypairPath = process.env.PAYER_KEYPAIR ?? `${process.env.HOME}/.config/solana/id.json`;
export const payer = Keypair.fromSecretKey(Uint8Array.from(JSON.parse(readFileSync(keypairPath, 'utf8'))));

const relayerKey = process.env.RELAYER_SECRET;
if (!relayerKey) throw new Error('RELAYER_SECRET is not set');
export const relayer = Keypair.fromSecretKey(bs58.decode(relayerKey));

// Public keys and small byte constants are fine.
export const PROGRAM_ID = new PublicKey('Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS');
export const DISCRIMINATOR = new Uint8Array([175, 175, 109, 31, 13, 152, 155, 237]);
