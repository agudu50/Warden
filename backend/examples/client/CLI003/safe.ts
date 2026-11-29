// CLI003 safe: TLS for remote endpoints; plain HTTP only for local validators.
import { Connection, clusterApiUrl } from '@solana/web3.js';

const isLocal = process.env.CLUSTER === 'localnet';

export const connection = isLocal
  ? new Connection('http://127.0.0.1:8899', 'confirmed')
  : new Connection(process.env.RPC_URL ?? clusterApiUrl('devnet'), 'confirmed');

export const dockerRpc = new Connection('http://solana-validator:8899');
export const remote = new Connection('https://rpc.example-node.com', { wsEndpoint: 'wss://rpc.example-node.com' });

// A plain-HTTP link that has nothing to do with RPC is not flagged.
export const DOCS_URL = 'http://example.com/docs';
