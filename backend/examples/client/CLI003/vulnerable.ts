// CLI003 vulnerable: remote RPC over plain HTTP and WS.
import { Connection } from '@solana/web3.js';

export const connection = new Connection('http://rpc.example-node.com:8899', {
  commitment: 'confirmed',
  wsEndpoint: 'ws://rpc.example-node.com:8900',
});
