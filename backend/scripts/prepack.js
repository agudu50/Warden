#!/usr/bin/env node
// Copies the built dashboard (client/dist) into the package as dashboard/, so
// `warden serve` works from the published npm package. Runs on `npm pack` / `npm publish`.
import { cpSync, existsSync, rmSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const from = fileURLToPath(new URL('../../client/dist/', import.meta.url));
const to = fileURLToPath(new URL('../dashboard/', import.meta.url));

if (!existsSync(path.join(from, 'index.html'))) {
  console.error('prepack: client/dist is missing. Build the dashboard first: npm run build --workspace client');
  process.exit(1);
}
rmSync(to, { recursive: true, force: true });
cpSync(from, to, { recursive: true });
console.log('prepack: bundled the dashboard into dashboard/');
