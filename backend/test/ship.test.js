import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { programIdFromAnchorToml } from '../../smart-contract/scripts/ship.mjs';
import { DEFAULT_ATTEST_PROGRAM_ID } from '../src/attest.js';

const TOML = readFileSync(fileURLToPath(new URL('../../smart-contract/Anchor.toml', import.meta.url)), 'utf8');

test('ship: reads the program id per cluster from Anchor.toml', () => {
  assert.equal(programIdFromAnchorToml(TOML, 'devnet'), DEFAULT_ATTEST_PROGRAM_ID);
  assert.equal(programIdFromAnchorToml(TOML, 'localnet'), DEFAULT_ATTEST_PROGRAM_ID);
  assert.equal(programIdFromAnchorToml(TOML, 'mainnet'), null);
  const custom = '[programs.devnet]\nwarden_attest = "11111111111111111111111111111112"\n\n[provider]\ncluster = "devnet"\n';
  assert.equal(programIdFromAnchorToml(custom, 'devnet'), '11111111111111111111111111111112');
});
