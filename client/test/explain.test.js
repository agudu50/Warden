import { test } from 'node:test';
import assert from 'node:assert/strict';
import { drainPaths, filterFunctions, functionRisk, programStats, sortFunctions } from '../src/lib/explain.js';

const fn = (name, over = {}) => ({ name, file: 'lib.rs', line: 1, entry: true, operations: [], signerChecks: [], accounts: [], findings: [], ...over });
const path = (title, drains) => ({ title, drains_funds: drains, confidence: 'high', steps: [], impact: '', preconditions: '', related_rules: [] });

const program = {
  name: 'pools',
  functions: [
    fn('helper', { entry: false, line: 40 }),
    fn('deposit', { line: 10, operations: ['transfers tokens'] }),
    fn('withdraw', { line: 20, operations: ['transfers tokens', 'signs a CPI as a PDA'], ai: { risk: 'critical', purpose: 'Pays out', attack_paths: [path('shared PDA', true), path('griefing', false)] } }),
    fn('set_fee', { line: 30, findings: [{ id: 'SOL001', severity: 'high', line: 31, message: '' }] }),
  ],
  explanation: { overallRisk: 'critical', exploitChains: [{ title: 'squat', functions: ['init', 'withdraw'], drains_funds: true, confidence: 'medium', steps: [], impact: '' }] },
};

test('functionRisk: AI risk first, else worst static finding, else null', () => {
  assert.equal(functionRisk(program.functions[2]), 'critical');
  assert.equal(functionRisk(program.functions[3]), 'high');
  assert.equal(functionRisk(program.functions[0]), null);
});

test('sortFunctions: riskiest first, then entry points, then source order', () => {
  assert.deepEqual(sortFunctions(program.functions).map((f) => f.name), ['withdraw', 'set_fee', 'deposit', 'helper']);
});

test('drainPaths and programStats count only paths that drain funds', () => {
  assert.deepEqual(drainPaths(program).map((d) => [d.fn, d.title]), [['withdraw', 'shared PDA'], ['init → withdraw', 'squat']]);
  assert.deepEqual(programStats(program), { functions: 4, entryPoints: 3, movesFunds: 2, findings: 1, drainPaths: 2, risk: 'critical' });
});

test('filterFunctions: query over name/purpose/operations and a risky-only switch', () => {
  assert.deepEqual(filterFunctions(program.functions, { query: 'pays' }).map((f) => f.name), ['withdraw']);
  assert.deepEqual(filterFunctions(program.functions, { query: 'TRANSFERS' }).map((f) => f.name), ['deposit', 'withdraw']);
  assert.deepEqual(filterFunctions(program.functions, { riskyOnly: true }).map((f) => f.name), ['withdraw', 'set_fee']);
});

test('functionsOf prefers the AI-merged list (the API keeps it under explanation.functions)', async () => {
  const { functionsOf, drainPaths } = await import('../src/lib/explain.js');
  const staticFn = fn('withdraw', { line: 20 });
  const merged = { ...staticFn, explained: true, ai: { risk: 'high', attack_paths: [path('drain', true)] } };
  const p = { name: 'pools', functions: [staticFn], explanation: { functions: [merged], exploitChains: [] } };
  assert.equal(functionsOf(p)[0].ai.risk, 'high');
  assert.equal(drainPaths(p).length, 1);
  assert.equal(functionsOf({ functions: [staticFn] })[0], staticFn);
});

test('vulnerableFunctions: findings or AI risk >= medium, riskiest first, across programs', async () => {
  const { vulnerableFunctions } = await import('../src/lib/explain.js');
  const progA = { name: 'vault', functions: [
    fn('set_fee', { findings: [{ id: 'SOL001', severity: 'high', line: 3, message: '' }] }),
    fn('deposit', { operations: ['transfers tokens'] }),
  ] };
  const progB = { name: 'pools', functions: [fn('withdraw', { operations: ['transfers tokens'] })],
    explanation: { functions: [fn('withdraw', { operations: ['transfers tokens'], ai: { risk: 'critical', attack_paths: [path('x', true)] } })], exploitChains: [] } };
  const r = vulnerableFunctions([progA, progB]);
  assert.deepEqual(r.vulnerable.map((f) => `${f.program}.${f.name}`), ['pools.withdraw', 'vault.set_fee']);
  assert.deepEqual(r.rest.map((f) => f.name), ['deposit']);
  assert.deepEqual(r.stats, { programs: 2, functions: 3, entryPoints: 3, vulnerable: 2, movesFunds: 1, drainPaths: 1, findings: 1 });
});
