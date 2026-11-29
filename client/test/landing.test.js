import { test } from 'node:test';
import assert from 'node:assert/strict';
import { nextPref, readPref, resolveTheme, themeForHour, writePref } from '../src/landing/theme.js';

test('morning from 06:00 to 17:59, evening otherwise', () => {
  assert.deepEqual([0, 5, 6, 12, 17, 18, 23].map(themeForHour), ['evening', 'evening', 'morning', 'morning', 'morning', 'evening', 'evening']);
  assert.equal(resolveTheme('auto', new Date(2026, 10, 28, 7)), 'morning');
  assert.equal(resolveTheme('auto', new Date(2026, 10, 28, 21)), 'evening');
  assert.equal(resolveTheme('evening', new Date(2026, 10, 28, 9)), 'evening');
});

test('preference cycles, persists, and ?time= previews without saving', () => {
  assert.deepEqual([nextPref('auto'), nextPref('morning'), nextPref('evening'), nextPref('junk')], ['morning', 'evening', 'auto', 'auto']);
  const store = new Map();
  const storage = { getItem: (k) => store.get(k) ?? null, setItem: (k, v) => store.set(k, v) };
  assert.equal(readPref(storage, ''), 'auto');
  writePref('evening', storage);
  assert.equal(readPref(storage, ''), 'evening');
  assert.equal(readPref(storage, '?time=morning'), 'morning');
  assert.equal(readPref(storage, '?time=noon'), 'evening');
  const broken = { getItem: () => { throw new Error('blocked'); }, setItem: () => { throw new Error('blocked'); } };
  assert.equal(readPref(broken, ''), 'auto');
  writePref('morning', broken); // doesn't throw
});

test('hero story: one finding from block to attestation, in order', async () => {
  const { STEPS, FINDING, cardState, nextStep, reportName, stepDuration, STEP_MS, HOLD_LAST_MS } = await import('../src/landing/story.js');
  assert.deepEqual(STEPS.map((s) => s.id), ['blocked', 'explain', 'fix', 'pass', 'deploy', 'attest']);
  assert.equal(new Set(STEPS.map((s) => s.slot)).size, STEPS.length); // one card per slot
  assert.deepEqual(STEPS.map((s) => s.mood), ['alert', 'alert', 'focus', 'happy', 'happy', 'happy']);
  assert.equal(FINDING.rule, 'SOL001');
  assert.deepEqual([0, 1, 2].map((i) => cardState(i, 1)), ['done', 'active', 'upcoming']);
  assert.equal(nextStep(STEPS.length - 1), 0);
  assert.equal(stepDuration(0), STEP_MS);
  assert.equal(stepDuration(STEPS.length - 1), HOLD_LAST_MS);
  // Same naming as warden check's audit reports.
  assert.equal(reportName(new Date('2026-11-28T23:19:30.558Z')), '2026-11-28T23-19-30-558Z-check.json');
});
