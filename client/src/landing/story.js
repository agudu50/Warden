/**
 * The hero cards tell one story, in order: a push is blocked by a missing
 * signer check, the AI explains how that bug drains the vault, the fix lands,
 * the gate passes, the deploy runs, and the passing report is attested with
 * Phantom. Every card refers to the same finding, file and report.
 */

export const STEP_MS = 2800;
export const HOLD_LAST_MS = 4200;

export const FINDING = Object.freeze({
  rule: 'SOL001',
  title: 'Missing signer check',
  fn: 'withdraw',
  file: 'programs/vault/src/lib.rs',
  line: 42,
});

/** Card slots around the headline, read clockwise from the top left. */
export const STEPS = Object.freeze([
  { id: 'blocked', slot: 'c1', mood: 'alert' },
  { id: 'explain', slot: 'c2', mood: 'alert' },
  { id: 'fix', slot: 'c3', mood: 'focus' },
  { id: 'pass', slot: 'c4', mood: 'happy' },
  { id: 'deploy', slot: 'c6', mood: 'happy' },
  { id: 'attest', slot: 'c5', mood: 'happy' },
]);

/** How long a step stays active (the last one is held longer before the story restarts). */
export function stepDuration(index) {
  return index === STEPS.length - 1 ? HOLD_LAST_MS : STEP_MS;
}

export const nextStep = (index) => (index + 1) % STEPS.length;

/** 'done' | 'active' | 'upcoming' for card `i` while step `active` plays. */
export function cardState(i, active) {
  if (i === active) return 'active';
  return i < active ? 'done' : 'upcoming';
}

/** An audit report name exactly as `warden check` writes it, for the given time. */
export function reportName(date = new Date(), gate = 'check') {
  return `${date.toISOString().replace(/[:.]/g, '-')}-${gate}.json`;
}
