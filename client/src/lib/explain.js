/** Pure helpers for the contract explanation view. */
import { SEVERITIES } from './findings.js';

const RANK = Object.fromEntries(SEVERITIES.map((s, i) => [s, SEVERITIES.length - i]));

/**
 * A program's functions, with the AI explanation merged in when there is one
 * (the API puts the merged list under `explanation.functions`).
 */
export function functionsOf(program) {
  return program.explanation?.functions ?? program.functions;
}

/** Risk of a function: the AI's when present, else the worst static finding inside it, else null. */
export function functionRisk(fn) {
  if (fn.ai?.risk) return fn.ai.risk;
  const worst = [...(fn.findings ?? [])].sort((a, b) => RANK[b.severity] - RANK[a.severity])[0];
  return worst ? worst.severity : null;
}

/** Riskiest first; entry points before helpers; then source order. */
export function sortFunctions(functions) {
  return [...functions].sort((a, b) => (RANK[functionRisk(b)] ?? 0) - (RANK[functionRisk(a)] ?? 0)
    || Number(b.entry) - Number(a.entry)
    || a.file.localeCompare(b.file) || a.line - b.line);
}

/** Every attack path that ends with funds leaving, with the function it starts in. */
export function drainPaths(program) {
  const out = [];
  for (const fn of functionsOf(program)) {
    for (const p of fn.ai?.attack_paths ?? []) if (p.drains_funds) out.push({ fn: fn.name, file: fn.file, line: fn.line, ...p });
  }
  for (const c of program.explanation?.exploitChains ?? []) if (c.drains_funds) out.push({ fn: c.functions.join(' → '), chain: true, ...c });
  return out;
}

/** Headline numbers for a program card. */
export function programStats(program) {
  const fns = functionsOf(program);
  return {
    functions: fns.length,
    entryPoints: fns.filter((f) => f.entry).length,
    movesFunds: fns.filter((f) => f.operations.some((o) => /moves SOL|transfers tokens|mints|burns|closes|approves/.test(o))).length,
    findings: fns.reduce((n, f) => n + f.findings.length, 0),
    drainPaths: drainPaths(program).length,
    risk: program.explanation?.overallRisk ?? null,
  };
}

/** Keep functions matching a text query (name, file, purpose, operations) and an optional "risky only" flag. */
export function filterFunctions(functions, { query = '', riskyOnly = false } = {}) {
  const q = query.trim().toLowerCase();
  return functions.filter((f) => {
    if (riskyOnly && (RANK[functionRisk(f)] ?? 0) < RANK.medium) return false;
    if (!q) return true;
    return `${f.name} ${f.file} ${f.ai?.purpose ?? ''} ${f.operations.join(' ')}`.toLowerCase().includes(q);
  });
}

const FUNDS = /moves SOL|transfers tokens|mints|burns|closes|approves|changes an authority/;

/**
 * Functions an attacker could use, across every program: those with a static
 * finding or an AI risk of medium or above. Riskiest first; each carries its
 * program's name.
 */
export function vulnerableFunctions(programs) {
  const all = programs.flatMap((p) => functionsOf(p).map((f) => ({ ...f, program: p.name })));
  const isVulnerable = (f) => f.findings.length > 0 || (RANK[f.ai?.risk] ?? 0) >= RANK.medium;
  const vulnerable = sortFunctions(all.filter(isVulnerable));
  const rest = all.filter((f) => !isVulnerable(f));
  return {
    vulnerable,
    rest,
    stats: {
      programs: programs.length,
      functions: all.length,
      entryPoints: all.filter((f) => f.entry).length,
      vulnerable: vulnerable.length,
      movesFunds: vulnerable.filter((f) => f.operations.some((o) => FUNDS.test(o))).length,
      drainPaths: programs.reduce((n, p) => n + drainPaths(p).length, 0),
      findings: all.reduce((n, f) => n + f.findings.length, 0),
    },
  };
}
