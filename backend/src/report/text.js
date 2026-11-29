import path from 'node:path';
import { SEVERITIES, summarize } from '../finding.js';
import { TOOL_NAME, VERSION } from '../version.js';

const ANSI = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  critical: '\x1b[1;35m',
  high: '\x1b[31m',
  medium: '\x1b[33m',
  low: '\x1b[36m',
  info: '\x1b[90m',
};

const VERDICT = {
  likely_true_positive: 'likely a real issue',
  likely_false_positive: 'likely a false positive',
  needs_review: 'needs manual review',
};

/** Lines describing a finding's AI triage (advisory), or [] when there is none. */
export function aiLines(f, c, indent = '    ') {
  if (!f.ai) return [];
  const sev = f.ai.suggested_severity !== f.severity ? `; suggests ${f.ai.suggested_severity}` : '';
  const out = [`${indent}${c('bold', 'AI')} ${c('dim', `(${f.ai.provider} ${f.ai.model}, advisory)`)}: ${VERDICT[f.ai.verdict] ?? f.ai.verdict}, ${f.ai.confidence} confidence${sev}`];
  out.push(`${indent}  ${f.ai.explanation}`);
  if (f.ai.exploit_scenario) out.push(`${indent}  Exploit: ${f.ai.exploit_scenario}`);
  const fix = f.ai.suggested_fix.split('\n');
  if (f.ai.suggested_fix.trim()) {
    out.push(`${indent}  Suggested fix:`);
    for (const l of fix.slice(0, 20)) out.push(c('dim', `${indent}  | ${l}`));
    if (fix.length > 20) out.push(c('dim', `${indent}  | … (${fix.length - 20} more lines in the JSON report)`));
  }
  return out;
}

/**
 * Compact PASS/BLOCKED summary for gate runs (`warden check`, `warden deploy`).
 * Blocking findings are shown in full; the rest as one line each.
 * @param {Awaited<ReturnType<typeof import('../gate.js').runCheck>>} g
 * @param {{color?: boolean, cwd?: string}} [opts]
 */
export function renderGateText(g, { color = false, cwd = process.cwd() } = {}) {
  const c = (style, s) => (color ? ANSI[style] + s + ANSI.reset : s);
  const rel = (p) => {
    const r = path.relative(cwd, p);
    return r && !r.startsWith('..') ? r.split(path.sep).join('/') : p;
  };
  const out = [];
  const label = g.gate === 'check' ? 'check' : `${g.gate} gate`;
  out.push(c('bold', `${TOOL_NAME} ${label}`) + c('dim', `  ${g.target}  fail-on: ${g.failOn}${g.online ? '  online' : ''}`));
  const counts = SEVERITIES.filter((s) => g.summary[s]).map((s) => c(s, `${g.summary[s]} ${s}`)).join(', ');
  out.push(c('dim', `  ${g.filesScanned} file(s) scanned, ${g.programs.length} program(s) checked, `) +
    `${g.summary.total} finding(s)${counts ? ` (${counts})` : ''}` +
    (g.suppressed.length ? c('dim', `, ${g.suppressed.length} suppressed`) : ''));
  if (g.ai?.mode === 'explain') out.push(c('dim', `  AI: ${g.ai.explained} program(s) explained by ${g.ai.provider} ${g.ai.model}${g.ai.failed ? `, ${g.ai.failed} failed` : ''} (advisory; the verdict is decided by the rules)`));
  else if (g.ai) out.push(c('dim', `  AI: ${g.ai.analyzed} finding(s) analyzed by ${g.ai.provider} ${g.ai.model}${g.ai.failed ? `, ${g.ai.failed} failed` : ''} (advisory; the verdict is decided by the rules)`));
  out.push('');

  const blocking = g.findings.filter((f, i) => i < g.blocking);
  for (const f of blocking) {
    out.push(`  ${c(f.severity, `[${f.severity.toUpperCase()}]`)} ${c('bold', f.id)} ${f.file}${f.line ? `:${f.line}` : ''}  ${f.title}`);
    out.push(`    ${f.message}`);
    out.push(`    ${c('bold', 'Fix:')} ${f.fix}`);
    out.push(...aiLines(f, c));
  }
  const rest = g.findings.slice(g.blocking);
  if (rest.length) {
    if (blocking.length) out.push('');
    out.push(c('dim', `  Below fail-on (${g.failOn}):`));
    for (const f of rest) {
      const note = f.ai ? `  (AI: ${VERDICT[f.ai.verdict] ?? f.ai.verdict})` : '';
      out.push(c('dim', `    [${f.severity}] ${f.id} ${f.file}${f.line ? `:${f.line}` : ''}  ${f.title}${note}`));
    }
  }
  if (blocking.length || rest.length) out.push('');
  if (g.explanation) {
    out.push(...explainBrief(g.explanation.programs, c));
    out.push('');
  }
  for (const w of g.warnings) out.push(c('medium', `  Warning: ${w}`));
  if (g.warnings.length) out.push('');

  if (g.verdict === 'PASS') {
    out.push(`${c('low', c('bold', 'PASS'))}  no findings at or above ${g.failOn}.`);
  } else {
    out.push(`${c('high', c('bold', 'BLOCKED'))}  ${g.blocking} finding(s) at or above ${g.failOn}.`);
  }
  if (g.reportPath) out.push(c('dim', `Report: ${rel(g.reportPath)}`));
  return out.join('\n') + '\n';
}

/**
 * Report for `warden program <address>`.
 * @param {import('../onchain.js').ProgramReport} r
 * @param {{color?: boolean}} [opts]
 */
export function renderProgramText(r, { color = false } = {}) {
  const c = (style, s) => (color ? ANSI[style] + s + ANSI.reset : s);
  const row = (k, v) => `  ${c('dim', k.padEnd(16))} ${v}`;
  let upgrade = 'no (immutable)';
  if (r.upgradeable) upgrade = r.authorityKind === 'wallet' ? c('medium', 'yes, by a single wallet key') : 'yes, by a PDA (program-controlled)';
  else if (r.loaderName === 'loader-v4' || r.loaderName === 'native' || r.loaderName === 'unknown') upgrade = 'not checked';

  const out = [c('bold', `${TOOL_NAME} ${VERSION}`) + c('dim', ' program check'), ''];
  out.push(row('Program', r.address));
  out.push(row('Network', `${r.network} (${r.rpc})`));
  out.push(row('Loader', `${r.loaderName} (${r.loader})`));
  out.push(row('Upgradeable', upgrade));
  if (r.authority) out.push(row('Authority', `${r.authority} (${r.authorityKind})`));
  if (r.programData) out.push(row('ProgramData', r.programData));
  if (r.lastDeploySlot !== null) out.push(row('Last deployed', `slot ${r.lastDeploySlot}${r.lastDeployTime ? ` (${r.lastDeployTime})` : ''}`));
  if (r.verifiedBuild) {
    const vb = r.verifiedBuild;
    out.push(row('Verified build', vb.isVerified ? `yes${vb.repoUrl ? ` (${vb.repoUrl})` : ''}` : 'no'));
  }
  out.push('');
  for (const f of r.findings) {
    out.push(`  ${c(f.severity, `[${f.severity.toUpperCase()}]`)} ${c('bold', f.id)} ${f.title}`);
    out.push(`    ${f.message}`);
    out.push(`    ${c('bold', 'Fix:')} ${f.fix}`);
    out.push('');
  }
  for (const w of r.warnings) out.push(c('medium', `Warning: ${w}`));
  if (r.warnings.length) out.push('');
  const counts = summarize(r.findings);
  out.push(`${c('bold', 'Summary:')} ${SEVERITIES.map((s) => c(counts[s] ? s : 'dim', `${counts[s]} ${s}`)).join(', ')} (total ${counts.total})`);
  return out.join('\n') + '\n';
}

/**
 * Human-readable report, grouped by file, with a severity summary.
 * @param {import('../scanner.js').ScanResult} result
 * @param {{color?: boolean}} [opts]
 */
export function renderText(result, { color = false } = {}) {
  const c = (style, s) => (color ? ANSI[style] + s + ANSI.reset : s);
  const out = [];

  out.push(c('bold', `${TOOL_NAME} ${VERSION}`) + c('dim', ` scanned ${result.filesScanned} file(s) in ${result.target}`));
  out.push('');

  if (result.findings.length === 0) {
    out.push('No findings.');
  } else {
    const byFile = new Map();
    for (const f of result.findings) {
      const key = f.file || '(on-chain)';
      if (!byFile.has(key)) byFile.set(key, []);
      byFile.get(key).push(f);
    }
    for (const [file, findings] of [...byFile].sort((a, b) => a[0].localeCompare(b[0]))) {
      out.push(c('bold', file));
      for (const f of findings.sort((a, b) => a.line - b.line)) {
        const loc = f.line ? `:${f.line}` : '';
        out.push(`  ${c(f.severity, `[${f.severity.toUpperCase()}]`)} ${c('bold', f.id)} ${f.title} ${c('dim', `(${file}${loc})`)}`);
        out.push(`    ${f.message}`);
        if (f.snippet) {
          for (const line of f.snippet.split('\n')) out.push(c('dim', `    ${line}`));
        }
        out.push(`    ${c('bold', 'Fix:')} ${f.fix}`);
        out.push(...aiLines(f, c));
        out.push('');
      }
    }
  }

  for (const w of result.warnings ?? []) out.push(c('medium', `Warning: ${w}`));
  if (result.warnings?.length) out.push('');

  if (result.skipped.length) {
    out.push(c('dim', `Skipped ${result.skipped.length} file(s):`));
    for (const s of result.skipped) out.push(c('dim', `  ${s.file}: ${s.reason}`));
    out.push('');
  }

  const counts = summarize(result.findings);
  const parts = SEVERITIES.map((s) => c(counts[s] ? s : 'dim', `${counts[s]} ${s}`));
  out.push(`${c('bold', 'Summary:')} ${parts.join(', ')} (total ${counts.total})`);
  return out.join('\n') + '\n';
}

// ---------------------------------------------------------------------------
// Contract explanations (warden explain, and the AI section of a gate run)
// ---------------------------------------------------------------------------

const sevTag = (c, s) => c(s, `[${s.toUpperCase()}]`);
const rank = (s) => SEVERITIES.length - SEVERITIES.indexOf(s);

/** A few lines per program: risk, the riskiest functions and every draining path. */
function explainBrief(programs, c) {
  const out = [];
  for (const p of programs) {
    const e = p.explanation;
    if (!e) continue;
    out.push(`  ${c('bold', 'AI attack-surface map:')} ${p.name} ${sevTag(c, e.overallRisk)} ${c('dim', '(advisory)')}`);
    const risky = e.functions.filter((f) => f.ai && rank(f.ai.risk) >= rank('medium')).sort((a, b) => rank(b.ai.risk) - rank(a.ai.risk));
    for (const f of risky.slice(0, 5)) {
      const drains = f.ai.attack_paths.filter((a) => a.drains_funds);
      out.push(`    ${sevTag(c, f.ai.risk)} ${f.name}  ${f.file}:${f.line}${drains.length ? c('high', `  ${drains.length} path(s) can drain funds`) : ''}`);
    }
    if (risky.length > 5) out.push(c('dim', `    … ${risky.length - 5} more`));
    for (const ch of e.exploitChains.filter((x) => x.drains_funds)) out.push(`    ${c('high', 'Drain chain:')} ${ch.title} (${ch.functions.join(' -> ')})`);
  }
  if (out.length) out.push(c('dim', '    Full explanation: warden explain (or the JSON report)'));
  return out;
}

/**
 * Report for `warden explain`: every function of every program, with the AI
 * explanation when there is one and the static map otherwise.
 * @param {{programs: object[], ai: object|null, warnings: string[]}} r
 * @param {{color?: boolean}} [opts]
 */
export function renderExplainText(r, { color = false } = {}) {
  const c = (style, s) => (color ? ANSI[style] + s + ANSI.reset : s);
  const out = [c('bold', `${TOOL_NAME} ${VERSION}`) + c('dim', ' contract explanation')];
  if (r.ai) out.push(c('dim', `AI: ${r.ai.provider} ${r.ai.model}, ${r.ai.explained} program(s) explained${r.ai.failed ? `, ${r.ai.failed} failed` : ''}. Advisory: verify every path before acting on it.`));
  else out.push(c('dim', 'Static map only (AI off). Run with --ai to have the configured model explain each function and its attack paths.'));
  out.push('');
  if (!r.programs.length) out.push('No Solana program code found.');

  for (const p of r.programs) {
    const e = p.explanation;
    out.push(`${c('bold', `Program ${p.name}`)} ${c('dim', `(${p.framework}, ${p.root})`)}${e ? ` ${sevTag(c, e.overallRisk)}` : ''}`);
    if (e) out.push(...wrap(e.summary, '  '));
    out.push('');
    for (const f of p.functions) {
      const a = f.ai;
      out.push(`  ${a ? sevTag(c, a.risk) + ' ' : ''}${c('bold', f.name)}${f.entry ? '' : c('dim', ' (helper)')}  ${c('dim', `${f.file}:${f.line}`)}`);
      if (a) {
        out.push(`    ${c('bold', 'Does:')} ${a.purpose}`);
        out.push(`    ${c('bold', 'Who can call:')} ${a.who_can_call}`);
        out.push(`    ${c('bold', 'Funds moved:')} ${a.funds_moved}`);
        for (const path of a.attack_paths) {
          const tag = path.drains_funds ? c('high', 'DRAINS FUNDS') : c('medium', 'attack path');
          out.push(`    ${tag} ${c('bold', path.title)} ${c('dim', `(${path.confidence} confidence${path.related_rules.length ? `; ${path.related_rules.join(', ')}` : ''})`)}`);
          if (path.preconditions) out.push(`      Needs: ${path.preconditions}`);
          path.steps.forEach((s, i) => out.push(`      ${i + 1}. ${s}`));
          out.push(`      Impact: ${path.impact}`);
        }
        if (a.safeguards.length) out.push(`    ${c('bold', 'Safeguards:')} ${a.safeguards.join('; ')}`);
        for (const rec of a.recommendations) out.push(`    ${c('bold', 'Fix:')} ${rec}`);
      } else {
        out.push(c('dim', `    ${f.operations.length ? f.operations.join(', ') : 'no fund-moving operations detected'}; signers: ${f.signerChecks.length ? f.signerChecks.join(', ') : 'none detected'}`));
        if (f.accounts.length) out.push(c('dim', `    accounts: ${f.accounts.map((x) => x.name + (x.signer ? ' (signer)' : '') + (x.mutable ? ' (mut)' : '')).join(', ')}`));
        if (e) out.push(c('dim', '    (not covered by the AI answer)'));
      }
      for (const x of f.findings) out.push(`    ${sevTag(c, x.severity)} ${x.id} line ${x.line}: ${x.message}`);
      out.push('');
    }
    if (e?.exploitChains.length) {
      out.push(`  ${c('bold', 'Exploit chains')}`);
      for (const ch of e.exploitChains) {
        out.push(`    ${ch.drains_funds ? c('high', 'DRAINS FUNDS') : c('medium', 'chain')} ${c('bold', ch.title)} ${c('dim', `(${ch.functions.join(' -> ')}; ${ch.confidence} confidence)`)}`);
        ch.steps.forEach((s, i) => out.push(`      ${i + 1}. ${s}`));
        out.push(`      Impact: ${ch.impact}`);
      }
      out.push('');
    }
    if (e?.walletRisks.length) {
      out.push(`  ${c('bold', 'Wallet risks')}`);
      for (const w of e.walletRisks) out.push(`    - ${w}`);
      out.push('');
    }
    if (e?.unmatched.length) out.push(c('dim', `  The AI also described ${e.unmatched.length} function(s) not in the static map (ignored): ${e.unmatched.map((u) => u.name).join(', ')}`), '');
  }
  for (const w of r.warnings) out.push(c('medium', `Warning: ${w}`));
  return out.join('\n') + '\n';
}

function wrap(text, indent, width = 100) {
  const lines = [];
  let line = '';
  for (const word of String(text).split(/\s+/)) {
    if (line && (indent + line + ' ' + word).length > width) {
      lines.push(indent + line);
      line = word;
    } else line = line ? `${line} ${word}` : word;
  }
  if (line) lines.push(indent + line);
  return lines;
}
