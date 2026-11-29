/**
 * GitHub Actions output for gate runs: a Markdown job summary and workflow
 * commands (::error / ::warning) that show as inline annotations on pull
 * requests. Annotations work without GitHub Advanced Security; SARIF upload
 * to code scanning needs it on private repositories.
 */
import { SEVERITIES } from '../finding.js';
import { TOOL_NAME, VERSION } from '../version.js';

const escapeData = (s) => String(s).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
const escapeProp = (s) => escapeData(s).replace(/:/g, '%3A').replace(/,/g, '%2C');
const escapeCell = (s) => String(s).replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');

/** Workflow commands: blocking findings as errors, the rest as warnings (max 50 each by GitHub). */
export function renderAnnotations(g) {
  const lines = [];
  g.findings.forEach((f, i) => {
    const level = i < g.blocking ? 'error' : 'warning';
    const props = [`title=${escapeProp(`${f.id} ${f.title} (${f.severity})`)}`];
    if (f.file && !f.file.startsWith('onchain://')) {
      props.unshift(`file=${escapeProp(f.file)}`);
      if (f.line) props.push(`line=${f.line}`);
    }
    lines.push(`::${level} ${props.join(',')}::${escapeData(`${f.message}\nFix: ${f.fix}`)}`);
  });
  return lines.join('\n') + (lines.length ? '\n' : '');
}

/** Markdown summary for $GITHUB_STEP_SUMMARY. */
export function renderGateMarkdown(g) {
  const pass = g.verdict === 'PASS';
  const out = [];
  out.push(`## ${pass ? '✅' : '⛔'} ${TOOL_NAME} security gate: ${g.verdict}`, '');
  out.push(pass
    ? `No findings at or above **${g.failOn}**.`
    : `**${g.blocking}** finding(s) at or above **${g.failOn}** block this change.`);
  out.push('');
  out.push(`| ${SEVERITIES.join(' | ')} | suppressed | files |`, `|${SEVERITIES.map(() => '---').join('|')}|---|---|`);
  out.push(`| ${SEVERITIES.map((s) => g.summary[s]).join(' | ')} | ${g.suppressed.length} | ${g.filesScanned} |`, '');
  if (g.findings.length) {
    out.push('| Severity | Rule | Location | Issue |', '|---|---|---|---|');
    for (const f of g.findings.slice(0, 100)) {
      const loc = f.file ? `\`${escapeCell(f.file)}${f.line ? `:${f.line}` : ''}\`` : 'on-chain';
      out.push(`| ${f.severity} | ${f.id} | ${loc} | ${escapeCell(f.title)}${f.ai ? ` (AI: ${f.ai.verdict.replace(/_/g, ' ')})` : ''} |`);
    }
    if (g.findings.length > 100) out.push('', `…and ${g.findings.length - 100} more in the JSON report.`);
    out.push('');
  }
  if (g.warnings.length) {
    out.push('<details><summary>Warnings</summary>', '', ...g.warnings.map((w) => `- ${escapeCell(w)}`), '', '</details>', '');
  }
  out.push(`<sub>${TOOL_NAME} ${VERSION} · engine: AST ${g.engine?.ast ?? 0} / heuristic ${g.engine?.regex ?? 0} file(s)${g.git?.commit ? ` · commit ${g.git.commit.slice(0, 12)}` : ''}</sub>`, '');
  return out.join('\n');
}
