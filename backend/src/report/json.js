import { summarize } from '../finding.js';
import { TOOL_NAME, VERSION } from '../version.js';

/**
 * Machine-readable report. `schemaVersion` changes only on breaking changes.
 * @param {import('../scanner.js').ScanResult} result
 */
export function renderJson(result) {
  const report = {
    schemaVersion: 1,
    tool: { name: TOOL_NAME, version: VERSION },
    target: result.target,
    filesScanned: result.filesScanned,
    engine: result.engine,
    summary: summarize(result.findings),
    findings: result.findings,
    skipped: result.skipped,
    warnings: result.warnings ?? [],
  };
  return JSON.stringify(report, null, 2) + '\n';
}

/**
 * JSON report for `warden program <address>`.
 * @param {import('../onchain.js').ProgramReport} r
 */
export function renderProgramJson(r) {
  const { findings, warnings, ...program } = r;
  return JSON.stringify({
    schemaVersion: 1,
    tool: { name: TOOL_NAME, version: VERSION },
    program,
    summary: summarize(findings),
    findings,
    warnings,
  }, null, 2) + '\n';
}
