/**
 * Opt-in (--online) advisory lookup against OSV.dev.
 *
 * Privacy: only ecosystem, package name and version are sent. Nothing about
 * the project (paths, file contents, repository names) leaves the machine.
 *
 * Flow: POST /v1/querybatch (returns advisory IDs per package), then
 * GET /v1/vulns/{id} for each unique ID to get summary, severity and fixes.
 * Network failures never fail the scan; they come back as warnings.
 */
import { makeFinding } from './finding.js';
import { rules as packageRules, KNOWN_ADVISORIES } from './rules/packages.js';

export const OSV_API = 'https://api.osv.dev/v1';
const BATCH_SIZE = 500; // OSV allows up to 1000 queries per batch
const DETAIL_CONCURRENCY = 8;
const PKG011 = packageRules.find((r) => r.id === 'PKG011');

/**
 * @typedef {{ecosystem: 'npm'|'crates.io', name: string, version: string}} PackageRef
 * @typedef {{ecosystem: 'npm'|'crates.io', name: string, version: string, file: string, line: number}} DepLocation
 */

async function postJson(fetchImpl, url, body, timeoutMs) {
  const res = await fetchImpl(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'user-agent': 'warden' },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!res.ok) throw new Error(`${url} returned HTTP ${res.status}`);
  return res.json();
}

async function getJson(fetchImpl, url, timeoutMs) {
  const res = await fetchImpl(url, { headers: { 'user-agent': 'warden' }, signal: AbortSignal.timeout(timeoutMs) });
  if (!res.ok) throw new Error(`${url} returned HTTP ${res.status}`);
  return res.json();
}

async function mapLimit(items, limit, fn) {
  const out = new Array(items.length);
  let next = 0;
  const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (next < items.length) {
      const i = next++;
      out[i] = await fn(items[i]);
    }
  });
  await Promise.all(workers);
  return out;
}

/**
 * Query OSV for a list of packages.
 * @param {PackageRef[]} packages
 * @param {{fetch?: typeof fetch, timeoutMs?: number, api?: string}} [opts]
 * @returns {Promise<{vulns: Map<string, object[]>, warnings: string[]}>}  keyed by "ecosystem|name|version"
 */
export async function queryOsv(packages, { fetch: fetchImpl = globalThis.fetch, timeoutMs = 15000, api = OSV_API } = {}) {
  const warnings = [];
  const vulns = new Map();
  if (typeof fetchImpl !== 'function') {
    return { vulns, warnings: ['OSV lookup skipped: fetch is not available in this Node.js version.'] };
  }

  const unique = [...new Map(packages.map((p) => [`${p.ecosystem}|${p.name}|${p.version}`, p])).values()];
  const idsByKey = new Map();
  try {
    for (let i = 0; i < unique.length; i += BATCH_SIZE) {
      const chunk = unique.slice(i, i + BATCH_SIZE);
      const body = { queries: chunk.map((p) => ({ package: { name: p.name, ecosystem: p.ecosystem }, version: p.version })) };
      const data = await postJson(fetchImpl, `${api}/querybatch`, body, timeoutMs);
      const results = Array.isArray(data?.results) ? data.results : [];
      chunk.forEach((p, j) => {
        const ids = (results[j]?.vulns ?? []).map((v) => v.id).filter(Boolean);
        if (ids.length) idsByKey.set(`${p.ecosystem}|${p.name}|${p.version}`, ids);
        if (results[j]?.next_page_token) warnings.push(`OSV returned more results than one page for ${p.name}@${p.version}; only the first page was used.`);
      });
    }
  } catch (err) {
    return { vulns, warnings: [`OSV lookup failed (${err.name === 'TimeoutError' ? 'timed out' : err.message}); online advisories were skipped.`] };
  }

  const allIds = [...new Set([...idsByKey.values()].flat())];
  const details = new Map();
  await mapLimit(allIds, DETAIL_CONCURRENCY, async (id) => {
    try {
      details.set(id, await getJson(fetchImpl, `${api}/vulns/${encodeURIComponent(id)}`, timeoutMs));
    } catch (err) {
      details.set(id, { id, summary: '(details unavailable)' });
      warnings.push(`Could not fetch details for ${id}: ${err.message}`);
    }
  });

  for (const [key, ids] of idsByKey) vulns.set(key, ids.map((id) => details.get(id)));
  return { vulns, warnings };
}

/**
 * Map an OSV record to our severity scale.
 * MAL-* (malicious package) is critical; otherwise the GitHub severity label
 * if present; RUSTSEC "informational" notices are low; everything else medium.
 * CVSS vectors are not scored.
 */
export function mapOsvSeverity(vuln) {
  if (/^MAL-/.test(vuln.id ?? '')) return 'critical';
  const label = String(vuln.database_specific?.severity ?? '').toUpperCase();
  if (label === 'CRITICAL') return 'critical';
  if (label === 'HIGH') return 'high';
  if (label === 'MODERATE' || label === 'MEDIUM') return 'medium';
  if (label === 'LOW') return 'low';
  if ((vuln.affected ?? []).some((a) => a.database_specific?.informational)) return 'low';
  return 'medium';
}

/** First "fixed" version OSV lists for this package, or null. */
export function fixedVersion(vuln, ecosystem, name) {
  for (const a of vuln.affected ?? []) {
    if (a.package?.ecosystem !== ecosystem || a.package?.name !== name) continue;
    for (const r of a.ranges ?? []) {
      const fixed = (r.events ?? []).find((e) => e.fixed)?.fixed;
      if (fixed && r.type !== 'GIT') return fixed;
    }
  }
  return null;
}

/**
 * Look up every dependency and turn hits into PKG011 findings. Advisories
 * already reported offline (PKG001/007/008, matched by ID or alias) and aliases
 * of an advisory already reported for the same location are skipped.
 *
 * @param {DepLocation[]} deps
 * @param {import('./finding.js').Finding[]} existing  findings from offline rules
 * @param {Parameters<typeof queryOsv>[1]} [opts]
 */
export async function osvFindings(deps, existing, opts) {
  const { vulns, warnings } = await queryOsv(deps, opts);
  const offlineIds = new Set();
  for (const adv of KNOWN_ADVISORIES) {
    if (existing.some((f) => f.id === adv.rule)) adv.ids.forEach((id) => offlineIds.add(id));
  }

  const findings = [];
  for (const dep of deps) {
    const list = vulns.get(`${dep.ecosystem}|${dep.name}|${dep.version}`);
    if (!list) continue;
    const reported = new Set(offlineIds);
    for (const v of list) {
      const names = [v.id, ...(v.aliases ?? [])];
      if (names.some((n) => reported.has(n))) continue;
      names.forEach((n) => reported.add(n));
      const fixed = fixedVersion(v, dep.ecosystem, dep.name);
      findings.push(makeFinding(PKG011, {
        file: dep.file,
        line: dep.line,
        severity: mapOsvSeverity(v),
        message: `${dep.name}@${dep.version}: ${v.id}${v.aliases?.length ? ` (${v.aliases.join(', ')})` : ''}: ${v.summary ?? 'see advisory'}. https://osv.dev/vulnerability/${v.id}`,
        fix: fixed ? `Upgrade ${dep.name} to ${fixed} or later.` : 'No fixed version is listed; see the advisory for mitigations or replace the package.',
      }));
    }
  }
  return { findings, warnings };
}
