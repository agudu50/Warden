/** Thin wrappers over the Warden API (same origin as the dashboard). */

async function request(path, init) {
  let res;
  try {
    res = await fetch(path, init);
  } catch {
    throw new Error('Cannot reach the Warden server. Is `warden serve` running?');
  }
  let body = null;
  try {
    body = await res.json();
  } catch {
    // non-JSON error page
  }
  if (!res.ok) {
    // The dev server's proxy answers 502/504 when the Warden API behind it isn't running.
    if (!body?.error && (res.status === 502 || res.status === 504)) {
      throw new Error('The Warden API is not running. Restart "npm run dev" (it starts the API), or run "node backend/bin/warden.js serve".');
    }
    throw new Error(body?.error ?? `Request failed (HTTP ${res.status})`);
  }
  return body;
}

export const getHealth = () => request('/api/health');
export const getRules = () => request('/api/rules');
export const getReports = () => request('/api/reports');
export const getReport = (name) => request(`/api/reports/${encodeURIComponent(name)}`);

export function scanFiles(files, options) {
  return request('/api/scan', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ files, options }),
  });
}

export function scanZip(file, options) {
  const qs = new URLSearchParams({ failOn: options.failOn, online: options.online ? '1' : '0', ai: options.ai ? '1' : '0' });
  return request(`/api/scan?${qs}`, { method: 'POST', headers: { 'content-type': 'application/zip' }, body: file });
}

/** Function-by-function attack-surface map; `ai` asks the configured model to explain it. */
export function explainFiles(files, { ai }) {
  return request('/api/explain', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ files, options: { ai } }),
  });
}

export function explainZip(file, { ai }) {
  return request(`/api/explain?${new URLSearchParams({ ai: ai ? '1' : '0' })}`, { method: 'POST', headers: { 'content-type': 'application/zip' }, body: file });
}

/** Unsigned record_attestation transaction for a saved audit report. */
export function prepareAttestation(wallet, report, network) {
  return request('/api/attest/prepare', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ wallet, report, network }),
  });
}

export const getAttestations = (wallet, network) => request(`/api/attestations?${new URLSearchParams({ wallet, network })}`);
export const getSignatureStatus = (signature, network) => request(`/api/attest/status?${new URLSearchParams({ signature, network })}`);

export const getHistory = () => request('/api/history');
export const getHistoryReport = (name) => request(`/api/history/reports/${encodeURIComponent(name)}`);
export const getHistoryExplanation = (id) => request(`/api/history/explanations/${encodeURIComponent(id)}`);

/** The served project's contracts, function by function; `ai` asks the configured model for attack paths. */
export function explainProject({ ai = false } = {}) {
  return request('/api/project/explain', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ ai }) });
}

export function checkProject(options) {
  return request('/api/check', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(options),
  });
}

export function checkProgram(address, { network, verify }) {
  const qs = new URLSearchParams({ network, verify: verify ? '1' : '0' });
  return request(`/api/program/${encodeURIComponent(address.trim())}?${qs}`);
}

/** Save text as a file in the browser. */
export function download(filename, text, type = 'application/json') {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
