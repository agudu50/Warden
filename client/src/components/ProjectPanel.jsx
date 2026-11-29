import { useEffect, useState } from 'react';
import { getReport, getReports } from '../lib/api.js';
import { subscribeProject } from '../lib/live.js';
import { Results } from './Results.jsx';
import { AttestCard } from './AttestCard.jsx';

function formatTime(iso) {
  try {
    return new Date(iso).toLocaleString();
  } catch {
    return iso;
  }
}

/** Browse the project's audit trail and attest runs. (The gate itself runs from the Dashboard's Run check.) */
export function ProjectPanel() {
  const [status, setStatus] = useState({ busy: false, error: '' });
  const [result, setResult] = useState(null);
  const [reports, setReports] = useState({ loading: true, list: [], dir: '', error: '' });
  const [viewing, setViewing] = useState('');

  async function loadReports() {
    try {
      const r = await getReports();
      setReports({ loading: false, list: r.reports, dir: r.dir, error: '' });
    } catch (err) {
      setReports({ loading: false, list: [], dir: '', error: err.message });
    }
  }
  useEffect(() => {
    loadReports();
    // New runs (warden check, pre-push, CI, deploy) appear without a refresh.
    return subscribeProject((kinds) => { if (kinds.includes('reports')) loadReports(); });
  }, []);

  async function open(name) {
    setStatus({ busy: true, error: '' });
    try {
      setResult(await getReport(name));
      setViewing(name);
      setStatus({ busy: false, error: '' });
    } catch (err) {
      setStatus({ busy: false, error: err.message });
    }
  }

  return (
    <div className="panel">
      {status.error && <p className="error" role="alert">{status.error}</p>}

      {result && (
        <>
          {viewing && <p className="muted">Audit report <code>{viewing}</code></p>}
          <Results result={result} title={viewing ? 'report' : 'check'} />
        </>
      )}

      <div className="card">
        <h2>Audit trail</h2>
        {reports.loading ? <p className="muted">Loading…</p> : reports.error ? <p className="error">{reports.error}</p> : reports.list.length === 0 ? (
          <p className="muted">No reports yet in <code>{reports.dir}</code>. Every check, deploy and pre-push run adds one.</p>
        ) : (
          <div className="table-wrap">
            <table className="reports">
              <thead><tr><th>When</th><th>Gate</th><th>Verdict</th><th>Findings</th><th>Commit</th><th>Deploy</th></tr></thead>
              <tbody>
                {reports.list.map((r) => (
                  <tr key={r.name} onClick={() => !r.error && open(r.name)} tabIndex={0} onKeyDown={(e) => e.key === 'Enter' && open(r.name)} className={viewing === r.name ? 'selected' : ''}>
                    <td data-label="When">{r.error ? r.name : formatTime(r.timestamp)}</td>
                    <td data-label="Gate">{r.gate ?? '-'}</td>
                    <td data-label="Verdict">{r.verdict ? <span className={`pill ${r.verdict === 'PASS' ? 'pass' : 'blocked'}`}>{r.verdict}</span> : <span className="muted">{r.error}</span>}</td>
                    <td data-label="Findings">{r.summary ? `${r.summary.total} (${r.summary.critical} crit, ${r.summary.high} high)` : '-'}</td>
                    <td data-label="Commit">{r.git ? <code>{r.git.commit.slice(0, 8)}{r.git.dirty ? '*' : ''}</code> : '-'}</td>
                    <td data-label="Deploy">{r.deploy ? (r.deploy.ran ? `ran, exit ${r.deploy.exitCode ?? '?'}` : 'not run') : '-'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <AttestCard reports={reports.list} />
    </div>
  );
}
