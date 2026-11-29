import { useEffect, useState } from 'react';
import { getHistory, getHistoryExplanation, getHistoryReport } from '../lib/api.js';
import { explorerUrl, shortAddress } from '../lib/wallet.js';
import { Results, SeverityBadge } from './Results.jsx';
import { Explanation } from './Explanation.jsx';

const when = (iso) => (iso ? new Date(iso).toLocaleString() : '-');

/** Gate runs, AI explanations and attestations stored in the history database (Neon). */
export function HistoryPanel({ compact = false }) {
  const [state, setState] = useState({ loading: true, error: '', data: null });
  const [open, setOpen] = useState(null); // {kind, title, data}

  async function load() {
    setState((s) => ({ ...s, loading: true, error: '' }));
    try {
      setState({ loading: false, error: '', data: await getHistory() });
    } catch (err) {
      setState({ loading: false, error: err.message, data: null });
    }
  }
  useEffect(() => { load(); }, []);

  async function show(kind, id, title) {
    try {
      const data = kind === 'report' ? await getHistoryReport(id) : await getHistoryExplanation(id);
      setOpen({ kind, title, data });
    } catch (err) {
      setState((s) => ({ ...s, error: err.message }));
    }
  }

  const d = state.data;
  if (state.loading && !d) return <div className="panel"><div className="card muted">Loading history…</div></div>;
  if (d && !d.enabled && compact) {
    return (
      <p className="muted small db-off">History database off: set <code>"database": {'{'} "enabled": true {'}'}</code> in <code>warden.config.json</code> to keep runs, AI explanations and attestations in Postgres (e.g. Neon).</p>
    );
  }
  if (d && !d.enabled) {
    return (
      <div className="panel">
        <div className="card">
          <h2>History</h2>
          <p>The history database is off. To keep every gate run, AI explanation and attestation in Postgres (for example Neon):</p>
          <ol>
            <li>Add <code>"database": {'{'} "enabled": true {'}'}</code> to <code>warden.config.json</code>.</li>
            <li>Put <code>DATABASE_URL</code> (pooled) and <code>DATABASE_URL_UNPOOLED</code> (direct) in the environment or a git-ignored <code>.env</code> next to the config.</li>
            <li>Run <code>warden db migrate</code>, then <code>warden db push</code> to upload existing reports.</li>
          </ol>
        </div>
      </div>
    );
  }

  return (
    <div className="panel">
      <div className="card">
        <div className="row wrap" style={{ marginTop: 0 }}>
          <h2 className="grow" style={{ margin: 0 }}>{compact ? 'Database history' : 'History'}</h2>
          <button type="button" onClick={load} disabled={state.loading}>Refresh</button>
        </div>
        {d && <p className="muted small">Stored in <code>{d.where}</code></p>}
        {state.error && <p className="error" role="alert">{state.error}</p>}
        {d && (
          <div className="tiles">
            <div className="tile"><span className="tile-num">{d.stats.runs}</span><span className="muted small">gate runs</span></div>
            <div className="tile"><span className="tile-num">{d.stats.runs ? Math.round(((d.stats.runs - d.stats.blocked) / d.stats.runs) * 100) : 0}%</span><span className="muted small">passed</span></div>
            <div className="tile"><span className="tile-num">{d.stats.blocked30d}</span><span className="muted small">blocked, last 30 days</span></div>
            <div className="tile"><span className="tile-num small-num">{d.stats.lastBlocked ? when(d.stats.lastBlocked) : 'never'}</span><span className="muted small">last blocked</span></div>
          </div>
        )}
      </div>

      {open && (
        <div className="card">
          <div className="row" style={{ marginTop: 0 }}>
            <strong className="grow">{open.title}</strong>
            <button type="button" onClick={() => setOpen(null)}>Close</button>
          </div>
          {open.kind === 'report' ? <Results result={open.data} title="history" /> : <Explanation programs={open.data.programs} ai={open.data.ai} />}
        </div>
      )}

      {d && !compact && (
        <div className="card">
          <h2>Gate runs</h2>
          {d.reports.length === 0 ? <p className="muted">No runs stored yet. Run <code>warden check</code>, or <code>warden db push</code> for existing reports.</p> : (
            <div className="table-wrap">
              <table className="reports">
                <thead><tr><th>When</th><th>Gate</th><th>Verdict</th><th>Findings</th><th>Commit</th><th>Deploy</th></tr></thead>
                <tbody>
                  {d.reports.map((r) => (
                    <tr key={r.name} tabIndex={0} onClick={() => show('report', r.name, `Run ${when(r.ranAt)}`)} onKeyDown={(e) => e.key === 'Enter' && show('report', r.name, `Run ${when(r.ranAt)}`)}>
                      <td data-label="When">{when(r.ranAt)}</td>
                      <td data-label="Gate">{r.gate}</td>
                      <td data-label="Verdict"><span className={`pill ${r.verdict === 'PASS' ? 'pass' : 'blocked'}`}>{r.verdict}</span></td>
                      <td data-label="Findings">{r.summary.total} ({r.summary.critical} crit, {r.summary.high} high)</td>
                      <td data-label="Commit">{r.git ? <code>{r.git.commit.slice(0, 8)}{r.git.dirty ? '*' : ''}</code> : '-'}</td>
                      <td data-label="Deploy">{r.deploy ? (r.deploy.ran ? `ran, exit ${r.deploy.exitCode ?? '?'}` : 'not run') : '-'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {d && (
        <div className="card">
          <h2>AI explanations</h2>
          {d.explanations.length === 0 ? <p className="muted">None stored yet. They're saved when you explain a contract with AI.</p> : (
            <ul className="attest-list">
              {d.explanations.map((x) => (
                <li key={x.id}>
                  <span className="muted small">{when(x.createdAt)}</span>
                  {x.overallRisk && <SeverityBadge severity={x.overallRisk} />}
                  <span className="small">{x.programs} program(s){x.drainPaths ? <strong className="warn">, {x.drainPaths} draining path(s)</strong> : ''}</span>
                  <span className="muted small">{x.provider} {x.model}</span>
                  <button type="button" onClick={() => show('explanation', x.id, `Explanation ${when(x.createdAt)}`)}>Open</button>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}

      {d && (
        <div className="card">
          <h2>Attestations of these runs</h2>
          {d.attestations.length === 0 ? <p className="muted">None yet. Attest a report from the Project gate tab.</p> : (
            <ul className="attest-list">
              {d.attestations.map((a) => (
                <li key={`${a.network}:${a.address}`}>
                  <span className="muted small">{when(a.createdAt)}</span>
                  <code>{a.report}</code>
                  <span className="small">by {shortAddress(a.scanner)} on {a.network}</span>
                  <a href={explorerUrl('address', a.address, a.network)} target="_blank" rel="noreferrer noopener">explorer</a>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </div>
  );
}
