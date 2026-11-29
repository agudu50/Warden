import { useState } from 'react';
import { checkProgram, download } from '../lib/api.js';
import { SeverityBadge } from './Results.jsx';

const NETWORKS = ['mainnet', 'devnet', 'testnet', 'localnet'];

function upgradeText(r) {
  if (r.upgradeable) return r.authorityKind === 'wallet' ? 'Yes, by a single wallet key' : 'Yes, by a PDA (program-controlled)';
  if (['loader-v4', 'native', 'unknown'].includes(r.loaderName)) return 'Not checked';
  return 'No (immutable)';
}

export function ProgramPanel() {
  const [address, setAddress] = useState('');
  const [network, setNetwork] = useState('mainnet');
  const [verify, setVerify] = useState(false);
  const [status, setStatus] = useState({ busy: false, error: '' });
  const [report, setReport] = useState(null);

  async function run(e) {
    e.preventDefault();
    setStatus({ busy: true, error: '' });
    setReport(null);
    try {
      setReport(await checkProgram(address, { network, verify }));
      setStatus({ busy: false, error: '' });
    } catch (err) {
      setStatus({ busy: false, error: err.message });
    }
  }

  return (
    <div className="panel">
      <form className="card" onSubmit={run}>
        <h2>Deployed program</h2>
        <p className="muted">Reads the program and its ProgramData header over Solana RPC. It shows who can upgrade the program and, optionally, whether a verified build exists.</p>
        <div className="row wrap">
          <input className="grow mono" placeholder="Program address" value={address} onChange={(e) => setAddress(e.target.value)} aria-label="Program address" required spellCheck="false" />
          <select value={network} onChange={(e) => setNetwork(e.target.value)} aria-label="Network">
            {NETWORKS.map((n) => <option key={n} value={n}>{n}</option>)}
          </select>
          <label className="check"><input type="checkbox" checked={verify} onChange={(e) => setVerify(e.target.checked)} /> Verified build <span className="muted">(asks verify.osec.io)</span></label>
          <button type="submit" className="primary" disabled={status.busy}>{status.busy ? 'Checking…' : 'Check'}</button>
        </div>
        {status.error && <p className="error" role="alert">{status.error}</p>}
      </form>

      {report && (
        <div className="card">
          <dl className="facts">
            <dt>Program</dt><dd className="mono">{report.address}</dd>
            <dt>Network</dt><dd>{report.network} <span className="muted">({report.rpc})</span></dd>
            <dt>Loader</dt><dd>{report.loaderName}</dd>
            <dt>Upgradeable</dt><dd className={report.authorityKind === 'wallet' ? 'warn' : ''}>{upgradeText(report)}</dd>
            {report.authority && <><dt>Authority</dt><dd className="mono">{report.authority} <span className="muted">({report.authorityKind})</span></dd></>}
            {report.programData && <><dt>ProgramData</dt><dd className="mono">{report.programData}</dd></>}
            {report.lastDeploySlot !== null && <><dt>Last deployed</dt><dd>slot {report.lastDeploySlot}{report.lastDeployTime ? ` · ${new Date(report.lastDeployTime).toLocaleString()}` : ''}</dd></>}
            {report.verifiedBuild && <><dt>Verified build</dt><dd>{report.verifiedBuild.isVerified ? `Yes${report.verifiedBuild.repoUrl ? ` (${report.verifiedBuild.repoUrl})` : ''}` : 'No'}</dd></>}
          </dl>
          {report.findings.map((f) => (
            <div key={f.id} className="finding-card">
              <p><SeverityBadge severity={f.severity} /> <code>{f.id}</code> <strong>{f.title}</strong></p>
              <p>{f.message}</p>
              <p className="muted">Fix: {f.fix}</p>
            </div>
          ))}
          {report.warnings.length > 0 && <ul className="warnings">{report.warnings.map((w, i) => <li key={i}>{w}</li>)}</ul>}
          <div className="downloads">
            <button type="button" onClick={() => download(`warden-program-${report.address}.json`, JSON.stringify(report, null, 2))}>Download JSON</button>
          </div>
        </div>
      )}
    </div>
  );
}
