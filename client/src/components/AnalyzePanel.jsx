import { useState } from 'react';
import { explainFiles, explainZip, scanFiles, scanZip } from '../lib/api.js';
import { SEVERITIES } from '../lib/findings.js';
import { SourcePicker, useSource } from './SourcePicker.jsx';
import { Results } from './Results.jsx';
import { VulnerableFunctions } from './VulnerableFunctions.jsx';
import { ProgramPanel } from './ProgramPanel.jsx';

/**
 * One place to analyze code: the scan (verdict + findings) and the
 * function-by-function vulnerability map run together on the same input.
 * Deployed programs are looked up by address.
 */
export function AnalyzePanel() {
  const [kind, setKind] = useState('code');
  const source = useSource();
  const [options, setOptions] = useState({ failOn: 'high', online: false, ai: false });
  const [status, setStatus] = useState({ busy: false, error: '' });
  const [result, setResult] = useState(null); // {scan, explain}

  const set = (k) => (e) => setOptions({ ...options, [k]: e.target.type === 'checkbox' ? e.target.checked : e.target.value });

  async function run() {
    setStatus({ busy: true, error: '' });
    setResult(null);
    try {
      // AI is used once, by the explainer; the scan itself stays static.
      const scanOpts = { ...options, ai: false };
      const [scan, explain] = await source.run(
        (files) => Promise.all([scanFiles(files, scanOpts), explainFiles(files, { ai: options.ai })]),
        (zip) => Promise.all([scanZip(zip, scanOpts), explainZip(zip, { ai: options.ai })]),
      );
      setResult({ scan, explain });
      setStatus({ busy: false, error: '' });
    } catch (err) {
      setStatus({ busy: false, error: err.message });
    }
  }

  return (
    <div className="panel">
      <div className="segmented big-seg" role="tablist" aria-label="What to analyze">
        {[['code', 'Code'], ['program', 'Deployed program']].map(([id, label]) => (
          <button key={id} type="button" role="tab" aria-selected={kind === id} className={kind === id ? 'on' : ''} onClick={() => setKind(id)}>{label}</button>
        ))}
      </div>

      {kind === 'program' ? <ProgramPanel /> : (
        <>
          <div className="card">
            <SourcePicker source={source} />
            <fieldset className="options">
              <legend>Options</legend>
              <label>Block at
                <select value={options.failOn} onChange={set('failOn')}>
                  {SEVERITIES.map((s) => <option key={s} value={s}>{s} and above</option>)}
                  <option value="none">never</option>
                </select>
              </label>
              <label className="check">
                <input type="checkbox" checked={options.online} onChange={set('online')} />
                Online advisories <span className="muted">(sends package names and versions to OSV.dev)</span>
              </label>
              <label className="check">
                <input type="checkbox" checked={options.ai} onChange={set('ai')} />
                Explain attack paths with AI <span className="muted">(sends redacted contract source to the provider in warden.config.json)</span>
              </label>
            </fieldset>
            <div className="row">
              <button type="button" className="primary" onClick={run} disabled={status.busy}>
                {status.busy ? (options.ai ? 'Analyzing… (AI can take a minute)' : 'Analyzing…') : 'Analyze'}
              </button>
              {status.error && <p className="error" role="alert">{status.error}</p>}
            </div>
          </div>

          {result && (
            <>
              {result.explain.warnings?.length > 0 && <ul className="warnings">{result.explain.warnings.map((w, i) => <li key={i}>{w}</li>)}</ul>}
              <VulnerableFunctions programs={result.explain.programs} ai={result.explain.ai} emptyHint="No Solana program code in this input; see the findings below." />
              <Results result={result.scan} title="analysis" />
            </>
          )}
        </>
      )}
    </div>
  );
}
