import { useMemo, useState } from 'react';
import {
  SEVERITIES, VERDICT_LABELS, filterFindings, sortFindings, parseSnippet, countBySeverity, categoriesOf, findingKey,
} from '../lib/findings.js';
import { download } from '../lib/api.js';
import { Explanation } from './Explanation.jsx';

export function SeverityBadge({ severity }) {
  return <span className={`badge sev-${severity}`}>{severity}</span>;
}

export function Snippet({ snippet }) {
  const lines = parseSnippet(snippet);
  if (!lines.length) return null;
  return (
    <pre className="snippet" aria-label="Code snippet">
      {lines.map((l, i) => (
        <span key={i} className={l.highlight ? 'snippet-line hl' : 'snippet-line'}>
          <span className="ln">{l.line ?? ''}</span>
          <span className="code">{l.text || ' '}</span>
        </span>
      ))}
    </pre>
  );
}

export function AiBlock({ ai, severity }) {
  if (!ai) return null;
  return (
    <section className="ai-block" aria-label="AI analysis">
      <header>
        <strong>AI analysis</strong>
        <span className={`verdict v-${ai.verdict}`}>{VERDICT_LABELS[ai.verdict] ?? ai.verdict}</span>
        <span className="muted">{ai.confidence} confidence · {ai.provider} {ai.model}</span>
        {ai.suggested_severity !== severity && <span className="muted">suggests <SeverityBadge severity={ai.suggested_severity} /></span>}
      </header>
      <p>{ai.explanation}</p>
      {ai.exploit_scenario && <p><strong>Exploit: </strong>{ai.exploit_scenario}</p>}
      {ai.suggested_fix?.trim() && (
        <>
          <p className="label">Suggested fix</p>
          <pre className="fix-code">{ai.suggested_fix}</pre>
        </>
      )}
      <p className="advisory">Advisory only: AI output never changes the PASS/BLOCKED verdict.</p>
    </section>
  );
}

export function FindingDetail({ finding }) {
  if (!finding) return <div className="detail empty">Select a finding to see the code, the fix and the AI analysis.</div>;
  return (
    <article className="detail" aria-live="polite">
      <header>
        <SeverityBadge severity={finding.severity} />
        <code className="rule-id">{finding.id}</code>
        <h3>{finding.title}</h3>
      </header>
      <p className="location">{finding.file || 'on-chain'}{finding.line ? `:${finding.line}` : ''} · {finding.category}</p>
      <p>{finding.message}</p>
      <Snippet snippet={finding.snippet} />
      <p className="label">Fix</p>
      <p>{finding.fix}</p>
      {finding.suppressedBy && <p className="muted">Suppressed by {finding.suppressedBy}</p>}
      <AiBlock ai={finding.ai} severity={finding.severity} />
    </article>
  );
}

function SortHeader({ label, k, sort, setSort }) {
  const active = sort.key === k;
  const next = () => setSort({ key: k, dir: active && sort.dir === 'asc' ? 'desc' : 'asc' });
  return (
    <th aria-sort={active ? (sort.dir === 'asc' ? 'ascending' : 'descending') : 'none'}>
      <button type="button" className="th-btn" onClick={next}>
        {label}{active ? (sort.dir === 'asc' ? ' ▲' : ' ▼') : ''}
      </button>
    </th>
  );
}

export function FindingsTable({ findings, selected, onSelect }) {
  const [sevFilter, setSevFilter] = useState(() => new Set());
  const [query, setQuery] = useState('');
  const [category, setCategory] = useState('');
  const [aiVerdict, setAiVerdict] = useState('');
  const [sort, setSort] = useState({ key: 'severity', dir: 'asc' });

  const counts = countBySeverity(findings);
  const categories = categoriesOf(findings);
  const hasAi = findings.some((f) => f.ai);
  const shown = useMemo(
    () => sortFindings(filterFindings(findings, { severities: sevFilter, query, category, aiVerdict }), sort),
    [findings, sevFilter, query, category, aiVerdict, sort],
  );

  const toggleSev = (s) => setSevFilter((prev) => {
    const n = new Set(prev);
    if (n.has(s)) n.delete(s);
    else n.add(s);
    return n;
  });

  return (
    <div className="findings">
      <div className="chips" role="group" aria-label="Filter by severity">
        {SEVERITIES.map((s) => (
          <button key={s} type="button" className={`chip sev-${s} ${sevFilter.has(s) ? 'on' : ''}`} aria-pressed={sevFilter.has(s)} onClick={() => toggleSev(s)} disabled={!counts[s]}>
            {counts[s]} {s}
          </button>
        ))}
      </div>
      <div className="filters">
        <input type="search" placeholder="Search rule, file, message…" value={query} onChange={(e) => setQuery(e.target.value)} aria-label="Search findings" />
        <select value={category} onChange={(e) => setCategory(e.target.value)} aria-label="Category">
          <option value="">All categories</option>
          {categories.map((c) => <option key={c} value={c}>{c}</option>)}
        </select>
        {hasAi && (
          <select value={aiVerdict} onChange={(e) => setAiVerdict(e.target.value)} aria-label="AI verdict">
            <option value="">Any AI verdict</option>
            {Object.entries(VERDICT_LABELS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
            <option value="none">Not analyzed</option>
          </select>
        )}
      </div>
      {shown.length === 0 ? (
        <p className="muted pad">{findings.length ? 'No findings match the filters.' : 'No findings.'}</p>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <SortHeader label="Severity" k="severity" sort={sort} setSort={setSort} />
                <SortHeader label="Rule" k="id" sort={sort} setSort={setSort} />
                <SortHeader label="Location" k="file" sort={sort} setSort={setSort} />
                <SortHeader label="Issue" k="title" sort={sort} setSort={setSort} />
                {hasAi && <th>AI</th>}
              </tr>
            </thead>
            <tbody>
              {shown.map((f) => {
                const key = findingKey(f);
                return (
                  <tr key={key} className={selected && findingKey(selected) === key ? 'selected' : ''} onClick={() => onSelect(f)}
                    tabIndex={0} onKeyDown={(e) => (e.key === 'Enter' || e.key === ' ') && (e.preventDefault(), onSelect(f))}>
                    <td data-label="Severity"><SeverityBadge severity={f.severity} /></td>
                    <td data-label="Rule"><code>{f.id}</code></td>
                    <td data-label="Location" className="loc">{f.file || 'on-chain'}{f.line ? `:${f.line}` : ''}</td>
                    <td data-label="Issue">{f.title}</td>
                    {hasAi && <td data-label="AI">{f.ai ? <span className={`verdict v-${f.ai.verdict}`}>{VERDICT_LABELS[f.ai.verdict]}</span> : <span className="muted">-</span>}</td>}
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

export function Verdict({ result }) {
  const pass = result.verdict === 'PASS';
  return (
    <div className={`verdict-banner ${pass ? 'pass' : 'blocked'}`} role="status">
      <strong>{result.verdict}</strong>
      <span>
        {pass ? `No findings at or above ${result.failOn}.` : `${result.blocking} finding(s) at or above ${result.failOn}.`}
        {' '}{result.filesScanned} file(s) scanned{result.suppressed?.length ? `, ${result.suppressed.length} suppressed` : ''}.
      </span>
    </div>
  );
}

/** Full result view: verdict, warnings, downloads, table + detail. */
export function Results({ result, title = 'results' }) {
  const [selected, setSelected] = useState(null);
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const { sarif, ...json } = result;

  return (
    <section className="results">
      <Verdict result={result} />
      {result.ai?.mode === 'explain' && (
        <p className="muted">AI: {result.ai.explained} program(s) explained by {result.ai.provider} {result.ai.model}{result.ai.failed ? `, ${result.ai.failed} failed` : ''}. Advisory; the verdict comes from the rules.</p>
      )}
      {result.ai && result.ai.mode !== 'explain' && (
        <p className="muted">AI: {result.ai.analyzed} finding(s) analyzed by {result.ai.provider} {result.ai.model}{result.ai.failed ? `, ${result.ai.failed} failed` : ''}. Advisory; the verdict comes from the rules.</p>
      )}
      {result.warnings?.length > 0 && (
        <ul className="warnings">{result.warnings.map((w, i) => <li key={i}>{w}</li>)}</ul>
      )}
      <div className="downloads">
        <button type="button" onClick={() => download(`warden-${title}-${stamp}.json`, JSON.stringify(json, null, 2))}>Download JSON</button>
        {sarif && <button type="button" onClick={() => download(`warden-${title}-${stamp}.sarif`, sarif, 'application/sarif+json')}>Download SARIF</button>}
      </div>
      <div className="split">
        <FindingsTable findings={result.findings} selected={selected} onSelect={setSelected} />
        <FindingDetail finding={selected} />
      </div>
      {result.explanation && <Explanation programs={result.explanation.programs} ai={result.ai} />}
      {result.suppressed?.length > 0 && (
        <details className="more">
          <summary>{result.suppressed.length} suppressed finding(s)</summary>
          <ul>{result.suppressed.map((f) => (
            <li key={findingKey(f)}><button type="button" className="link" onClick={() => setSelected(f)}>{f.id} {f.file}:{f.line}</button> <span className="muted">by {f.suppressedBy}</span></li>
          ))}</ul>
        </details>
      )}
      {result.skipped?.length > 0 && (
        <details className="more">
          <summary>{result.skipped.length} skipped file(s)</summary>
          <ul>{result.skipped.map((s, i) => <li key={i}><code>{s.file ?? s.path}</code> <span className="muted">{s.reason}</span></li>)}</ul>
        </details>
      )}
    </section>
  );
}
