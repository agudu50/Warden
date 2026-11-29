import { useEffect, useMemo, useState } from 'react';
import { getRules } from '../lib/api.js';
import { SeverityBadge } from './Results.jsx';

export function RulesPanel() {
  const [rules, setRules] = useState(null);
  const [error, setError] = useState('');
  const [query, setQuery] = useState('');

  useEffect(() => {
    getRules().then((r) => setRules(r.rules)).catch((e) => setError(e.message));
  }, []);

  const shown = useMemo(() => {
    const q = query.trim().toLowerCase();
    return (rules ?? []).filter((r) => !q || `${r.id} ${r.title} ${r.category} ${r.description}`.toLowerCase().includes(q));
  }, [rules, query]);

  if (error) return <div className="panel"><p className="error">{error}</p></div>;
  if (!rules) return <div className="panel"><p className="muted">Loading rules…</p></div>;

  return (
    <div className="panel">
      <div className="card">
        <h2>Rule catalogue <span className="muted">({rules.length})</span></h2>
        <input type="search" placeholder="Search rules…" value={query} onChange={(e) => setQuery(e.target.value)} aria-label="Search rules" />
      </div>
      {shown.map((r) => (
        <details key={r.id} className="rule card">
          <summary>
            <SeverityBadge severity={r.severity} /> <code>{r.id}</code> <strong>{r.title}</strong> <span className="muted">{r.category}</span>
          </summary>
          <p>{r.description}</p>
          <p><strong>Fix: </strong>{r.fix}</p>
          {r.falsePositives && <p className="muted"><strong>Known false positives: </strong>{r.falsePositives}</p>}
          {r.falseNegatives && <p className="muted"><strong>Known false negatives: </strong>{r.falseNegatives}</p>}
        </details>
      ))}
    </div>
  );
}
