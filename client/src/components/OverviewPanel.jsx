import { useEffect, useMemo, useRef, useState } from 'react';
import { explainProject, getReports } from '../lib/api.js';
import { subscribeProject } from '../lib/live.js';
import { VulnerableFunctions } from './VulnerableFunctions.jsx';
import { AREAS, byArea, bySeverity, findingTrend, flowGraph, kpis, layoutFlow, traceThrough } from '../lib/overview.js';

const fmtDay = (iso) => new Date(`${iso}T00:00:00Z`).toLocaleDateString(undefined, { month: 'short', day: 'numeric', timeZone: 'UTC' });
const fmtTime = (iso) => (iso ? new Date(iso).toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }) : '');
const pct = (x) => `${Math.round(x * 100)}%`;

// ---------------------------------------------------------------------------
// Sparkline: one series, 2px line, crosshair + tooltip on hover
// ---------------------------------------------------------------------------

function Sparkline({ points, label, format = (p) => `${p.value}` }) {
  const [hover, setHover] = useState(null);
  const ref = useRef(null);
  const W = 220;
  const H = 56;
  const pad = 6;
  if (points.length < 2) return <div className="spark-empty muted small">Not enough runs for a trend yet.</div>;
  const max = Math.max(1, ...points.map((p) => p.value));
  const x = (i) => pad + (i * (W - pad * 2)) / (points.length - 1);
  const y = (v) => H - pad - (v / max) * (H - pad * 2);
  const line = points.map((p, i) => `${i ? 'L' : 'M'}${x(i).toFixed(1)} ${y(p.value).toFixed(1)}`).join(' ');
  const area = `${line} L${x(points.length - 1).toFixed(1)} ${H - pad} L${x(0).toFixed(1)} ${H - pad} Z`;
  const last = points.length - 1;
  const onMove = (e) => {
    const r = ref.current.getBoundingClientRect();
    const svgX = ((e.clientX - r.left) / r.width) * W; // pointer in viewBox units
    const i = Math.round(((svgX - pad) / (W - pad * 2)) * last);
    setHover(Math.max(0, Math.min(last, i)));
  };
  const h = hover ?? null;
  return (
    <div className="spark" onPointerMove={onMove} onPointerLeave={() => setHover(null)}>
      <svg ref={ref} viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" role="img" aria-label={label}>
        <path className="spark-area" d={area} />
        <path className="spark-line" d={line} />
        {h !== null && <line className="spark-cross" x1={x(h)} x2={x(h)} y1={pad / 2} y2={H - pad / 2} />}
        <circle className="spark-now" cx={x(h ?? last)} cy={y(points[h ?? last].value)} r="4" />
      </svg>
      {h !== null && (
        <div className="viz-tip" style={{ left: `${(x(h) / W) * 100}%` }} role="status">
          {format(points[h])}
        </div>
      )}
    </div>
  );
}

function StatTile({ title, value, delta, deltaGoodWhenDown = true, note, children }) {
  let deltaEl = null;
  if (delta !== null && delta !== undefined && delta !== 0) {
    const good = deltaGoodWhenDown ? delta < 0 : delta > 0;
    deltaEl = <span className={`delta ${good ? 'good' : 'bad'}`}>{delta > 0 ? '▲' : '▼'} {Math.abs(delta)} vs previous run</span>;
  } else if (delta === 0) {
    deltaEl = <span className="delta">no change vs previous run</span>;
  }
  return (
    <article className="card stat">
      <h3 className="stat-title">{title}</h3>
      <div className="stat-row">
        <span className="stat-value">{value}</span>
        {deltaEl}
      </div>
      {note && <p className="muted small stat-note">{note}</p>}
      {children}
    </article>
  );
}

// ---------------------------------------------------------------------------
// Part-to-whole: tall segmented bar + legend (names and values always visible)
// ---------------------------------------------------------------------------

function SegmentedBar({ parts }) {
  const [hover, setHover] = useState(null);
  const total = parts.reduce((n, p) => n + p.count, 0);
  return (
    <div className="seg-wrap">
      <div className="seg" role="img" aria-label={parts.map((p) => `${p.label} ${p.count}`).join(', ')}>
        {total === 0 && <div className="seg-empty" />}
        {parts.filter((p) => p.count > 0).map((p) => (
          <div
            key={p.id}
            className={`seg-part area-${p.id}${hover === p.id ? ' on' : ''}`}
            style={{ flexGrow: p.count }}
            onPointerEnter={() => setHover(p.id)}
            onPointerLeave={() => setHover(null)}
            title={`${p.label}: ${p.count} (${pct(p.share)})`}
          >
            {p.share >= 0.12 && <span>{pct(p.share)}</span>}
          </div>
        ))}
      </div>
      <ul className="legend">
        {parts.map((p) => (
          <li key={p.id} className={hover === p.id ? 'on' : ''} onPointerEnter={() => setHover(p.id)} onPointerLeave={() => setHover(null)}>
            <span className={`swatch area-${p.id}`} aria-hidden="true" />
            <span className="legend-name">{p.label}</span>
            <span className="legend-num">{p.count}</span>
            <span className="legend-pct muted">{pct(p.share)}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

function SeverityMeters({ rows }) {
  const max = Math.max(1, ...rows.map((r) => r.count));
  return (
    <ul className="meters">
      {rows.map((r) => (
        <li key={r.severity} title={`${r.severity}: ${r.count}`}>
          <span className="meter-name">{r.severity}</span>
          <span className="meter-track"><span className={`meter-fill fill-${r.severity}`} style={{ width: `${(r.count / max) * 100}%` }} /></span>
          <span className="meter-num">{r.count}</span>
        </li>
      ))}
    </ul>
  );
}

// ---------------------------------------------------------------------------
// Security flow: area -> category -> rule -> severity -> gate outcome
// ---------------------------------------------------------------------------

function FlowDiagram({ report }) {
  const graph = useMemo(() => flowGraph(report), [report]);
  const layout = useMemo(() => layoutFlow(graph), [graph]);
  const [focus, setFocus] = useState(null);
  if (!graph.total) {
    return <p className="muted">No findings in this run: nothing flowed to the gate. {report.verdict === 'PASS' ? 'It passed.' : ''}</p>;
  }
  const trace = focus ? traceThrough(graph, focus) : null;
  const kindClass = (col, n) => {
    if (col === 'area') return `bar-area-${n.kind}`;
    if (col === 'sev') return `bar-sev-${n.kind}`;
    if (col === 'out') return `bar-out-${n.kind}`;
    return 'bar-neutral';
  };
  return (
    <div className="flow-scroll">
      <svg className="flow" viewBox={`-2 0 ${layout.width + 4} ${layout.height}`} role="img" aria-label={`Security flow of ${graph.total} findings`}>
        {graph.columns.map((c, ci) => (
          <text key={c.id} className="flow-col" x={layout.colX[ci] + layout.nodeW / 2} y="14" textAnchor="middle">{c.label}</text>
        ))}
        <g>
          {layout.links.map((l, i) => {
            const on = trace?.links.has(`${l.from}|${l.to}|${l.outcome}`);
            return <path key={i} d={l.d} className={`flow-link out-${l.outcome}${focus ? (on ? ' on' : ' off') : ''}`} strokeWidth={l.width} />;
          })}
        </g>
        {graph.columns.map((c) => c.nodes.map((n) => {
          const p = layout.pos.get(n.id);
          const dim = trace && !trace.nodes.has(n.id);
          const label = n.label.length > 19 ? `${n.label.slice(0, 18)}…` : n.label;
          return (
            <g key={n.id} className={`flow-node${dim ? ' off' : ''}`} transform={`translate(${p.x} ${p.y})`}
              onPointerEnter={() => setFocus(n.id)} onPointerLeave={() => setFocus(null)} tabIndex={0} onFocus={() => setFocus(n.id)} onBlur={() => setFocus(null)}>
              <title>{`${n.label}: ${n.count}`}</title>
              <rect className="flow-box" width={p.w} height={p.h} rx="10" />
              <rect className={`flow-bar ${kindClass(c.id, n)}`} x="8" y="9" width="3" height={p.h - 18} rx="1.5" />
              <text className="flow-label" x="19" y={p.h / 2 + 4}>{label}</text>
              <text className="flow-num" x={p.w - 10} y={p.h / 2 + 4} textAnchor="end">{n.count}</text>
            </g>
          );
        }))}
      </svg>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Panel
// ---------------------------------------------------------------------------

export function OverviewPanel({ onOpenTab }) {
  const [state, setState] = useState({ loading: true, error: '', reports: [] });
  const [contracts, setContracts] = useState({ loading: true, error: '', data: null, explaining: false, staleAi: false });
  const [live, setLive] = useState('connecting');
  const busy = useRef({ contracts: false, again: false });

  // The project as it is now: function map + findings + the verdict the gate would give (static; AI on request).
  async function loadContracts(ai = false) {
    if (busy.current.contracts && !ai) {
      busy.current.again = true; // a change arrived mid-scan: scan once more afterwards
      return;
    }
    busy.current.contracts = true;
    setContracts((c) => ({ ...c, loading: !c.data, explaining: ai, error: '' }));
    try {
      const data = await explainProject({ ai });
      setContracts((c) => ({
        loading: false, error: '', data, explaining: false,
        // A static rescan after the code changed drops the AI explanation; say so.
        staleAi: !ai && Boolean(c.data?.ai?.explained),
      }));
    } catch (err) {
      setContracts((c) => ({ ...c, loading: false, explaining: false, error: err.message }));
    } finally {
      busy.current.contracts = false;
      if (busy.current.again) {
        busy.current.again = false;
        loadContracts(false);
      }
    }
  }

  async function loadReports() {
    try {
      const { reports } = await getReports();
      setState({ loading: false, error: '', reports });
    } catch (err) {
      setState((s) => ({ ...s, loading: false, error: err.message }));
    }
  }

  useEffect(() => {
    loadContracts(false);
    loadReports();
    return subscribeProject((kinds) => {
      if (kinds.includes('reports')) loadReports();
      if (kinds.includes('source')) loadContracts(false);
    }, { onStatus: setLive });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const k = useMemo(() => kpis(state.reports), [state.reports]);
  const trend = useMemo(() => findingTrend(state.reports), [state.reports]);
  const current = contracts.data;
  const findings = current?.findings ?? [];
  const areas = useMemo(() => byArea(findings), [findings]);
  const severities = useMemo(() => bySeverity(findings), [findings]);
  const flowReport = useMemo(() => (current ? { failOn: current.failOn, verdict: current.verdict, findings: current.findings, suppressed: current.suppressed } : null), [current]);

  const status = (
    <div className="overview-bar">
      <p className="muted small" style={{ margin: 0 }}>
        <span className={`live-dot ${live}`} aria-hidden="true" />
        {live === 'live' ? 'Live: updates when your code or audit trail changes' : live === 'polling' ? 'Auto-refreshing every few seconds' : 'Connecting…'}
        {current && (
          <>
            {' · '}current code{' '}
            <span className={`pill ${current.verdict === 'PASS' ? 'pass' : 'blocked'}`}>{current.verdict === 'PASS' ? 'would pass' : 'would block'}</span>
            {' '}at {current.failOn} · scanned {fmtTime(current.scannedAt)}
          </>
        )}
      </p>
    </div>
  );

  const contractsBlock = contracts.loading ? <div className="card muted">Mapping the functions in your smart contracts…</div> : (
    <>
      {contracts.error && <p className="error" role="alert">{contracts.error}</p>}
      {contracts.staleAi && <p className="muted small">Your code changed, so the AI explanation was cleared. Explain again to get attack paths for the new code.</p>}
      {current?.warnings?.length > 0 && <ul className="warnings">{current.warnings.map((w, i) => <li key={i}>{w}</li>)}</ul>}
      {current && (
        <VulnerableFunctions
          programs={current.programs}
          ai={current.ai}
          aiConfigured={current.aiConfigured}
          explaining={contracts.explaining}
          onExplain={() => loadContracts(true)}
          emptyHint="No Solana program code found in this project (or it's excluded by .wardenignore)."
        />
      )}
    </>
  );

  const latest = k.latest;
  return (
    <div className="panel overview">
      {status}
      {state.error && <p className="error" role="alert">{state.error}</p>}

      {contractsBlock}

      {k.allRuns ? (
        <div className="kpis">
          <StatTile title="Gate runs" value={k.runs} note="last 14 days">
            <Sparkline label="Gate runs per day" points={k.days.map((d) => ({ value: d.runs, day: d.day }))} format={(p) => `${fmtDay(p.day)}: ${p.value} run${p.value === 1 ? '' : 's'}`} />
          </StatTile>
          <StatTile title="Blocked" value={k.blocked} note="last 14 days">
            <Sparkline label="Blocked runs per day" points={k.days.map((d) => ({ value: d.blocked, day: d.day }))} format={(p) => `${fmtDay(p.day)}: ${p.value} blocked`} />
          </StatTile>
          <StatTile title="Findings, latest run" value={k.latestTotal ?? '-'} delta={k.delta} note={latest ? `${latest.gate} · ${fmtTime(latest.timestamp)} · ${latest.verdict}` : null}>
            <Sparkline label="Findings per run" points={trend.map((t) => ({ value: t.total, at: t.at, verdict: t.verdict }))} format={(p) => `${fmtTime(p.at)}: ${p.value} finding${p.value === 1 ? '' : 's'} · ${p.verdict}`} />
          </StatTile>
          <StatTile title="Pass rate" value={k.passRate === null ? '-' : pct(k.passRate)} note={`${k.allRuns} run${k.allRuns === 1 ? '' : 's'} in the audit trail`}>
            <div className="pass-meter" role="img" aria-label={`Pass rate ${pct(k.passRate ?? 0)}`}>
              <span style={{ width: pct(k.passRate ?? 0) }} />
            </div>
          </StatTile>
        </div>
      ) : !state.loading && (
        <div className="card empty-state">
          <h2>No gate runs yet</h2>
          <p className="muted">Gate runs appear here as soon as they happen: <code>warden check</code>, a push through the pre-push hook (<code>warden install-hooks</code>), CI, or <code>warden deploy</code>.</p>
        </div>
      )}

      {current && (
        <>
          <div className="viz-grid">
            <article className="card">
              <h2>Findings by area</h2>
              <p className="muted small">Current code · {findings.length} finding{findings.length === 1 ? '' : 's'}</p>
              <SegmentedBar parts={areas} />
            </article>
            <article className="card">
              <h2>Severity</h2>
              <p className="muted small">Current code · blocks at {current.failOn}</p>
              <SeverityMeters rows={severities} />
            </article>
          </div>

          <article className="card">
            <div className="row" style={{ marginTop: 0 }}>
              <h2 className="grow" style={{ margin: 0 }}>Security flow</h2>
              <button type="button" onClick={() => onOpenTab?.('audit')}>Open audit trail</button>
            </div>
            <p className="muted small">
              How each finding in the current code moves from where Warden found it to the gate decision
              ({findings.length} finding{findings.length === 1 ? '' : 's'}{current.suppressed?.length ? `, plus ${current.suppressed.length} suppressed, shown dashed` : ''}). Hover a box to trace its path.
            </p>
            <FlowDiagram report={flowReport} />
          </article>
        </>
      )}

      <p className="muted small legend-note">Gate runs come from the audit reports in <code>.warden/reports/</code>; everything else reflects the code as it is now.</p>
    </div>
  );
}
