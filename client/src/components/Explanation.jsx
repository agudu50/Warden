import { useState } from 'react';
import { SeverityBadge } from './Results.jsx';
import { drainPaths, filterFunctions, functionRisk, functionsOf, programStats, sortFunctions } from '../lib/explain.js';

function Risk({ risk }) {
  return risk ? <SeverityBadge severity={risk} /> : <span className="badge sev-none">unrated</span>;
}

function AttackPath({ path }) {
  return (
    <li className={`attack ${path.drains_funds ? 'drains' : ''}`}>
      <div className="attack-head">
        {path.drains_funds ? <span className="tag drain">Drains funds</span> : <span className="tag">Attack path</span>}
        <strong>{path.title}</strong>
        <span className="muted small">{path.confidence} confidence{path.related_rules?.length ? ` · ${path.related_rules.join(', ')}` : ''}</span>
      </div>
      {path.preconditions && <p className="small"><span className="label-inline">Needs:</span> {path.preconditions}</p>}
      <ol className="steps">{path.steps.map((s, i) => <li key={i}>{s}</li>)}</ol>
      <p className="small"><span className="label-inline">Impact:</span> {path.impact}</p>
    </li>
  );
}

export function FunctionCard({ fn, showProgram = false }) {
  const [open, setOpen] = useState(functionRisk(fn) === 'critical' || functionRisk(fn) === 'high');
  const a = fn.ai;
  const drains = a?.attack_paths.filter((p) => p.drains_funds).length ?? 0;
  return (
    <article className={`fn-card ${open ? 'open' : ''}`}>
      <button type="button" className="fn-head" aria-expanded={open} onClick={() => setOpen(!open)}>
        <Risk risk={functionRisk(fn)} />
        <code className="fn-name">{fn.name}</code>
        {!fn.entry && <span className="muted small">helper</span>}
        {drains > 0 && <span className="tag drain">{drains} draining path{drains > 1 ? 's' : ''}</span>}
        <span className="muted small fn-loc">{showProgram && fn.program ? <><strong>{fn.program}</strong> · </> : null}{fn.file}:{fn.line}</span>
      </button>
      {open && (
        <div className="fn-body">
          {a ? (
            <dl className="facts">
              <dt>Does</dt><dd>{a.purpose}</dd>
              <dt>Who can call</dt><dd>{a.who_can_call}</dd>
              <dt>Funds moved</dt><dd>{a.funds_moved}</dd>
            </dl>
          ) : (
            <p className="muted small">{fn.explained === false ? 'The AI answer did not cover this function. ' : ''}Static map only.</p>
          )}
          <dl className="facts small">
            <dt>Operations</dt><dd>{fn.operations.length ? fn.operations.join(', ') : 'none detected'}</dd>
            <dt>Signers</dt><dd>{fn.signerChecks.length ? fn.signerChecks.join(', ') : <span className="warn">none detected</span>}</dd>
            {fn.accounts.length > 0 && (
              <><dt>Accounts</dt><dd>{fn.accounts.map((x) => <code key={x.name} className="acct" title={x.constraints.join(', ')}>{x.name}{x.signer ? ' ✍' : ''}{x.mutable ? ' ✎' : ''}</code>)}</dd></>
            )}
          </dl>
          {fn.findings.length > 0 && (
            <ul className="fn-findings">
              {fn.findings.map((f, i) => <li key={i}><SeverityBadge severity={f.severity} /> <code>{f.id}</code> line {f.line}: {f.message}</li>)}
            </ul>
          )}
          {a?.attack_paths.length > 0 && <ul className="attacks">{a.attack_paths.map((p, i) => <AttackPath key={i} path={p} />)}</ul>}
          {a && a.attack_paths.length === 0 && <p className="small pass-text">No attack path found by the AI.</p>}
          {a?.safeguards.length > 0 && (<><p className="label">Safeguards in place</p><ul className="small">{a.safeguards.map((s, i) => <li key={i}>{s}</li>)}</ul></>)}
          {a?.recommendations.length > 0 && (<><p className="label">Fixes</p><ul className="small">{a.recommendations.map((s, i) => <li key={i}>{s}</li>)}</ul></>)}
        </div>
      )}
    </article>
  );
}

function ProgramView({ program }) {
  const [query, setQuery] = useState('');
  const [riskyOnly, setRiskyOnly] = useState(false);
  const e = program.explanation;
  const stats = programStats(program);
  const drains = drainPaths(program);
  const fns = filterFunctions(sortFunctions(functionsOf(program)), { query, riskyOnly });
  return (
    <section className="card program">
      <header className="program-head">
        <h3>{program.name}</h3>
        <span className="muted small">{program.framework} · {program.root}</span>
        {stats.risk && <Risk risk={stats.risk} />}
      </header>
      <div className="stats">
        <span><strong>{stats.functions}</strong> functions</span>
        <span><strong>{stats.entryPoints}</strong> entry points</span>
        <span><strong>{stats.movesFunds}</strong> move funds</span>
        <span><strong>{stats.findings}</strong> static findings</span>
        {e && <span className={stats.drainPaths ? 'warn' : ''}><strong>{stats.drainPaths}</strong> draining paths</span>}
      </div>
      {e && <p>{e.summary}</p>}
      {drains.length > 0 && (
        <div className="drain-summary" role="note">
          <p className="label">Ways your funds could be drained</p>
          <ul>{drains.map((d, i) => <li key={i}><code>{d.fn}</code>{d.chain ? ' (chain)' : ''}: {d.title}, {d.confidence} confidence</li>)}</ul>
        </div>
      )}
      <div className="row wrap">
        <input className="grow" type="search" placeholder="Filter functions…" value={query} onChange={(ev) => setQuery(ev.target.value)} aria-label="Filter functions" />
        <label className="check"><input type="checkbox" checked={riskyOnly} onChange={(ev) => setRiskyOnly(ev.target.checked)} /> Medium risk and above</label>
      </div>
      <div className="fn-list">
        {fns.map((fn) => <FunctionCard key={`${fn.file}:${fn.line}:${fn.name}`} fn={fn} />)}
        {!fns.length && <p className="muted">No functions match.</p>}
      </div>
      {e?.exploitChains.length > 0 && (
        <>
          <h4>Exploit chains</h4>
          <ul className="attacks">
            {e.exploitChains.map((c, i) => (
              <AttackPath key={i} path={{ ...c, title: `${c.title} (${c.functions.join(' → ')})`, preconditions: '', related_rules: [] }} />
            ))}
          </ul>
        </>
      )}
      {e?.walletRisks.length > 0 && (
        <>
          <h4>Wallet risks</h4>
          <ul>{e.walletRisks.map((w, i) => <li key={i}>{w}</li>)}</ul>
        </>
      )}
      {e?.unmatched.length > 0 && <p className="muted small">The AI also described {e.unmatched.length} function(s) that are not in the code ({e.unmatched.map((u) => u.name).join(', ')}); they were ignored.</p>}
    </section>
  );
}

/** @param {{programs: object[], ai?: object|null}} props */
export function Explanation({ programs, ai }) {
  if (!programs?.length) return <div className="card muted">No Solana program code found to explain.</div>;
  return (
    <div className="results">
      <p className="advisory small">
        {ai ? `Explained by ${ai.provider} ${ai.model}. ` : 'Static map only: turn on "Explain with AI" for purposes, attack paths and fixes. '}
        Advisory only: verify every path before acting on it; the PASS/BLOCKED verdict comes from the rules.
      </p>
      {programs.map((p) => <ProgramView key={p.root} program={p} />)}
    </div>
  );
}
