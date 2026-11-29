import { vulnerableFunctions } from '../lib/explain.js';
import { FunctionCard } from './Explanation.jsx';

/**
 * The functions in the smart contracts that an attacker could use: each with
 * its static findings, what it moves and who can call it, and, once explained
 * by AI, the attack paths that drain funds.
 *
 * @param {{programs: object[], ai?: object|null, onExplain?: () => void, explaining?: boolean,
 *          aiConfigured?: boolean, emptyHint?: string}} props
 */
export function VulnerableFunctions({ programs, ai = null, onExplain, explaining = false, aiConfigured = true, emptyHint }) {
  const { vulnerable, rest, stats } = vulnerableFunctions(programs ?? []);
  const explained = programs?.some((p) => p.explanation);

  return (
    <section className="card vuln">
      <div className="vuln-head">
        <div>
          <h2>Vulnerable functions</h2>
          <p className="muted small" style={{ margin: 0 }}>
            Functions in your smart contracts an attacker could use to move funds or take control.
            {explained ? ` Attack paths explained by ${ai?.provider ?? 'AI'} ${ai?.model ?? ''}; verify each before acting on it.` : ' Static analysis; add AI for step-by-step attack paths.'}
          </p>
        </div>
        {onExplain && (
          <button type="button" className={explained ? '' : 'primary'} onClick={onExplain} disabled={explaining || !aiConfigured || !stats.functions}
            title={aiConfigured ? 'Sends the redacted contract source to the AI provider in warden.config.json' : 'Set "ai.model" in warden.config.json first'}>
            {explaining ? 'Explaining… (about a minute)' : explained ? 'Explain again with AI' : 'Explain attack paths with AI'}
          </button>
        )}
      </div>

      {programs?.length ? (
        <div className="vuln-stats">
          <span><strong className={stats.vulnerable ? 'bad-num' : 'good-num'}>{stats.vulnerable}</strong> vulnerable of {stats.functions} functions</span>
          <span><strong>{stats.movesFunds}</strong> of them move funds</span>
          <span><strong>{stats.findings}</strong> findings</span>
          {explained && <span><strong className={stats.drainPaths ? 'bad-num' : 'good-num'}>{stats.drainPaths}</strong> ways to drain funds</span>}
          <span className="muted">{stats.programs} program{stats.programs === 1 ? '' : 's'}</span>
        </div>
      ) : (
        <p className="muted">{emptyHint ?? 'No Solana program code found.'}</p>
      )}

      {vulnerable.length > 0 ? (
        <div className="fn-list">
          {vulnerable.map((fn) => <FunctionCard key={`${fn.program}:${fn.file}:${fn.line}:${fn.name}`} fn={fn} showProgram />)}
        </div>
      ) : programs?.length ? (
        <p className="pass-text">No function has a finding{explained ? ' or an AI-rated risk of medium or above' : ''}.</p>
      ) : null}

      {rest.length > 0 && (
        <details className="more-fns">
          <summary>{rest.length} other function{rest.length === 1 ? '' : 's'} with no findings</summary>
          <ul>
            {rest.map((f) => (
              <li key={`${f.program}:${f.file}:${f.line}:${f.name}`}>
                <code>{f.name}</code> <span className="muted small">{f.program} · {f.file}:{f.line}{f.operations.length ? ` · ${f.operations.join(', ')}` : ''}</span>
              </li>
            ))}
          </ul>
        </details>
      )}
    </section>
  );
}
