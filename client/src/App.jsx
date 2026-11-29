import { useEffect, useRef, useState } from 'react';
import { getHealth } from './lib/api.js';
import { OverviewPanel } from './components/OverviewPanel.jsx';
import { AnalyzePanel } from './components/AnalyzePanel.jsx';
import { HistoryPanel } from './components/HistoryPanel.jsx';
import { ProjectPanel } from './components/ProjectPanel.jsx';
import { RulesPanel } from './components/RulesPanel.jsx';
import { WalletButton, WalletProvider } from './components/Wallet.jsx';
import { createSky } from './landing/sky.js';
import { nextPref, readPref, resolveTheme, writePref } from './landing/theme.js';

/** Each tab gets a headline and one line of context, in the landing page's voice. */
export const TABS = [
  { id: 'dashboard', label: 'Dashboard', title: 'Your security posture.', lede: 'The functions in your smart contracts an attacker could use, every gate run at a glance, and how the latest findings reach the gate.' },
  { id: 'analyze', label: 'Analyze', title: 'Analyze before you ship.', lede: 'Drop a folder, a .zip or a snippet, or look up a deployed program. Warden finds the vulnerable functions and blocks at the severity you pick.' },
  { id: 'audit', label: 'Audit trail', title: 'Every run, on the record.', lede: 'Every gate run saved as an audit report: open any run, and attest passing ones on-chain with your wallet.' },
];

const reducedMotion = () => window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;

/** The landing page's sky, calmer: fewer, slower, fainter clouds behind the work. */
function Backdrop({ theme }) {
  const ref = useRef(null);
  const sky = useRef(null);
  useEffect(() => {
    sky.current = createSky(ref.current, { mode: theme, reducedMotion: reducedMotion(), clouds: 16, speed: 0.35, alpha: 0.75 });
    return () => sky.current?.destroy();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  useEffect(() => { sky.current?.setMode(theme); }, [theme]);
  return (
    <div className="backdrop" aria-hidden="true">
      <canvas ref={ref} />
      <div className="veil" />
    </div>
  );
}

function TimeToggle({ pref, theme, onClick }) {
  const label = pref === 'auto' ? `Auto (${theme})` : pref === 'morning' ? 'Morning' : 'Evening';
  return (
    <button type="button" className="time-toggle" onClick={onClick} title="Switch between auto (by local time), morning and evening" aria-label={`Theme: ${label}`}>
      {theme === 'morning'
        ? <svg viewBox="0 0 20 20" aria-hidden="true"><circle cx="10" cy="10" r="4" /><path d="M10 1.5v2.2M10 16.3v2.2M1.5 10h2.2M16.3 10h2.2M4 4l1.6 1.6M14.4 14.4 16 16M4 16l1.6-1.6M14.4 5.6 16 4" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" /></svg>
        : <svg viewBox="0 0 20 20" aria-hidden="true"><path d="M15.5 12.6A6.5 6.5 0 0 1 7.4 4.5 6.5 6.5 0 1 0 15.5 12.6z" /></svg>}
      <span>{label}</span>
    </button>
  );
}

export function App() {
  const [tab, setTab] = useState('dashboard');
  const rulesRef = useRef(null);
  const [pref, setPref] = useState(readPref);
  const [now, setNow] = useState(() => new Date());
  const [health, setHealth] = useState(null);
  const theme = resolveTheme(pref, now);

  useEffect(() => {
    document.documentElement.dataset.time = theme;
  }, [theme]);
  useEffect(() => {
    const id = setInterval(() => setNow(new Date()), 60000);
    const raf = requestAnimationFrame(() => document.documentElement.classList.add('ready'));
    return () => { clearInterval(id); cancelAnimationFrame(raf); };
  }, []);
  useEffect(() => {
    getHealth().then(setHealth).catch(() => setHealth({ ok: false }));
  }, []);

  const cycle = () => {
    const p = nextPref(pref);
    setPref(p);
    writePref(p);
  };
  const current = TABS.find((t) => t.id === tab);

  return (
    <WalletProvider>
      <Backdrop theme={theme} />
      <div className="top-fade" aria-hidden="true" />
      <div className="app">
        <header className="topbar">
          <a className="brand" href="/" title="Warden home">
            <svg viewBox="0 0 32 32" aria-hidden="true"><path d="M16 2 4 7v8c0 7.2 5.1 13.4 12 15 6.9-1.6 12-7.8 12-15V7z" /><path className="tick" d="m11 16 3.5 3.5L21.5 12" /></svg>
            <span>Warden</span>
          </a>
          <nav role="tablist" aria-label="Sections">
            {TABS.map((t) => (
              <button key={t.id} role="tab" type="button" aria-selected={tab === t.id} className={tab === t.id ? 'on' : ''} onClick={() => setTab(t.id)}>{t.label}</button>
            ))}
          </nav>
          <div className="topbar-end">
            <TimeToggle pref={pref} theme={theme} onClick={cycle} />
            <WalletButton />
          </div>
        </header>

        <section className="page-head" key={current.id}>
          <h1>{current.title}</h1>
          <p>{current.lede}</p>
        </section>

        {health && !health.ok && (
          <p className="error banner" role="alert">Cannot reach the Warden API. Start it with <code>node backend/bin/warden.js serve</code> and open <code>http://localhost:4173/app/</code> (or keep <code>npm run dev</code> running next to it).</p>
        )}

        <main>
        {tab === 'dashboard' && <OverviewPanel onOpenTab={(t) => setTab(t === 'project' ? 'audit' : t)} />}
        {tab === 'analyze' && <AnalyzePanel />}
        {tab === 'audit' && (
          <div className="panel">
            <ProjectPanel />
            <HistoryPanel compact />
          </div>
        )}
        </main>

        <footer className="muted small">
          {health?.ok ? `${health.tool} ${health.version}` : 'Warden'} · <button type="button" className="link" onClick={() => rulesRef.current?.showModal()}>Rule catalogue</button> · Heuristic static analysis; not a replacement for a professional audit.
        </footer>

        <dialog ref={rulesRef} className="rules-dialog" aria-label="Rule catalogue" onClick={(e) => { if (e.target === rulesRef.current) rulesRef.current.close(); }}>
          <div className="row" style={{ marginTop: 0 }}>
            <h2 className="grow" style={{ margin: 0 }}>Rule catalogue</h2>
            <button type="button" onClick={() => rulesRef.current?.close()}>Close</button>
          </div>
          <RulesPanel />
        </dialog>
      </div>
    </WalletProvider>
  );
}
