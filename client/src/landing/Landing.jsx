import { useEffect, useRef, useState } from 'react';
import { createSky } from './sky.js';
import { nextPref, readPref, resolveTheme, writePref } from './theme.js';
import { WalletProvider, useWallet } from '../components/Wallet.jsx';
import { shortAddress } from '../lib/wallet.js';
import { FINDING, STEPS, cardState, nextStep, reportName, stepDuration } from './story.js';

export const DASHBOARD_URL = '/app/';

/**
 * Connect a wallet, then go to the dashboard. The dashboard reconnects the
 * same wallet silently (the choice is remembered by name only).
 */
function ConnectWallet({ variant = 'hero' }) {
  const { wallets, address, error, restoring, connect } = useWallet();
  const [busy, setBusy] = useState(false);
  const [waited, setWaited] = useState(false);
  useEffect(() => {
    const t = setTimeout(() => setWaited(true), 1200); // wallet extensions register right after load
    return () => clearTimeout(t);
  }, []);
  const go = () => window.location.assign(DASHBOARD_URL);
  const phantom = wallets.find((w) => /phantom/i.test(w.name)) ?? wallets[0];
  const cls = variant === 'nav' ? 'cta' : 'cta big';

  async function onConnect() {
    setBusy(true);
    const account = await connect(phantom);
    setBusy(false);
    if (account) go();
  }

  let button;
  if (address) {
    button = <button type="button" className={cls} onClick={go}>Open dashboard <span className="addr">{shortAddress(address)}</span></button>;
  } else if (phantom) {
    button = (
      <button type="button" className={cls} onClick={onConnect} disabled={busy}>
        {phantom.icon && <img src={phantom.icon} alt="" width="18" height="18" />}
        {busy ? 'Approve in your wallet…' : variant === 'nav' ? 'Connect wallet' : `Connect ${phantom.name}`}
      </button>
    );
  } else if (restoring || !waited) {
    button = <button type="button" className={cls} disabled>Looking for your wallet…</button>;
  } else {
    button = <a className={cls} href="https://phantom.com/download" target="_blank" rel="noreferrer noopener">Get Phantom</a>;
  }

  if (variant === 'nav') return button;
  return (
    <div className="connect">
      {button}
      {error && <p className="connect-error" role="alert">{error}</p>}
      {!address && (
        <p className="connect-alt">
          {phantom || restoring || !waited ? 'Phantom, Solflare, Backpack or any Wallet Standard wallet. ' : 'No Solana wallet found in this browser. '}
          <a href={DASHBOARD_URL}>Open the dashboard without a wallet</a>
        </p>
      )}
    </div>
  );
}

const reducedMotion = () => typeof window !== 'undefined' && window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;

// ---------------------------------------------------------------------------
// Mascot: a solid 3D shield (stacked layers give it thickness) that sways,
// tilts toward the pointer, hops on every story step, spins when the story
// turns from blocked to passing, and changes its face with the story's mood.
// ---------------------------------------------------------------------------

const SHIELD = 'M100 8 22 38v58c0 52 33 96 78 114 45-18 78-62 78-114V38z';
const DEPTH_LAYERS = 14;

const FACES = {
  alert: { brows: ['M58 80 l30 12', 'M142 80 l-30 12'], mouth: 'M84 156 q16 -8 32 0' },
  focus: { brows: ['M60 86 l26 3', 'M140 86 l-26 3'], mouth: 'M88 152 h24' },
  happy: { brows: ['M60 84 q13 -9 26 -2', 'M140 84 q-13 -9 -26 -2'], mouth: 'M80 144 q20 20 40 0' },
};

function Mascot({ mood = 'focus', pulse = 0 }) {
  const stageRef = useRef(null);
  const bodyRef = useRef(null);
  const pupilsRef = useRef(null);
  const state = useRef({ px: 0, py: 0, rx: 0, ry: 0, hop: 0, spin: 0, spinFrom: 0, spinAt: -1 });
  const prevMood = useRef(mood);

  // Hop on every step; a full turn when the story goes from alert to happy.
  useEffect(() => {
    const s = state.current;
    s.hopAt = performance.now();
    if (prevMood.current !== 'happy' && mood === 'happy') {
      s.spinFrom = s.spin;
      s.spinAt = performance.now();
    }
    prevMood.current = mood;
  }, [pulse, mood]);

  useEffect(() => {
    const s = state.current;
    const onMove = (e) => {
      s.px = (e.clientX / window.innerWidth - 0.5) * 2;
      s.py = (e.clientY / window.innerHeight - 0.5) * 2;
    };
    window.addEventListener('pointermove', onMove, { passive: true });
    if (reducedMotion()) return () => window.removeEventListener('pointermove', onMove);

    let raf = 0;
    const ease = (t) => 1 - (1 - t) ** 3;
    const frame = (now) => {
      const t = now / 1000;
      // Idle sway plus pointer tilt, smoothed.
      const targetY = Math.sin(t * 0.9) * 24 + s.px * 28;
      const targetX = Math.sin(t * 0.7 + 1) * 5 - s.py * 14;
      s.ry += (targetY - s.ry) * 0.08;
      s.rx += (targetX - s.rx) * 0.08;
      // Spin: one full turn over 1.1 s.
      let spin = 0;
      if (s.spinAt >= 0) {
        const k = Math.min(1, (now - s.spinAt) / 1100);
        spin = ease(k) * 360;
        if (k >= 1) s.spinAt = -1;
      }
      // Hop: a quick jump with a squash on landing.
      let lift = Math.sin(t * 1.6) * 5;
      let squash = 1;
      if (s.hopAt) {
        const k = (now - s.hopAt) / 520;
        if (k < 1) {
          lift -= Math.sin(Math.PI * k) * 22;
          if (k > 0.82) squash = 1 - (1 - (k - 0.82) / 0.18) * 0.06;
        }
      }
      if (bodyRef.current) {
        bodyRef.current.style.transform = `translateY(${lift.toFixed(2)}px) rotateX(${s.rx.toFixed(2)}deg) rotateY(${(s.ry + spin).toFixed(2)}deg) scaleY(${squash.toFixed(3)})`;
      }
      if (stageRef.current) stageRef.current.style.setProperty('--lift', (-lift / 30).toFixed(3));
      if (pupilsRef.current) pupilsRef.current.style.transform = `translate(${(s.px * 6).toFixed(2)}px, ${(s.py * 5).toFixed(2)}px)`;
      raf = requestAnimationFrame(frame);
    };
    raf = requestAnimationFrame(frame);
    return () => {
      cancelAnimationFrame(raf);
      window.removeEventListener('pointermove', onMove);
    };
  }, []);

  const face = FACES[mood] ?? FACES.focus;
  return (
    <div className="mascot-stage" ref={stageRef} data-mood={mood} aria-hidden="true">
      <div className="m-aura" />
      <div className="mascot-body" ref={bodyRef}>
        {Array.from({ length: DEPTH_LAYERS }, (_, i) => (
          <svg key={i} className="m-layer m-edge" viewBox="0 0 200 220" style={{ transform: `translateZ(${-(i + 1) * 1.4}px)` }}>
            <path d={SHIELD} />
          </svg>
        ))}
        <svg className="m-layer m-back" viewBox="0 0 200 220" style={{ transform: `translateZ(${-(DEPTH_LAYERS + 1) * 1.4}px) rotateY(180deg)` }}>
          <path d={SHIELD} />
          <path className="m-back-mark" d="m78 112 16 16 30-34" />
        </svg>
        <svg className="m-layer m-face" viewBox="0 0 200 220">
          <defs>
            <radialGradient id="m-body" cx="35%" cy="25%" r="85%">
              <stop offset="0" className="m-hi" />
              <stop offset="0.45" className="m-mid" />
              <stop offset="1" className="m-lo" />
            </radialGradient>
            <radialGradient id="m-sheen" cx="30%" cy="18%" r="40%">
              <stop offset="0" stopColor="#fff" stopOpacity="0.85" />
              <stop offset="1" stopColor="#fff" stopOpacity="0" />
            </radialGradient>
            <linearGradient id="m-sweep" x1="0" x2="1">
              <stop offset="0" stopColor="#fff" stopOpacity="0" />
              <stop offset="0.5" stopColor="#fff" stopOpacity="0.55" />
              <stop offset="1" stopColor="#fff" stopOpacity="0" />
            </linearGradient>
            <clipPath id="m-clip"><path d={SHIELD} /></clipPath>
          </defs>
          <path fill="url(#m-body)" className="m-outline" d={SHIELD} />
          <path fill="url(#m-sheen)" d="M100 16 30 43v40c22-20 60-34 104-30l-4-27z" opacity="0.7" />
          <g clipPath="url(#m-clip)"><rect className="m-sweep" x="-80" y="0" width="70" height="220" fill="url(#m-sweep)" /></g>
          <g className="m-brows">
            <path d={face.brows[0]} />
            <path d={face.brows[1]} />
          </g>
          <g className="m-eyes">
            <ellipse cx="74" cy="112" rx="15" ry="18" className="m-white" />
            <ellipse cx="126" cy="112" rx="15" ry="18" className="m-white" />
            <g ref={pupilsRef}>
              <circle cx="74" cy="114" r="7" className="m-pupil" />
              <circle cx="126" cy="114" r="7" className="m-pupil" />
              <circle cx="71.5" cy="111" r="2" fill="#fff" />
              <circle cx="123.5" cy="111" r="2" fill="#fff" />
            </g>
          </g>
          <path d={face.mouth} className="m-mouth" />
        </svg>
      </div>
      <div className="m-ground" />
    </div>
  );
}

// ---------------------------------------------------------------------------
// Story cards: one change through the gate, played in order
// ---------------------------------------------------------------------------

const Icon = {
  shield: <svg viewBox="0 0 16 16" aria-hidden="true"><path d="M8 1 2 3.5v4C2 11 4.6 14 8 15c3.4-1 6-4 6-7.5v-4z" /></svg>,
  terminal: <svg viewBox="0 0 16 16" aria-hidden="true"><path d="M2 3h12v10H2z" fill="none" stroke="currentColor" strokeWidth="1.4" /><path d="m4.5 6 2 2-2 2M8 10h3.5" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" /></svg>,
  branch: <svg viewBox="0 0 16 16" aria-hidden="true"><circle cx="4" cy="3.5" r="1.8" fill="none" stroke="currentColor" strokeWidth="1.4" /><circle cx="4" cy="12.5" r="1.8" fill="none" stroke="currentColor" strokeWidth="1.4" /><circle cx="12" cy="6" r="1.8" fill="none" stroke="currentColor" strokeWidth="1.4" /><path d="M4 5.3v5.4M12 7.8c0 2.5-3 2.6-6.6 3.8" fill="none" stroke="currentColor" strokeWidth="1.4" /></svg>,
  ghost: <svg viewBox="0 0 16 16" aria-hidden="true"><path d="M8 1.5c3.3 0 5.5 2.4 5.5 5.6v6.7l-1.8-1.2-1.9 1.2L8 12.6l-1.8 1.2-1.9-1.2-1.8 1.2V7.1C2.5 3.9 4.7 1.5 8 1.5z" /><circle cx="6" cy="7" r="1" fill="#fff" /><circle cx="10" cy="7" r="1" fill="#fff" /></svg>,
  spark: <svg viewBox="0 0 16 16" aria-hidden="true"><path d="M8 1l1.6 4.4L14 7l-4.4 1.6L8 13l-1.6-4.4L2 7l4.4-1.6z" /></svg>,
};

function StoryCard({ index, active, cycle, slot, glow = false, depth = 1, title, meta, icon, children }) {
  const state = cardState(index, active);
  return (
    <div className={`fcard ${slot} ${state}${glow && state !== 'upcoming' ? ' glow' : ''}`} style={{ '--depth': depth, '--step-ms': `${stepDuration(index)}ms` }}>
      <div className="fc-head">
        <span className="fc-step">{state === 'done' ? '✓' : index + 1}</span>
        <span className={`fc-ico${icon === 'ghost' ? ' ghost' : ''}`}>{Icon[icon]}</span>
        <strong>{title}</strong>
        <span className="fc-dim">{meta}</span>
      </div>
      {children}
      {state === 'active' && <span key={cycle} className="fc-progress" />}
    </div>
  );
}

function StoryCards({ active, cycle, report }) {
  const f = FINDING;
  const at = `${f.file}:${f.line}`;
  const reached = (i) => i <= active;
  const props = (i) => ({ index: i, active, cycle, slot: STEPS[i].slot });
  return (
    <div className="cards" aria-hidden="true">
      <StoryCard {...props(0)} depth={1.2} icon="terminal" title="warden check" meta="git push">
        <div className="fc-row"><span className="tag t-block">BLOCKED</span><span>1 finding at or above high</span></div>
        <div className="fc-code"><span className="sev sev-high">high</span> {f.rule} {f.title}<br /><span className="fc-dim">{f.fn}() · {at}</span></div>
        <div className="fc-note">Push stopped before it left your machine.</div>
      </StoryCard>

      <StoryCard {...props(1)} depth={0.8} icon="spark" title="AI explain" meta={`${f.fn}()`}>
        <p className="fc-title">The vault authority is never asked to sign</p>
        <div className="fc-row"><span className="tag t-drain">Drains funds</span><span className="fc-dim">high confidence · {f.rule}</span></div>
        <ol className="fc-steps"><li>Pass the vault's authority address, unsigned</li><li>Call {f.fn} to your own wallet</li></ol>
      </StoryCard>

      <StoryCard {...props(2)} depth={1.4} icon="branch" title="Fix" meta="lib.rs">
        <div className="fc-code diff">
          <span className="del">-  pub authority: AccountInfo&lt;'info&gt;,</span><br />
          <span className="add">+  pub authority: Signer&lt;'info&gt;,</span>
        </div>
        <div className="fc-note">The authority must now sign every withdraw.</div>
      </StoryCard>

      <StoryCard {...props(3)} depth={0.9} icon="terminal" title="warden check" meta="git push">
        <div className="fc-row"><span className="tag t-pass">PASS</span><span>0 findings at or above high</span></div>
        <div className="fc-note">{f.rule} resolved in {f.fn}(). Push continues.</div>
      </StoryCard>

      <StoryCard {...props(4)} depth={0.7} icon="shield" title="warden deploy" meta="devnet">
        <div className="fc-row"><span className="tag t-pass">PASS</span><span>gate passed, deploying</span></div>
        <div className="fc-code"><span className="fc-dim">$</span> anchor deploy --provider.cluster devnet<br />{reached(4) ? <span className="fc-ok-text">Deploy success</span> : <span className="fc-dim">waiting for the gate…</span>}</div>
      </StoryCard>

      <StoryCard {...props(5)} depth={1.3} glow icon="ghost" title="Phantom" meta="devnet">
        <p className="fc-title">Attest {report}</p>
        {reached(5)
          ? <div className="fc-ok"><svg viewBox="0 0 16 16" aria-hidden="true"><circle cx="8" cy="8" r="7" /><path d="m4.8 8.2 2.1 2.1 4.3-4.6" fill="none" stroke="#fff" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" /></svg>Confirmed · PASS recorded on-chain</div>
          : <div className="fc-note">Waiting for the passing report…</div>}
        {active === 5 && <svg className="big-check" viewBox="0 0 52 52" aria-hidden="true"><path d="m14 27 8 8 17-18" /></svg>}
      </StoryCard>
    </div>
  );
}

/** Plays the story: one step at a time, holding on the last before restarting. */
function useStory() {
  const [step, setStep] = useState(() => (reducedMotion() ? STEPS.length - 1 : 0));
  const [cycle, setCycle] = useState(0);
  useEffect(() => {
    if (reducedMotion()) return undefined;
    const t = setTimeout(() => {
      setStep((s) => nextStep(s));
      setCycle((c) => c + 1);
    }, stepDuration(step));
    return () => clearTimeout(t);
  }, [step]);
  return { step, cycle, mood: STEPS[step].mood };
}

// ---------------------------------------------------------------------------
// Get started: commands with copy buttons
// ---------------------------------------------------------------------------

const TABS = [
  { id: 'gate', label: 'Gate', rows: [['Check', 'warden check'], ['Deploy', 'warden deploy -- anchor deploy']] },
  { id: 'hook', label: 'Pre-push', rows: [['Install', 'warden install-hooks'], ['Bypass once', 'git push --no-verify']] },
  { id: 'ci', label: 'GitHub CI', rows: [['Gate + SARIF', 'warden check --sarif warden.sarif --summary "$GITHUB_STEP_SUMMARY"']] },
  { id: 'ai', label: 'AI explain', rows: [['Map', 'warden explain programs/'], ['Explain', 'warden explain programs/ --ai']] },
];

function CopyButton({ text }) {
  const [done, setDone] = useState(false);
  async function copy() {
    try {
      await navigator.clipboard.writeText(text);
      setDone(true);
      setTimeout(() => setDone(false), 1400);
    } catch {
      // clipboard blocked: the command is still selectable
    }
  }
  return (
    <button type="button" className="copy" onClick={copy} aria-label={done ? 'Copied' : `Copy: ${text}`} title={done ? 'Copied' : 'Copy'}>
      {done
        ? <svg viewBox="0 0 16 16" aria-hidden="true"><path d="m3.5 8.5 3 3 6-7" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" /></svg>
        : <svg viewBox="0 0 16 16" aria-hidden="true"><rect x="5" y="5" width="8" height="8" rx="1.5" fill="none" stroke="currentColor" strokeWidth="1.4" /><path d="M3 10.5V4a1 1 0 0 1 1-1h6.5" fill="none" stroke="currentColor" strokeWidth="1.4" /></svg>}
    </button>
  );
}

function Commands() {
  const [tab, setTab] = useState('gate');
  const current = TABS.find((t) => t.id === tab);
  return (
    <div className="commands">
      <div className="ctabs" role="tablist" aria-label="How to use Warden">
        {TABS.map((t) => (
          <button key={t.id} type="button" role="tab" aria-selected={tab === t.id} className={tab === t.id ? 'on' : ''} onClick={() => setTab(t.id)}>{t.label}</button>
        ))}
      </div>
      <div className="crows" role="tabpanel">
        {current.rows.map(([label, cmd]) => (
          <div className="crow" key={cmd}>
            <span className="clabel">{label}</span>
            <code>{cmd}</code>
            <CopyButton text={cmd} />
          </div>
        ))}
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Page
// ---------------------------------------------------------------------------

const FEATURES = [
  { t: 'Smart contracts', d: 'Anchor and native Rust: missing signer and owner checks, arbitrary CPIs, type cosplay, PDA sharing, reinitialization, unsafe closes. Parsed with syn, not grep.' },
  { t: 'Packages', d: 'npm, yarn, pnpm and Cargo lockfiles: compromised releases, typosquats, install scripts, and live OSV.dev advisories when you allow it.' },
  { t: 'Client code', d: 'Keys in source, blind signing, transactions built from request input. The mistakes that drain users, not just programs.' },
  { t: 'Deployed programs', d: 'Who can upgrade it: a single wallet key, a PDA, or nobody. Plus OtterSec verified-build status.' },
];

const HOW_STEPS = [
  { n: '01', t: 'Scan', d: 'Every push, deploy and pull request runs the same gate on your programs, dependencies and client code.' },
  { n: '02', t: 'Explain', d: 'The AI walks every instruction: who can call it, what it moves, and each path an attacker could take to your funds.' },
  { n: '03', t: 'Block or ship', d: 'PASS ships. BLOCKED stops the deploy, writes an audit report, and can attest the result on-chain with your wallet.' },
];

export function Landing() {
  return (
    <WalletProvider>
      <LandingPage />
    </WalletProvider>
  );
}

function LandingPage() {
  const story = useStory();
  const [report] = useState(() => reportName());
  const [pref, setPref] = useState(readPref);
  const [now, setNow] = useState(() => new Date());
  const theme = resolveTheme(pref, now);
  const canvasRef = useRef(null);
  const skyRef = useRef(null);

  useEffect(() => {
    const raf = requestAnimationFrame(() => document.documentElement.classList.add('ready'));
    return () => cancelAnimationFrame(raf);
  }, []);

  useEffect(() => {
    const id = setInterval(() => setNow(new Date()), 60000);
    return () => clearInterval(id);
  }, []);

  useEffect(() => {
    document.documentElement.dataset.time = theme;
    skyRef.current?.setMode(theme);
  }, [theme]);

  useEffect(() => {
    if (!canvasRef.current) return undefined;
    skyRef.current = createSky(canvasRef.current, { mode: theme, reducedMotion: reducedMotion() });
    return () => skyRef.current?.destroy();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const cycle = () => {
    const p = nextPref(pref);
    setPref(p);
    writePref(p);
  };
  const label = pref === 'auto' ? `Auto (${theme})` : pref === 'morning' ? 'Morning' : 'Evening';

  return (
    <div className="landing">
      <header className="nav">
        <a className="logo" href="#top" aria-label="Warden home">
          <svg viewBox="0 0 32 32" aria-hidden="true"><path d="M16 2 4 7v8c0 7.2 5.1 13.4 12 15 6.9-1.6 12-7.8 12-15V7z" /><path className="tick" d="m11 16 3.5 3.5L21.5 12" /></svg>
          <span>Warden</span>
        </a>
        <nav aria-label="Sections">
          <a href="#checks">What it checks</a>
          <a href="#how">How it works</a>
          <a href="#explain">AI explainer</a>
        </nav>
        <button type="button" className="time-toggle" onClick={cycle} title="Switch between auto (by local time), morning and evening" aria-label={`Theme: ${label}`}>
          {theme === 'morning'
            ? <svg viewBox="0 0 20 20" aria-hidden="true"><circle cx="10" cy="10" r="4" /><path d="M10 1.5v2.2M10 16.3v2.2M1.5 10h2.2M16.3 10h2.2M4 4l1.6 1.6M14.4 14.4 16 16M4 16l1.6-1.6M14.4 5.6 16 4" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" /></svg>
            : <svg viewBox="0 0 20 20" aria-hidden="true"><path d="M15.5 12.6A6.5 6.5 0 0 1 7.4 4.5 6.5 6.5 0 1 0 15.5 12.6z" /></svg>}
          <span>{label}</span>
        </button>
        <ConnectWallet variant="nav" />
      </header>

      <section className="hero" id="top">
        <canvas ref={canvasRef} className="sky" aria-hidden="true" />
        <div className="hero-fade" aria-hidden="true" />
        <StoryCards active={story.step} cycle={story.cycle} report={report} />
        <div className="hero-inner" id="start">
          <Mascot mood={story.mood} pulse={story.cycle} />
          <h1>Nothing unsafe ships.</h1>
          <p className="lede">
            Warden is the security gate for Solana. It checks your programs, packages and client code on every push and deploy,
            explains each path an attacker could take to your funds, and blocks the release until it's fixed.
          </p>
          <ConnectWallet />
          <Commands />
        </div>
        <a className="scroll" href="#checks" aria-label="Scroll to what Warden checks">
          <span>Scroll</span>
          <svg viewBox="0 0 16 24" aria-hidden="true"><rect x="1" y="1" width="14" height="22" rx="7" fill="none" stroke="currentColor" strokeWidth="1.5" /><circle className="wheel" cx="8" cy="7" r="1.6" /></svg>
        </a>
      </section>

      <section className="section" id="checks">
        <h2>Four places funds leak. One gate.</h2>
        <div className="grid4">
          {FEATURES.map((f) => (
            <article className="panel-card" key={f.t}>
              <h3>{f.t}</h3>
              <p>{f.d}</p>
            </article>
          ))}
        </div>
      </section>

      <section className="section" id="how">
        <h2>Scan. Explain. Block or ship.</h2>
        <div className="steps">
          {HOW_STEPS.map((s) => (
            <article className="panel-card step" key={s.n}>
              <span className="step-n">{s.n}</span>
              <h3>{s.t}</h3>
              <p>{s.d}</p>
            </article>
          ))}
        </div>
      </section>

      <section className="section split" id="explain">
        <div>
          <h2>Know every way your wallet could be drained.</h2>
          <p className="lede left">
            Static rules find bugs. Warden's AI explains the contract: for every instruction it says what it does, who can really
            call it, what it can move, and the step-by-step paths, alone or chained, that end with funds in an attacker's wallet.
            The answer is checked against your code, and it never overrides the gate.
          </p>
          <p className="fine">Works with Anthropic, Gemini or OpenRouter. Secrets are redacted before anything is sent, and <code>--ai-dry-run</code> shows exactly what would be.</p>
        </div>
        <div className="panel-card explain-demo" aria-label="Example explanation">
          <div className="fc-head"><span className="sev sev-high">high</span><code>withdraw</code><span className="fc-dim">programs/pools/src/lib.rs:12</span></div>
          <dl>
            <dt>Does</dt><dd>Moves tokens from the pool vault to the owner's account, signed by the pool PDA.</dd>
            <dt>Who can call</dt><dd>Any pool owner, including one who created their own pool for the same mint.</dd>
            <dt>Funds moved</dt><dd>Every token in any vault owned by the shared PDA.</dd>
          </dl>
          <div className="path">
            <span className="tag t-drain">Drains funds</span> <strong>Pool squatting</strong>
            <ol><li>Create a pool for the victim's mint.</li><li>Call <code>withdraw</code> with your pool and their vault.</li><li>The shared PDA signs; the vault empties.</li></ol>
          </div>
          <p className="fix"><strong>Fix:</strong> add the pool's key to the signer seeds.</p>
        </div>
      </section>

      <footer className="foot">
        <span>Warden · security gate for Solana</span>
        <span className="fine">Heuristic static analysis and AI explanations are not a replacement for a professional audit. Sample data shown above.</span>
      </footer>
    </div>
  );
}
