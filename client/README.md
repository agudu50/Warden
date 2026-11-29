# client/: Warden dashboard

The Warden web dashboard. It's a React 19 app built with Vite 8 and served by the backend (`warden serve`).

## Run it

```sh
# from the repository root
npm install
npm run build --workspace client         # outputs client/dist/ (needs Node 20.19+ for Vite)
node backend/bin/warden.js serve         # landing page http://localhost:4173, dashboard /app/
```

## Develop

```sh
npm run dev --workspace client           # UI with hot reload on http://localhost:5173 (landing) and /app/ (dashboard)
                                         # /api is proxied to :4173; if no Warden API runs there, the dev server
                                         # starts one for the repository (WARDEN_PROJECT=<dir> picks another project)
npm test --workspace client              # node:test for the pure logic in src/lib/
```

## Look

The dashboard shares the landing page's design: the same morning/evening look chosen by local time (the toggle in the nav is shared with the landing page), a calmer version of the animated sky behind the panels, a floating glass nav, glass panels, and a large headline per tab. The colors are tokens in `src/styles.css` under `html[data-time="morning"]` and `html[data-time="evening"]`; `?time=morning|evening` previews either one.

## What's in it

Three tabs:

| Tab | What it does |
|---|---|
| **Dashboard** (default) | **Vulnerable functions** first: every function in the project's smart contracts that has a finding (or, after *Explain attack paths with AI*, an AI risk of medium or above), riskiest first, with what it moves, its signers and accounts, its findings and, with AI, the step-by-step paths that drain funds. Then the gate KPIs from the audit trail (runs, blocked runs, findings in the latest run, pass rate), and findings by area, severity and the security flow of the **current code**. Everything updates by itself: the server watches the project (`GET /api/events`, server-sent events), so the dashboard rescans when code changes and reloads when a new audit report lands (pre-push hook, CLI, CI, deploy). Where file watching isn't available it polls. |
| **Analyze** | One input (folder, .zip or pasted code) gives both the verdict with its findings table and the vulnerable functions; tick *Explain attack paths with AI* for the attack paths. *Deployed program* looks up a program by address: loader, upgrade authority, verified build. |
| **Audit trail** | Run the project gate, browse the audit reports, attest passing runs on-chain with a wallet, and (with the history database on) the stored stats, AI explanations and attestations. |

The rule catalogue opens from the footer.

## Privacy and safety

- **The browser only reads files Warden can scan** (Rust, JS/TS, manifests, lockfiles, `.env`, `.json`). It skips `node_modules`, `target`, `.git` and other build output, and enforces a 2 MB per-file and 20 MB total limit.
- **The server scans uploads in memory** and never writes or runs them. Zip files are unpacked with limits on entry count, per-entry size and total size.
- **Online advisories and AI analysis are off by default.** They are opt-in per scan, and each checkbox says what it sends.
- **The API only accepts requests from the dashboard itself:** a loopback `Host` header and no cross-site `Origin`. A website you visit can't use it to scan files or spend your AI credits.

## Layout

```
src/
  main.jsx, App.jsx        shell, tabs, theme
  components/              ScanPanel, Results (table + detail + AI block), ProjectPanel, ProgramPanel, RulesPanel
  lib/                     framework-free logic (tested): files.js, findings.js, api.js
  styles.css               theme tokens (light/dark), layout, responsive tables
test/lib.test.js
```

## Wallet

The topbar button connects **Phantom**, or any other wallet that implements the [Wallet Standard](https://github.com/wallet-standard/wallet-standard) (`src/lib/wallet.js`). There's no wallet SDK: the page dispatches `wallet-standard:app-ready` and listens for `wallet-standard:register-wallet`. Before asking the wallet to sign, `inspectAttestationTx` decodes the transaction and checks it: one signature from the connected account (also the fee payer), one `record_attestation` instruction to the configured program, and the expected accounts.

For devnet, turn on Phantom's *Testnet Mode* (Settings → Developer Settings) so it sends to devnet. The dashboard confirms the signature on the network you picked and tells you if it never lands there.

## Landing page

Two pages are built from this folder:

| URL | Source | What |
|---|---|---|
| `/` | `index.html`, `src/landing/` | Landing page |
| `/app/` | `app/index.html`, `src/App.jsx` | Dashboard |

**Connect wallet** on the landing page asks the wallet to connect, then opens the dashboard, which reconnects the same wallet silently (Wallet Standard `connect({silent: true})`; only the wallet's name is remembered in the browser). *Open the dashboard without a wallet* skips it; scanning doesn't need a wallet, attesting does. **Disconnect** in the dashboard forgets the choice.

- **Two looks by local time.** 06:00–17:59 shows a bright morning sky with 3D clouds flying toward the viewer; the evening shows a dark, starlit sky with moonlit clouds. The toggle in the nav cycles auto → morning → evening (remembered in the browser); `?time=morning` or `?time=evening` previews a look without saving it.
- **The sky** (`sky.js`) is a 2D canvas, no WebGL or libraries: pre-rendered shaded cloud sprites placed in 3D with a perspective divide, a little pointer parallax, paused in background tabs, and a single still frame with `prefers-reduced-motion`.
- **The hero cards tell one story** (`src/landing/story.js`), played in order: a push blocked by SOL001 in `withdraw()`, the AI explaining how that drains the vault, the one-line fix, the passing check, the deploy, and the Phantom attestation of the passing report. Upcoming cards are dimmed, the active one is highlighted with a progress bar. The cards are decorative (`aria-hidden`, not selectable) and hidden below 1060px.
- **The mascot** is a solid 3D shield (stacked layers for thickness, CSS perspective) that sways and tilts toward the pointer, hops on each step, spins when the story turns from blocked to passing, and changes face with the story: alert (red glow), focused, happy (green glow). With `prefers-reduced-motion` it stays still.
