# Warden

**A security gate for Solana.** Warden finds vulnerabilities in Solana programs (Anchor and native Rust), their dependencies, JS/TS client code and deployed programs, and **blocks unsafe code** before deploy, before push, and before merge.

```text
$ warden check
Warden check  /work/my-protocol  fail-on: high
  42 file(s) scanned, 1 program(s) checked, 3 finding(s) (1 high, 2 low)

  [HIGH] SOL001 programs/vault/src/lib.rs:31  Missing signer check (Anchor)
    `admin` is AccountInfo without a signer check; anyone can supply this account without its signature.
    Fix: Type the field as `Signer<'info>`, or add `#[account(signer)]`.

BLOCKED  1 finding(s) at or above high.
Report: .warden/reports/2026-11-28T10-15-30-000Z-check.json
```

> **Warden is heuristic static analysis. It does not replace a professional audit.** See [Accuracy and limitations](#accuracy-and-limitations) for measured precision and recall.

**Status:** pre-release. Warden is not yet published to npm and has no license file yet. See [Roadmap](#roadmap).

## Contents

[What Warden checks](#what-warden-checks) · [Install](#install) · [Quick start](#quick-start) · [The security gate](#the-security-gate) · [CI](#ci-github-actions) · [AI contract explainer](#ai-contract-explainer) · [Wallet and attestations](#wallet-and-on-chain-attestations) · [History database](#history-database-neon) · [Architecture](#architecture) · [Accuracy and limitations](#accuracy-and-limitations) · [Privacy](#privacy) · [Roadmap](#roadmap) · [Contributing](#contributing)

## What Warden checks

| Group | Rules | Examples |
|---|---|---|
| **Smart contracts** (Rust) | SOL001–SOL022 | missing signer and owner checks, arbitrary CPI, unchecked accounts, reinitialization, duplicate mutable accounts, unchecked arithmetic, the unchecked instructions sysvar (the Wormhole exploit pattern), insecure account closing, non-canonical bumps, hardcoded keys, type cosplay, PDA sharing |
| **Packages and supply chain** | PKG001–PKG011 | the compromised `@solana/web3.js` 1.95.6/1.95.7, typosquats, deprecated packages, suspicious install scripts, unpinned dependencies, vulnerable `ed25519-dalek`/`curve25519-dalek`, missing `overflow-checks`, committed keys, and an OSV.dev advisory lookup |
| **Client code** (JS/TS) | CLI001–CLI004 | inline secret keys, `skipPreflight: true`, plain-HTTP RPC, servers signing transactions built from request input |
| **Deployed programs** | ONC001–ONC004 | immutable or upgradeable programs, upgrades by a single wallet key vs. a PDA (multisig), verified builds |

**[The full rule catalogue](docs/rules.md)** explains why each rule matters, how to fix it, and its known false positives and negatives, with a tested vulnerable → fixed example for every code rule.

## Install

You need **Node.js 18+**. Building the dashboard needs Node 20.19+, and the optional AST engine needs a Rust toolchain.

**From source** (this repository):

```sh
npm install
npm run build --workspace client           # dashboard (optional)
npm run build:ast --workspace backend      # syn-based Rust engine (optional, recommended)
node backend/bin/warden.js --help          # or: cd backend && npm link, then `warden`
```

**npm** (once published; the name will be `solana-warden` because `warden` is taken):

```sh
npx solana-warden check .
```

**Docker** (dashboard, CLI and AST engine):

```sh
docker build -t warden .
docker run --rm -p 127.0.0.1:4173:4173 -v "$PWD:/project" warden      # dashboard
docker run --rm -v "$PWD:/project" warden check /project              # one-off gate run
```

## Quick start

```sh
warden init                                   # create warden.config.json
warden check                                  # the gate: PASS or BLOCKED, plus an audit report
warden scan . -f json                         # full report (text, json or sarif)
warden program <ADDRESS> -n devnet --verify   # who can upgrade a deployed program?
warden deploy -- anchor deploy                # deploy only if the gate passes
warden install-hooks                          # block git push on high/critical findings
warden serve                                  # landing page http://localhost:4173, dashboard /app/
warden check --ai                             # add AI explanations and fixes (advisory)
```

Exit codes: **0** PASS, **1** BLOCKED (findings at or above `--fail-on`, default `high`), **2** error. For `deploy`, Warden exits with the deploy command's own exit code.

## The security gate

Warden blocks unsafe code at three checkpoints. Every run saves a timestamped audit report in `.warden/reports/`.

| Checkpoint | Command | What happens |
|---|---|---|
| **Before deploy** | `warden deploy -- <your deploy command>` | The gate runs first. The deploy command only runs on PASS, and the report records the command and its exit code. |
| **Before push** | `warden install-hooks` | A pre-push hook blocks the push on BLOCKED, and also when the check can't run. `git push --no-verify` bypasses it; the message says so, and CI still runs. |
| **Before merge** | GitHub Action + branch ruleset | The pull request fails on BLOCKED, with inline annotations and SARIF in code scanning. Making the check required blocks the merge. See [docs/github-ci.md](docs/github-ci.md). |

**Configuration (`warden.config.json`):** fail-on severity, ignored rules and paths, OSV lookup on or off, the network/RPC and `programs` to check on-chain on every gate run, report retention, and the AI provider. Validation is strict, so an unknown key is an error.

**Suppressing findings:** inline with `// warden-ignore SOL010`, or with `.wardenignore` entries (`examples/`, `SOL018`, `SOL010 legacy/**`). Suppressed findings are never dropped: every report lists them, with the comment or entry that suppressed them.

Full reference: [backend/README.md → Security gate](backend/README.md#security-gate).

## CI (GitHub Actions)

```yaml
permissions:
  contents: read
  security-events: write
jobs:
  warden:
    name: Warden security gate
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: <owner>/warden@<commit-sha>
        with:
          fail-on: high
```

The [Action](action.yml):

- builds the AST engine;
- writes a job summary and inline PR annotations, which work without GitHub Advanced Security;
- uploads SARIF to code scanning (validated against the official SARIF 2.1.0 schema);
- fails the job on BLOCKED.

All third-party actions inside it are pinned to commit SHAs. [docs/github-ci.md](docs/github-ci.md) shows how to make the check **required before merging to `main`**. Other CI systems can use `warden check --json <file> --sarif <file> --summary <file>`.

## AI contract explainer

The rules find bugs. The AI explains the contract: for **every instruction handler** it says what the function does, who can actually call it, what SOL, tokens or authority it can move, and which paths an attacker could take through it, alone or chained with other functions, to **drain the program's vaults or the wallets that sign for it**. Each path is step by step, marked `drains_funds` when funds end up with the attacker, and paired with the safeguards already in the code and concrete fixes.

```sh
warden explain programs/            # static map: handlers, accounts, signers, fund movement, findings (no AI)
warden explain programs/ --ai       # + the configured model explains every function and its attack paths
warden explain --ai-dry-run         # print exactly what would be sent; send nothing
warden check --ai                   # gate + a short attack-surface summary (verdict unchanged)
```

Warden first builds a static map without AI. It covers each handler's accounts and constraints, its signer checks, and any token transfers, lamport moves, PDA-signed CPIs, closes and authority changes. Static findings are attached to the function they occur in. The model gets that map plus the source code. Its answer is checked against a JSON schema, and functions it names that aren't in the code are flagged and ignored. The dashboard's **Explain** tab shows the result per function, with draining paths highlighted.

Set `"ai": {"mode": "triage"}` to get the older per-finding verdicts (real issue or false positive) instead of the explainer.

| Provider | `ai.provider` | Default model | Key |
|---|---|---|---|
| Anthropic | `anthropic` | `claude-opus-5-5` | `ANTHROPIC_API_KEY` or `ant auth login` |
| Google Gemini | `gemini` | set `ai.model` | `GEMINI_API_KEY` |
| OpenRouter | `openrouter` | set `ai.model` | `OPENROUTER_API_KEY` |

- **Advisory only:** AI output never changes PASS/BLOCKED, because scanned code could contain text written to talk a model out of a finding.
- **What is sent:** explain mode sends the static map and the program's source (up to about 160k characters per program), with secrets redacted. Triage mode sends about 40 lines around each finding. `--ai-dry-run` prints exactly what would be sent, and sends nothing.
- **Use the paths as leads, not proof.** A model can miss a path or describe one the code already blocks; verify each before acting on it.

## Wallet and on-chain attestations

Connect **Phantom** (or any [Wallet Standard](https://github.com/wallet-standard/wallet-standard) wallet such as Solflare or Backpack) in the dashboard, then sign an attestation of a saved audit report with the [`warden-attest`](smart-contract/) program. It records the report file's SHA-256, a hash of the commit and the finding counts, so anyone with the report can verify which wallet checked which commit and what it found.

- **No wallet SDK.** The dashboard speaks the Wallet Standard handshake directly, so `@solana/web3.js` and the wallet adapters are not dependencies.
- **Warden never holds a key.** The backend builds the unsigned transaction, and the dashboard decodes it and refuses to sign unless it is exactly one `record_attestation` to the configured program, paid and signed by the connected wallet. The wallet shows it before you approve.
- **Byte layout pinned on both sides.** The program's Rust tests and the JS tests check the same discriminator, instruction and account vectors.
- **Not deployed yet.** The program id is a placeholder until you build and deploy it (Solana CLI + Anchor; see [smart-contract/README.md](smart-contract/README.md)). Until then, **Attest** explains that the program isn't deployed on the selected network.

## History database (Neon)

With `"database": {"enabled": true}`, every gate run (`check`, `deploy`, pre-push, dashboard), every AI contract explanation and every attestation read from the chain is also stored in Postgres. The dashboard's **History** tab shows pass rate, recent runs, stored explanations and attestations, across machines and CI.

```sh
cp .env.example .env            # DATABASE_URL (pooled) + DATABASE_URL_UNPOOLED (direct), git-ignored
warden db migrate               # apply backend/db/migrations/*.sql over the direct connection
warden db push                  # upload existing .warden/reports/
warden db status
```

- **Best effort.** A database outage becomes a warning; it never changes PASS/BLOCKED.
- **What's stored:** the report JSON with absolute local paths removed, the explanation JSON and attestation fields. The project is identified by a hash of its git remote, not its path.
- **Driver:** `pg` (node-postgres), loaded only when the database is on. Connection strings come from environment variables or `.env`, never from the config.

## Architecture

```mermaid
flowchart LR
  subgraph Entry["Entry points"]
    CLI["CLI<br/>check · deploy · scan · program"]
    HOOK["pre-push hook"] --> CLI
    ACT["GitHub Action"] --> CLI
    UI["React dashboard<br/>(client/)"] --> API["warden serve<br/>JSON API"]
  end
  CLI --> GATE["gate.js<br/>config · ignores · verdict · audit report"]
  API --> GATE
  API --> SCAN
  GATE --> SCAN["scanner.js<br/>walk · classify · in-memory uploads"]
  SCAN -->|"*.rs"| RUST["Rust rules SOL001–022"]
  RUST --- AST["warden-ast (Rust + syn)<br/>or heuristic parser"]
  SCAN -->|"manifests, lockfiles, .env"| PKG["Package rules PKG001–011"]
  SCAN -->|"*.js / *.ts"| JS["Client rules CLI001–004"]
  PKG -.->|"--online"| OSV[("OSV.dev")]
  GATE --> ONC["On-chain checks ONC001–004"] -.-> RPC[("Solana RPC")]
  GATE -.->|"--ai"| AI["AI contract explainer<br/>Anthropic · Gemini · OpenRouter"]
  GATE --> OUT["text · JSON · SARIF · job summary<br/>.warden/reports/"]
```

| Folder | What it is |
|---|---|
| [backend/](backend/) | The Warden engine and CLI (Node.js). `@anthropic-ai/sdk` is its only runtime dependency, used only by the Anthropic AI provider. [Reference](backend/README.md) |
| [backend/ast/](backend/ast/) | `warden-ast`: a Rust + [`syn`](https://docs.rs/syn) helper that gives the Rust rules the real parse tree |
| [backend/examples/](backend/examples/) | Vulnerable and safe fixtures for every rule (intentionally vulnerable; never deploy them) |
| [backend/eval/](backend/eval/) | The accuracy evaluation against public repositories at pinned commits |
| [client/](client/) | React 19 + Vite dashboard. [Guide](client/README.md) |
| [smart-contract/](smart-contract/) | `warden-attest`: an Anchor program for on-chain scan attestations, signed from the dashboard with Phantom |
| [docs/](docs/) | The [rule catalogue](docs/rules.md) and the [CI guide](docs/github-ci.md) |

**Design principles:**

- **Scanned code is never executed:** it's parsed as text or by `syn`, and uploads stay in memory.
- **Few dependencies:** the backend uses Node's built-ins; the dashboard only needs React and Vite.
- **Secrets are redacted** in every report, prompt and doc.
- **Every rule documents its known false positives and false negatives.**

## Accuracy and limitations

Measured in [backend/eval/RESULTS.md](backend/eval/RESULTS.md):

| | Precision | Recall |
|---|---|---|
| Labeled sets (Warden fixtures + [sealevel-attacks](https://github.com/coral-xyz/sealevel-attacks)), AST engine | 100% | 97% |
| Labeled sets, heuristic engine | 100% | 94% |
| High/critical findings in real example code ([program-examples](https://github.com/solana-developers/program-examples), [anchor](https://github.com/coral-xyz/anchor)), manually reviewed | ~47% | not measured |

The labeled sets are small, and the rules were tuned during the evaluation. **The real-world number is the honest one:** about half of the high/critical findings on real code need triage. Pair a `high` gate with reviewed suppressions, and use `warden explain --ai` to understand the riskiest functions.

Known limitations:

- **Not covered:** account-data matching (checking a deserialized field such as a token owner against the signer). Type cosplay, PDA sharing and manual reinitialization are covered by SOL020–SOL022, but have only been validated on the labeled sets: they produce no findings in the public example repos.
- **No cross-function analysis:** helpers taking `&AccountInfo` cause false positives, and checks done in other functions aren't seen.
- **Macros aren't expanded,** so accounts created inside macros are invisible to the AST rules.
- **SOL002** reports native programs whose signers are enforced by the program they call into.
- **On-chain checks:** loader-v4 programs aren't decoded, and multisig thresholds aren't inspected.
- **The dashboard has no authentication.** It binds to `127.0.0.1` and rejects cross-site requests.
- **Not yet tested in their real environments:** the Docker image (not built yet), the GitHub Action on GitHub, live AI providers, a real Phantom extension and a deployed `warden-attest` (all tested with mocks and host-side Rust tests so far).

## Privacy

Nothing leaves your machine unless you ask for it:

| Feature | Sends | To |
|---|---|---|
| `--online` (PKG011) | ecosystem, package name, version | api.osv.dev |
| `--ai`, `warden explain --ai` | explain mode: the static map and the program source, redacted; triage mode: rule metadata, the finding and about 40 redacted lines | your configured AI provider |
| `warden program`, `programs` in the config | program addresses | your Solana RPC (credentials in RPC URLs are never printed) |
| `--verify` | the program address | verify.osec.io |
| `database.enabled` | gate reports (findings, snippets, commit), AI explanations, attestations | your Postgres (e.g. Neon) |
| **Attest** (dashboard) | your wallet address and the report hash (to the RPC); the signed transaction, which puts the report hash, commit hash and counts on-chain publicly | your Solana RPC, your wallet |

## Roadmap

- **Rules:** account-data matching; cross-function analysis for helpers; real-world validation of SOL020–SOL022.
- **On-chain:** decode loader-v4; read Squads multisig thresholds; monitor upgrade-authority changes and alert on them.
- **Attestations:** deploy `warden-attest` to devnet; `anchor test` suite; `warden check --attest` from the CLI with a keypair or hardware wallet; verify an attestation from a report file alone.
- **Packaging:** prebuilt `warden-ast` binaries without install scripts; publish to npm; choose a license.
- **Usability:** watch mode; SARIF fingerprints for stable alert tracking; AI-suggested patches as PR suggestions.
- **Validation:** live AI-provider evaluation, and labeled evaluation on more public programs.

## Contributing

See **[CONTRIBUTING.md](CONTRIBUTING.md)**. It walks through adding a rule: metadata, the check, vulnerable and safe fixtures, generated docs and the accuracy evaluation. It also covers the review checklist.

```sh
npm test                                   # backend (316+ tests, incl. both Rust engines when warden-ast is built)
npm test --workspace client
npm run docs --workspace backend           # regenerate docs/rules.md and the README rule tables
npm run eval --workspace backend           # precision/recall on the pinned public repositories
```

This repository runs its own gate: see [warden.config.json](warden.config.json), [.wardenignore](.wardenignore) and [.github/workflows/warden.yml](.github/workflows/warden.yml).
