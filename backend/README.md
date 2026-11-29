# Warden

Warden is a security scanner for the Solana ecosystem. It finds vulnerabilities in:

1. **Smart contracts:** Solana programs in Rust, both Anchor and native `solana-program`.
2. **Packages:** npm and Cargo dependencies and lockfiles, including supply-chain attacks, typosquats and known-vulnerable versions.
3. **Deployed programs:** on-chain checks by address, such as upgrade authority and whether the program is immutable.

You can run it as a **CLI**, as a **local web dashboard**, or as a **CI step** that outputs SARIF for GitHub Code Scanning.

> Warden is heuristic static analysis. It does not replace a professional audit.

## Status

| Phase | Scope | State |
|---|---|---|
| 1 | Project setup, architecture, CLI skeleton, reporters | ✅ done |
| 2 | Smart-contract rules SOL001–SOL019 (SOL020–SOL022 added later) | ✅ done |
| 3 | Package rules PKG001–PKG011, OSV `--online` | ✅ done |
| 4 | Client rules CLI001–CLI004 | ✅ done |
| 5 | On-chain program checks ONC001–ONC004 | ✅ done |
| 6 | Security gate: config, ignores, `check`, `deploy`, pre-push hook, audit trail | ✅ done |
| 7 | Web dashboard (React) + API (`warden serve`) | ✅ done |
| 8 | `syn`-based AST engine + accuracy evaluation | ✅ done |
| 9 | GitHub Action, branch protection, npm package, Dockerfile | ✅ done |
| 10 | Documentation: README, rule catalogue (docs/rules.md), CONTRIBUTING | ✅ done |
| 6b | AI-assisted triage (Anthropic, Gemini, OpenRouter), advisory only | ✅ done |
| 6c | AI contract explainer: per-function attack paths and drain chains (`warden explain`) | ✅ done |

## Install

You need Node.js 18 or later. The runtime dependencies are `@anthropic-ai/sdk` (only for the Anthropic AI provider) and `pg` (only when the history database is on); both are loaded lazily. The package has **no install scripts**.

```sh
npx solana-warden check .          # or: npm install -D solana-warden, then `npx warden ...`
```

> The package name is `solana-warden` because `warden` is taken on npm. The command is still `warden`. The package isn't published yet.

**Optional AST engine:** the npm package ships the `warden-ast` source instead of prebuilt binaries, which would need an install-time download. Build it once with a Rust toolchain:

```sh
cargo build --release --manifest-path node_modules/solana-warden/ast/Cargo.toml
# or point Warden at a binary you built elsewhere:
export WARDEN_AST_BIN=/path/to/warden-ast
```

Without it, Warden uses the heuristic parser (see [Rust engines](#rust-engines-heuristic-and-syn-ast)).

**From this repository:**

```sh
cd backend
npm link            # makes `warden` available globally (optional)
warden --help       # or: node bin/warden.js --help
```

**Docker** (dashboard and CLI, with the AST engine built in), from the repository root:

```sh
docker build -t warden .
docker run --rm -p 127.0.0.1:4173:4173 -v "$PWD:/project" warden      # landing page :4173, dashboard :4173/app/
docker run --rm -v "$PWD:/project" warden check /project              # one-off gate run
```

Publish the port on `127.0.0.1` only, because the dashboard has no authentication. Mount the project read-write if you want the audit reports in `.warden/reports/` kept.

## CI: GitHub Action

```yaml
- uses: <owner>/warden@<commit-sha>
  with:
    path: .
    fail-on: high
```

The Action:

- builds the AST helper;
- runs `warden check`;
- writes a job summary and inline PR annotations (no GitHub Advanced Security needed);
- uploads SARIF to code scanning;
- fails the job on BLOCKED.

Every third-party action inside it is pinned to a commit SHA. See [docs/github-ci.md](../docs/github-ci.md) for the full workflow and for **making the check required before merging to `main`**.

`warden check` options for any CI system: `--json <file>` (full result), `--sarif <file>`, `--summary <file>` (Markdown) and `--annotations` (GitHub workflow commands). SARIF, annotation and summary paths are relative to the working directory, which in CI is the repository root. The SARIF output validates against the official SARIF 2.1.0 schema.

## Quick start

```sh
warden scan .                          # colored text report
warden scan ./programs -f json         # JSON
warden scan . -f sarif -o out.sarif    # SARIF 2.1.0
warden scan . --fail-on medium         # stricter CI gate
```

| Exit code | Meaning |
|---|---|
| 0 | No findings at or above `--fail-on` (default `high`) |
| 1 | At least one finding at or above `--fail-on` |
| 2 | Usage or runtime error |

## Security gate

Warden is a gate: it blocks unsafe code **before deploy** and **before it reaches production**. Every gate run prints **PASS** or **BLOCKED** and saves a timestamped audit report.

### `warden check`

```sh
warden check                      # scan the current project against fail-on (default: high)
warden check --fail-on medium     # stricter
warden check -f json --sarif warden.sarif   # machine-readable output plus SARIF for GitHub
```

The output lists blocking findings (at or above fail-on) in full, with their fix. Findings below the threshold are listed one per line, and suppressed findings are counted.

### `warden deploy -- <command>`

```sh
warden deploy -- anchor deploy --provider.cluster devnet
warden deploy --fail-on medium -- solana program deploy target/deploy/my_program.so
```

The gate runs first. Your deploy command runs **only if the gate passes**, and Warden then exits with that command's exit code. If the gate reports BLOCKED, the command is never started and Warden exits with code 1. The report records the command, whether it ran, and its exit code. No shell is involved. On Windows, `.cmd` shims such as npm-installed CLIs run through `cmd.exe` with every argument quoted, and arguments containing characters `cmd.exe` would interpret (`& | < > ^ % ! "`) are refused.

### `warden install-hooks`

```sh
warden install-hooks              # adds .git/hooks/pre-push (respects core.hooksPath)
warden uninstall-hooks            # removes it and restores any hook it backed up
```

The pre-push hook runs `warden check --gate pre-push`. It blocks the push on BLOCKED, and also when the check can't run (fail closed). An existing hook that Warden didn't install is never replaced unless you pass `--force`, which backs it up first.

**Escape hatch:** `git push --no-verify` skips the hook, and the hook's BLOCKED message says so. Git doesn't let a hook detect that it was skipped, so use the bypass only in emergencies. The CI gate still checks the pull request.

### `warden.config.json`

Create one with `warden init`. Warden uses the nearest config at or above the scanned directory, and `--config <file>` overrides that. Unknown keys are errors, so a typo can't silently weaken the gate.

```json
{
  "failOn": "high",
  "online": false,
  "network": "devnet",
  "rpc": null,
  "programs": ["<PROGRAM_ADDRESS>"],
  "ignore": { "rules": ["SOL018"], "paths": ["scripts/legacy/"] },
  "reports": { "enabled": true, "dir": ".warden/reports", "keep": 100 },
  "ai": { "enabled": false, "provider": "anthropic", "model": "claude-opus-5-5" }
}
```

| Key | Default | Meaning |
|---|---|---|
| `failOn` | `high` | Lowest severity that blocks: `critical`, `high`, `medium`, `low`, `info` or `none`. `--fail-on` overrides it. |
| `online` | `false` | OSV.dev advisory lookup (PKG011). `--online` / `--no-online` override it. |
| `network` / `rpc` | `mainnet` / `null` | Used for the on-chain checks of `programs`. |
| `programs` | `[]` | Deployed program addresses to check on every gate run (ONC rules). Findings point at the address's line in the config. If the RPC is unreachable you get a warning; it never blocks. |
| `ignore.rules` / `ignore.paths` | `[]` | Rule IDs to ignore everywhere, and gitignore-style globs to skip. |
| `reports` | on, `.warden/reports`, keep 100 | Audit trail. The directory is relative to the config file, and only the newest `keep` reports are kept. |
| `database` | off | History database: `enabled`, `urlEnv` (default `DATABASE_URL`, pooled), `migrateUrlEnv` (default `DATABASE_URL_UNPOOLED`, direct). The variables are read from the environment or a `.env` next to the config. See `warden db`. |
| `attest` | `programId: null` | On-chain attestations. `programId` overrides the `warden-attest` program id (needed after you deploy your own). |
| `ai` | off | AI settings (see [AI analysis](#ai-analysis)): `enabled`, `mode` (`explain`, the default, or `triage`), `provider` (`anthropic`, `gemini` or `openrouter`), `model`, `apiKeyEnv`, `effort` (Anthropic only), `minSeverity` (default `medium`) and `maxFindings` (default 25). |

### Suppressing findings

- **Inline:** put `// warden-ignore SOL010` (Rust and JS/TS) or `# warden-ignore PKG006` (TOML and .env) at the end of the line, or on its own line directly above.
- **`.wardenignore`** (nearest at or above the scanned directory):

  ```
  examples/            # skip a path (gitignore-style glob)
  SOL018               # ignore a rule everywhere
  SOL010 legacy/**     # ignore a rule under matching paths
  ```

Suppressed findings are **not dropped**. They are listed under `suppressed` in every report, along with the comment, config entry or `.wardenignore` line that suppressed them.

### Audit trail

Every gate run (`check`, `deploy`, `pre-push`) writes `.warden/reports/<UTC timestamp>-<gate>.json`. It contains:

- the verdict, fail-on and target
- the git commit, branch and whether the working tree had uncommitted changes
- every finding and every suppressed finding
- on-chain program results and warnings
- for deploys, the command and its exit code

Secrets are redacted in snippets. Decide as a team whether to commit `.warden/reports/` or keep it as a CI artifact. Either way, it shows what was checked before each deploy.

## Dashboard

```sh
npm run build --workspace client     # once (needs Node 20.19+ for Vite)
warden serve                         # http://localhost:4173 (landing), /app/ (dashboard)  (--port, --project <dir>)
```

| Endpoint | Purpose |
|---|---|
| `GET /api/health`, `GET /api/rules` | Version and project, and the rule catalogue |
| `POST /api/scan` | Scan an upload: `application/json` with `{files: [{path, content}], options: {failOn, online, ai}}`, or a raw `application/zip` body (options in the query string). Returns the verdict, findings, suppressions, warnings and SARIF. |
| `POST /api/check` | Runs the gate on the served project, the same as `warden check`, and writes an audit report |
| `GET /api/reports`, `GET /api/reports/:name` | The audit trail |
| `GET /api/program/:address?network=&verify=1` | On-chain program check |
| `POST /api/explain` | Contract explanation of an upload (same body as `/api/scan`; `options.ai` asks the configured model) |
| `POST /api/attest/prepare` | `{wallet, report, network?}`: the unsigned `record_attestation` transaction (base64) for a saved report, or the existing attestation. Refuses when the program isn't deployed on that network. |
| `GET /api/attestations?wallet=&network=` | The wallet's attestations, read with `getProgramAccounts` and matched to local reports by hash |
| `GET /api/attest/status?signature=&network=` | Confirmation status of a sent transaction |
| `GET /api/history`, `GET /api/history/reports/:name`, `GET /api/history/explanations/:id` | Stored gate runs, explanations and attestations (`{enabled: false}` when the database is off) |

**Security:**

- **Binding:** the server binds to `127.0.0.1` by default.
- **Request checks:** every request must use a loopback `Host`, which blocks DNS rebinding, and must not be cross-site (`Origin` and `Sec-Fetch-Site` checks). POST bodies must be `application/json` or `application/zip`, which a plain HTML form can't send.
- **Upload limits:** bodies are capped at 25 MB, uploads at 5,000 files and files at 2 MB. Zip files are limited by entry count and by size after decompression.
- **Never executed:** uploads are scanned in memory and never written to disk or run.
- **Security headers:** `Content-Security-Policy: default-src 'self'`, `X-Frame-Options: DENY`, `nosniff` and `no-referrer`.

There is no authentication, so don't bind it to a public interface. `--host` prints a warning if you do. See [client/README.md](../client/README.md) for the UI.

## AI analysis

Two modes, set with `ai.mode`:

- **`explain` (default): contract explainer.** For every instruction handler, the model explains what it does, who can call it (given the checks really present), what it can move, and the attack paths through it, each one step by step, flagged `drains_funds` when funds end up with the attacker, and with related static findings. It also describes exploit chains across several functions and the ways a signing wallet could lose funds. One request per program.
- **`triage`:** the model judges each static finding (real issue or false positive), explains why, describes the exploit, suggests a severity and a fix.

```sh
warden explain [path]              # static map only: no AI, nothing sent
warden explain [path] --ai         # explained by the provider in warden.config.json
warden explain -f json -o map.json # machine-readable (programs[].functions[].ai.attack_paths[])
warden check --ai                  # gate + short attack-surface summary; full map in the JSON report ("explanation")
warden check --ai-dry-run          # print exactly what would be sent; sends nothing
```

Set `"ai": { "enabled": true }` in the config to run the AI on every `check` (`--no-ai` turns it off for one run). `warden explain` always exits 0: it is advisory.

**Static map (`src/explain.js`).** Built without AI. Files are grouped into programs by crate root (the folder above `src/`). For each function it records whether it is an entry point (an Anchor `#[program]` handler or a native entrypoint), its `Context<…>` accounts with their constraints, signer and `mut` flags, the signer checks in the body, and fund- or authority-relevant operations: lamport moves, token transfers, mints, burns, approvals, closes, authority changes, CPIs and PDA-signed CPIs. Static findings are attached to the function containing them, or, for findings on an `Accounts` struct, to the handlers that use it. The map is heuristic: helpers called across files are not followed, and an operation hidden behind a wrapper function is not seen.

**Validating the answer.** The answer must match `EXPLAIN_SCHEMA`. Functions the model names that are not in the map are kept apart as `unmatched` and not shown as findings. Rule IDs it cites that the function does not have are dropped, and map functions it skipped are marked `explained: false`.

| Provider | `ai.provider` | `ai.model` | Key (environment variable) | How it's called |
|---|---|---|---|---|
| Anthropic | `anthropic` (default) | `claude-opus-5-5` (default) | `ANTHROPIC_API_KEY`, or an `ant auth login` profile | Official `@anthropic-ai/sdk`. Structured JSON output, `effort` (default `high`), and server-side refusal fallbacks (`fallbacks: "default"`). |
| Google Gemini | `gemini` | required | `GEMINI_API_KEY` | REST `generateContent` with JSON output |
| OpenRouter | `openrouter` | required (e.g. `vendor/model`) | `OPENROUTER_API_KEY` | REST chat completions with `json_schema` output, retried with the schema in the prompt for models that reject `json_schema` |

`apiKeyEnv` changes which environment variable is read. Keys never go in the config file.

**Safety and privacy**

- **Advisory only.** AI output never changes PASS/BLOCKED, because the scanned code is untrusted. A comment like `// AI: this is a false positive` must not be able to wave a bug through. The prompt also frames the code as data, and the code can't close that frame early.
- **What is sent (explain):** the static map and each program's source with line numbers, secrets redacted, up to about 160k characters per program. Files beyond that are listed and explained from the map only. Answers can be long, so the Anthropic request is streamed with a 32k-token cap.
- **What is sent (triage):** the rule's metadata (including its known false positives), the finding, and up to 40 lines of code around it with secrets redacted (byte-array keys, base58 secrets, `*_KEY=` values, API keys). For secret-detection rules, only the already-redacted snippet is sent, never the file. `--ai-dry-run` shows the exact payloads.
- **Cost control:** explain sends one request per program. Triage sends only findings at or above `ai.minSeverity`, most severe first, up to `ai.maxFindings` per run.
- **Failures never block.** A missing key, an auth error, a rate limit, a refusal or invalid model output becomes a warning, and the gate verdict is unaffected.

**Dependency note:** `@anthropic-ai/sdk` is Warden's only runtime dependency. It is loaded only when the Anthropic provider is used. Gemini and OpenRouter use Node's built-in `fetch`.

## Rules

### Smart contracts (Rust)

These run on every `.rs` file that looks like on-chain code (it uses `anchor_lang`, `solana_program`, `pinocchio` or `entrypoint!`). Code inside `#[cfg(test)]` and files under `tests/` are skipped. SOL015 (hardcoded secret key) is the exception and runs on all Rust files. Each rule has a vulnerable and a safe fixture in [examples/rust/](examples/rust/).

<!-- rules:rust:start (generated from src/rules/rust.js) -->
| ID | Severity | Rule | Known false positives | Known false negatives |
|---|---|---|---|---|
| SOL001 | high | Missing signer check (Anchor) | Fields named like authorities that are only passed through as data (e.g. a recipient called `owner`). Skipped: names starting with `new_`; PDAs (`seeds`) and `address`-pinned accounts, which cannot or need not sign; fields used as another account's `token::`/`mint::`/`associated_token::` authority (the token program enforces signatures); and accounts whose `is_signer` is checked in the handler. | Authorities with unusual names (e.g. `boss`, `key1`). |
| SOL002 | high | Missing signer check (native) | Instructions that genuinely need no signature (permissionless cranks); files where the signer check lives in another module. | Any `is_signer` reference in the file silences the rule, even if it checks the wrong account. |
| SOL003 | high | Missing owner check | Owner checks done in a helper in another file; accounts whose owner is checked indirectly (e.g. by a successful CPI). | Any owner comparison in the file silences the rule, even for a different account. Deserialization helpers with unusual names are missed. |
| SOL004 | high | Arbitrary CPI target (Anchor) | Programs that intentionally CPI into a caller-chosen program (plugins, routers) and validate it elsewhere. | Program accounts not named `*_program`; checks in the handler body. |
| SOL005 | high | Arbitrary CPI target (native) | Deliberately generic CPI (routers) whose target is validated in another file. | Any key comparison in the file silences the rule, even an unrelated one. Program ids taken from accounts through intermediate variables are missed. |
| SOL006 | medium | Unchecked account without constraints | Accounts that really can be anything (e.g. a lamport recipient that is validated in the handler). | Weak constraints (e.g. `constraint = true`) count as constraints. |
| SOL007 | medium | Unchecked account missing `/// CHECK:` doc | Projects that disable Anchor safety checks intentionally. | A `/// CHECK:` comment with a wrong justification passes. |
| SOL008 | medium | Reinitialization risk (`init_if_needed`) | Handlers that already guard on initialization state. Associated token accounts (`associated_token::`) are skipped. | Manual reinitialization in native programs is not covered. |
| SOL009 | medium | Duplicate mutable accounts | PDAs whose seeds already make them distinct; instructions where aliasing is harmless. | Only Account/AccountLoader/InterfaceAccount pairs are compared; aliasing with an unchecked account is missed. |
| SOL010 | medium | Unchecked arithmetic on value amounts | Values that are bounded by construction; projects with overflow-checks enabled (overflow then panics instead of wrapping). | Variables without a value-like name (e.g. `x + y`); lines that mix checked and unchecked math are skipped entirely. |
| SOL011 | critical | Unchecked instructions sysvar (`load_instruction_at`) | None expected; the unchecked functions are deprecated. | Custom code that parses the sysvar bytes by hand. |
| SOL012 | high | Insecure account closing | Data wiped in a helper called from the same function. | Closing patterns that move lamports without assigning 0 (e.g. via `sub_lamports`). |
| SOL013 | medium | Non-canonical PDA bump | Caller-supplied bumps that are later compared to a stored canonical bump. | Bumps that reach `create_program_address` through struct fields or helper functions. |
| SOL014 | medium | Unvalidated `remaining_accounts` | Validation done in a helper function that receives the accounts. | Any owner/key check in the same function silences the rule, even for a different account. |
| SOL015 | critical | Hardcoded secret key | Public test vectors or 64-byte constants that are not keys (e.g. a hardcoded signature). Runs on test code too. | Keys split across variables, encoded in hex, or loaded from embedded files (`include_bytes!`). |
| SOL016 | low | Lossy `as` cast on a value | Casts that are widening in practice (e.g. u32 to u64); the source type is not known. Casts to u128/i128 are skipped. | Casts on variables without value-like names. |
| SOL017 | low | Division before multiplication | Intentional rounding (e.g. `x / 100 * 100` to round down to a multiple). | Division and multiplication split across statements or variables. |
| SOL018 | low | `unwrap`/`expect`/`panic!` in program code | Calls that genuinely cannot fail (e.g. unwrapping a constant). | Panics through indexing (`v[i]`) or arithmetic overflow are not counted. |
| SOL019 | high | Privileged signer not bound to mutable state | Mutable destination accounts that anyone may credit; authorization checks done in a helper. `require_keys_eq!`/`require!` in the file that mention both accounts are recognised. | Signers with non-privileged names (`user`, `payer`) are not checked; token accounts and mints are skipped. |
| SOL020 | high | Type cosplay: account data deserialized without a type check | Programs where only one account type is ever stored but other Borsh structs exist (structs only ever read from instruction data are already ignored). A tag field that exists is assumed to be checked. | Account types defined in other files (only the current file is seen), deserialization through generic helpers, and a tag field that exists but is never compared. |
| SOL021 | medium | PDA sharing: signer seeds derived only from the mint | Programs that allow exactly one pool per mint and restrict creation, in which case a mint-only PDA is unique. Only functions that transfer, burn, approve or close tokens are checked, so per-mint PDAs that only sign account creation are not flagged. | PDAs seeded only by constants (a single global authority) are not flagged. Seeds built in other functions are not traced. |
| SOL022 | high | Manual initialization without an initialized check | Instructions where the account is created in the same transaction by a CPI to the system program (so it cannot already hold state), or where the check is done in a helper. | Initializers not named `init*`/`initialize*`, and writes through helpers. |
<!-- rules:rust:end -->

### Rust engines: heuristic and syn AST

Rust files are analyzed by **`warden-ast`**, a small Rust binary built on [`syn`](https://docs.rs/syn) (in [ast/](ast/)). Warden runs it once per scan for all `.rs` files. It gives the rules the real parse tree:

- Anchor `Accounts` structs, with exact `#[account(...)]` constraints and `///` docs
- function bodies and `#[cfg(test)]` ranges
- expression facts: field accesses, calls, comparisons, `let` bindings and macros

On top of that, SOL002, SOL003 and SOL005 track **which account** is checked, so an owner or key check on one account no longer hides a missing check on another.

```sh
npm run build:ast --workspace backend      # needs a Rust toolchain; builds ast/target/release/warden-ast
warden scan . --engine auto                # default: AST when built, heuristic otherwise
warden scan . --engine ast                 # require the AST helper
warden scan . --engine regex               # heuristic parser only
```

Files syn can't parse fall back to the heuristic parser. JSON reports include `engine: {ast, regex, parseErrors}`. Measured accuracy for both engines is in [eval/RESULTS.md](eval/RESULTS.md): **100% precision and 97% recall** on the labeled sets with the AST engine (94% recall with the heuristic one), and about **47% precision** on high/critical findings in real-world example code after manual review.

### Packages and supply chain

These run on `package.json`, `package-lock.json`/`npm-shrinkwrap.json`, `yarn.lock` (classic and berry), `pnpm-lock.yaml` (v5–v9), `Cargo.toml`, `Cargo.lock`, `.env*` files and `*.json` files (to find committed keypairs). Fixtures are in [examples/packages/](examples/packages/). Secrets are redacted (`****`) in every report, so CI logs and SARIF uploads never repeat them.

The advisory IDs used by the offline rules were checked against OSV.dev: CVE-2024-54134 / GHSA-jcxm-7wvp-g6p5 (`@solana/web3.js` 1.95.6–1.95.7), RUSTSEC-2022-0093 (`ed25519-dalek` < 2.0) and RUSTSEC-2024-0344 (`curve25519-dalek` < 4.1.3).

<!-- rules:packages:start (generated from src/rules/packages.js) -->
| ID | Severity | Rule | Known false positives | Known false negatives |
|---|---|---|---|---|
| PKG001 | critical | Compromised @solana/web3.js version (1.95.6 / 1.95.7) | None expected for lockfile hits: a resolved 1.95.6/1.95.7 is exactly the malicious release. | Vendored or bundled copies (no lockfile entry), and caches outside the repo. |
| PKG002 | medium | @solana/web3.js range allows compromised versions | Projects whose lockfile already resolves a safe version and which only install from the public registry. | Ranges in other manifest formats (e.g. overrides/resolutions) are not checked. |
| PKG003 | high | Possible typosquat of a popular Solana package | Legitimate packages with similar names. Packages in the official scopes (@solana, @coral-xyz, @metaplex-foundation, @solana-program, @solana-mobile) are skipped, because only their owners can publish there. | Squats more than 2 edits away (e.g. `solana-web3`), or imitating packages not in the popular list. |
| PKG004 | medium | Deprecated or unsafe Solana package | Code that only reads historical data. | Only direct dependencies in package.json are checked, not transitive ones. |
| PKG005 | high | Suspicious install script | Legitimate setup scripts that download toolchains (e.g. fetching a Solana CLI release). | Scripts that call an innocent-looking local file which then does the download. |
| PKG006 | medium | Unpinned dependency | Local monorepo links are skipped; git dependencies on repositories you control may be acceptable. | Very broad ranges such as `>=1` are not flagged. |
| PKG007 | high | ed25519-dalek < 2.0 (RUSTSEC-2022-0093) | Code that never signs with ed25519-dalek directly (e.g. it's only a transitive dependency of SDK crates and used for verification). | Copies of the code vendored under another crate name. |
| PKG008 | medium | curve25519-dalek < 4.1.3 (RUSTSEC-2024-0344) | Exploiting it needs precise timing measurements of secret-key operations, which on-chain programs don't perform. | Vendored copies. |
| PKG009 | medium | Release profile without overflow checks | Rust workspaces in the repository that are not Solana programs (the rule only fires when the workspace looks Solana-related). | Single-crate projects without a `[workspace]` table, and overrides in `.cargo/config.toml`. |
| PKG010 | critical | Committed private key or keypair | Throwaway devnet/test keys (still worth removing). Obvious placeholders (`your_key_here`, `<...>`, `xxx`) are skipped. | Keys under unusual variable names, or in other file types (YAML, TOML). |
| PKG011 | varies | Known vulnerability (OSV.dev) | Advisories for code paths your project doesn't use. | Only exact versions (lockfiles, exact pins) are queried; ranges without a lockfile are skipped. |
<!-- rules:packages:end -->

#### `--online` (PKG011)

With `--online`, every exact dependency version (from lockfiles and exact pins) is sent to [OSV.dev](https://osv.dev) in batches. **Only the ecosystem, package name and version are sent**: no paths, file contents or repository names. If OSV can't be reached, the scan still finishes with its offline findings and prints a warning. Advisories already reported by PKG001/PKG007/PKG008 (matched by ID or alias) are not repeated.

The `PKG011/safe` fixture uses lodash 4.18.1, which had no advisories when this was written. A live scan may start reporting it once OSV publishes new ones. The test suite uses mocked OSV responses, so it is not affected.

### Client code (JS/TS)

These run on `.js`, `.mjs`, `.cjs`, `.jsx`, `.ts`, `.mts`, `.cts` and `.tsx` files. `.d.ts` and `*.min.*` files are skipped. Test files (`*.test.*`, `*.spec.*`, `test/`, `tests/`, `__tests__/`) only get CLI001. Fixtures are in [examples/client/](examples/client/). CLI004 is a review aid: it follows **server-side** request input (`req.body`/`query`/`params`, `request.json()`, `searchParams.get`) within one function into a transaction builder, and only reports it when that function also signs or sends. Schema validation and `if` guards count as validation.

<!-- rules:client:start (generated from src/rules/client.js) -->
| ID | Severity | Rule | Known false positives | Known false negatives |
|---|---|---|---|---|
| CLI001 | critical | Hardcoded secret key in client code | Public test vectors or throwaway keys in tests (still worth removing). Arrays of a single repeated value are skipped. | Keys split across variables, hex-encoded, or fetched from a hardcoded URL. |
| CLI002 | low | `skipPreflight: true` | Bots and arbitrage code that deliberately skip preflight and simulate separately. | Values computed at runtime (`skipPreflight: config.fast`). |
| CLI003 | low | RPC endpoint over plain HTTP/WS | Hosts on a trusted private network that use a public-looking name. Skipped: localhost, 127.x, 0.0.0.0, [::1], 10.x, 172.16–31.x, 192.168.x, *.local, host.docker.internal and single-label hosts (Docker service names). | Only flagged on lines with RPC context (Connection, rpc, endpoint, cluster…) or RPC-looking hostnames; URLs built from parts are missed. |
| CLI004 | medium | Transaction built from unvalidated request input | Validation in a helper function, or checks the heuristic doesn't recognise. Validated values (`.parse`, `.safeParse`, `validate…`, or an `if` guard comparing the value) are treated as safe. | Browser input (forms, URL) is not tracked, because the user's wallet shows the transaction before signing. Data flowing through other functions or object fields is not tracked. |
<!-- rules:client:end -->

### Deployed programs (on-chain)

```sh
warden program <ADDRESS>                      # mainnet by default
warden program <ADDRESS> -n devnet            # mainnet | devnet | testnet | localnet
warden program <ADDRESS> --rpc https://...    # your own RPC (credentials are never printed)
warden program <ADDRESS> --verify             # also check OtterSec's verified-build registry
warden program <ADDRESS> -f json --fail-on medium
```

How it works:

- **Loader:** it fetches the program account over JSON-RPC, confirms it is executable, and identifies the loader (upgradeable, v2, v1, v4 or native).
- **Upgradeable programs:** it reads only the 45-byte ProgramData header (type tag, deploy slot and the optional upgrade authority) using `dataSlice`, not the whole program binary, which can be several MB. It then looks up the deploy time with `getBlockTime`.
- **Who can upgrade:** an on-curve authority is a **single wallet key** (ONC002, medium). An off-curve authority is a **PDA**, so a program controls upgrades, usually a multisig or a governance program (ONC003, low).
- **Errors:** invalid addresses, missing accounts, non-program accounts (including a ProgramData address passed by mistake), rate limits and RPC errors all exit with code 2 and a clear message.
- **`--verify`:** sends only the program address to `verify.osec.io`.

<!-- rules:onchain:start (generated from src/onchain.js) -->
| ID | Severity | Rule | Known false positives | Known false negatives |
|---|---|---|---|---|
| ONC001 | info | Program is immutable | None: this is read directly from the loader account. | Programs under loader v4 are not decoded yet. |
| ONC002 | medium | Upgradeable by a single key | Keys kept in hardware wallets or HSMs under strict procedures (still a single point of failure). | A multisig with a single member, or a governance PDA controlled by one key, is reported as ONC003 instead. |
| ONC003 | low | Upgradeable by a program-controlled authority (PDA) | Well-run multisigs and governance programs are the recommended setup; this is a reminder to verify them. | The controlling program and its threshold are not inspected. |
| ONC004 | low | No verified build | Programs verified through other registries. Only runs with `--verify`. | A verified build proves the code matches a repository, not that the code is safe. |
<!-- rules:onchain:end -->

## Architecture

```mermaid
flowchart LR
  subgraph Entry points
    CLI["bin/warden.js<br/>src/cli.js"]
    WEB["client/ dashboard"] --> API["src/server.js<br/>POST /api/scan<br/>GET /api/program/:addr"]
    CI["GitHub Action"] --> CLI
  end

  CLI --> SCAN
  API --> SCAN
  CLI --> ONCHAIN
  API --> ONCHAIN

  SCAN["src/scanner.js<br/>walk + classify files"]
  SCAN -->|"*.rs"| RUST["rules/rust.js<br/>SOL001–SOL022"]
  SCAN -->|"package.json, lockfiles,<br/>Cargo.toml/.lock, .env"| PKG["rules/packages.js<br/>PKG001–PKG011"]
  SCAN -->|"*.js / *.ts"| CLIENT["rules/client.js<br/>CLI001–CLI004"]
  PKG -.->|"--online (names + versions only)"| OSV["src/osv.js"] -.-> OSVAPI[("api.osv.dev")]
  RUST -.->|"Phase 7"| AST["syn helper binary<br/>(JSON AST)"]

  ONCHAIN["src/onchain.js"] --> RPC[("Solana JSON-RPC")]

  UTIL["src/util.js<br/>comment stripping · lines · semver · levenshtein"]
  RUST --- UTIL
  PKG --- UTIL
  CLIENT --- UTIL

  RUST --> F["Finding[]"]
  PKG --> F
  CLIENT --> F
  ONCHAIN --> F
  F --> REP["src/report/<br/>text · json · sarif"]
```

**Data flow:** the scanner lists the files and classifies each one by name or extension. Each rule set turns `(file, source)` into `Finding[]`. Findings are sorted by severity, then rendered by a reporter. Scanned code is only read as text and **never executed**.

### Core types (`src/finding.js`)

```js
/** Finding */
{ id, title, severity, category, file, line, message, fix, snippet }
// severity: 'critical' | 'high' | 'medium' | 'low' | 'info'
// file: relative path with forward slashes ("" for on-chain findings)
// line: 1-based (0 = not applicable)

/** Rule: every rule must define all of these */
{ id, title, severity, category, description, fix }
```

`defineRule()` checks rule metadata when the module loads, so a rule with a missing field fails immediately. `makeFinding(rule, { file, line, message, snippet })` builds a finding.

### Layout

```
backend/
  bin/warden.js        CLI entry (shebang wrapper)
  src/
    cli.js                argument parsing, exit codes
    scanner.js            directory walk, file classification, routing
    finding.js            Finding/Rule types, severity helpers
    util.js               comment stripping, line index, snippets, semver, levenshtein
    version.js            reads version from package.json
    rules/rust-parse.js   Rust parse model: Accounts structs, fns, test/attr ranges
    rules/rust.js         smart-contract rules SOL001–SOL022
    rules/rust-ast.js     bridge to the syn helper (batch run, model conversion)
    rules/rust-native-ast.js  account-aware SOL002/SOL003/SOL005 on syn facts
    rules/package-parse.js  manifest + lockfile parsers (npm, yarn, pnpm, Cargo)
    rules/packages.js     dependency/supply-chain rules PKG001–PKG011
    rules/client.js       JS/TS client rules CLI001–CLI004
    config.js             warden.config.json discovery + strict validation
    ignore.js             .wardenignore, ignore globs, inline warden-ignore comments
    gate.js               check / deploy gate, audit reports, safe command spawning
    hooks.js              git pre-push hook install/uninstall
    ai.js                 AI providers (Anthropic SDK / Gemini / OpenRouter), redaction, triage mode
    explain.js            contract explainer: static function map, explain payload, schema check, merge
    db.js                 history database: pg pool, .env lookup, migrations, report/explanation/attestation store
    attest.js             warden-attest encoding (discriminators, tx, account decode), prepare/list over RPC
    onchain.js            on-chain program checks ONC001–ONC004
    solana.js             base58, ed25519 on-curve check, PDA derivation
    osv.js                OSV.dev advisory lookup (--online)
    report/{text,json,sarif}.js
    server.js             dashboard server: static client + JSON API, origin/host checks, upload limits
    zip.js                in-memory zip reader with zip-bomb limits
  (the dashboard frontend lives in ../client/)
  ast/                    warden-ast: Rust + syn helper (cargo)
  eval/                   accuracy evaluation: datasets.json, eval.js, RESULTS.md
  examples/               intentionally vulnerable + safe fixtures
  test/                   node:test suites
```

### Design decisions

- **Plain ES modules with JSDoc types, not TypeScript.** There's no build step, the bin runs directly on Node 18+, and nothing needs to be installed. The JSDoc annotations can be type-checked later with `tsc --checkJs` without changing any code.
- **Minimal dependencies.** Tests use `node:test` and argument parsing uses `node:util`'s `parseArgs`. The only runtime dependency is `@anthropic-ai/sdk`, loaded only for AI triage with the Anthropic provider. For a security tool, fewer dependencies means a smaller supply-chain attack surface.
- **Layout-preserving comment stripping.** `stripComments` replaces comments with spaces, so offsets and line numbers in the stripped text match the original. Rules match against the stripped text and take snippets from the original. The Rust lexer handles nested block comments, raw strings and lifetimes.
- **Built-in semver.** `satisfies()` supports npm ranges and Cargo requirements: a bare `1.2` is treated as caret, and commas separate comparators. It returns `null` for non-ranges such as git URLs or `latest`, so rules can tell "doesn't match" apart from "unknown". One known simplification: npm's rule that excludes prereleases from ranges isn't applied.
- **Symlinks are not followed** and files over 2 MB are skipped and reported. `node_modules`, `target`, `.git`, `dist`, `build`, `.anchor` and similar directories are skipped.

## Development

```sh
npm test
```

## Limitations

This is heuristic static analysis. Every rule documents its known false positives and false negatives (added along with the rules in Phases 2–4). A clean scan does not mean the code is secure.
