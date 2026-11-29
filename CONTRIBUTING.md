# Contributing to Warden

Thanks for helping make Solana code safer. This guide covers the development setup, adding a rule (the most common contribution), and the standards every change is reviewed against.

## Setup

```sh
npm install
npm run build:ast --workspace backend    # optional: enables the syn engine and its tests
npm test                                 # backend
npm test --workspace client
```

Node 18+ for the backend; Node 20.19+ to build the dashboard; Rust for `warden-ast`.

## Ground rules

These follow from Warden being a security tool:

- **Never execute scanned code.** Rules read text or `syn` output only. Uploads stay in memory.
- **Never print secrets.** Pass `redact` spans to `emit()` for anything key-shaped, and run snippets through the existing redaction helpers.
- **Accuracy over volume.** A rule that's noisy on real code is worse than no rule. Every rule documents its known false positives and false negatives.
- **Never invent advisories.** Advisory IDs (CVE, GHSA, RUSTSEC) must be verified against [OSV.dev](https://osv.dev) before they're added to `KNOWN_ADVISORIES`.
- **Keep dependencies minimal.** The backend uses Node built-ins. Propose a new dependency in the PR description and explain why it's worth it.
- **Pin third-party GitHub Actions** to full commit SHAs.

## Adding a rule

### 1. Pick the group and an ID

| Group | Module | ID prefix | Fixtures |
|---|---|---|---|
| Rust programs | `backend/src/rules/rust.js` (account-aware syn checks: `rust-native-ast.js`) | `SOL` | `backend/examples/rust/SOLxxx/*.rs` |
| Packages | `backend/src/rules/packages.js` (parsers: `package-parse.js`) | `PKG` | `backend/examples/packages/PKGxxx/<variant>/…` |
| Client JS/TS | `backend/src/rules/client.js` | `CLI` | `backend/examples/client/CLIxxx/*.ts` |
| On-chain | `backend/src/onchain.js` | `ONC` | mocked RPC in `backend/test/onchain.test.js` |

Use the next free number. IDs are permanent: never reuse or renumber one.

### 2. Write the metadata

Every rule needs all of these fields; `defineRule()` rejects a rule with any missing:

```js
{
  id: 'SOL020', severity: 'high', category: 'account-validation',
  title: 'Short name of the issue',
  description: 'Why it matters: what an attacker can do.',
  fix: 'Concrete remediation, ideally with the code to write.',
  falsePositives: 'When this fires on safe code, and what is already skipped.',
  falseNegatives: 'What this rule cannot see.',
}
```

Choose the severity by what an attacker gets:

- **critical:** direct loss of funds or keys
- **high:** exploitable
- **medium:** exploitable under conditions
- **low:** hardening
- **info:** context

### 3. Implement the check

**Rust rules** receive the parse model `m` and an `emit(offset, message, opts)` callback:

| Field | What it holds |
|---|---|
| `m.structs` | Anchor `Accounts` structs: fields, `type.base`/`type.args`, `constraints`, `docs`, `offset` |
| `m.functions` | function bodies, with `bodyStart`/`bodyEnd` offsets |
| `m.code` | the source with comments removed and string contents blanked (same offsets as the source) |
| `m.stripped` | the source with comments removed and strings kept |
| `m.facts` | syn expression facts (`fields`, `calls`, `methods`, `compares`, `lets`, `macros`, `structs`), or `null` when the heuristic parser was used |
| `m.inTest`, `m.inAttr`, `m.enclosingFn`, `m.bodyOf` | helpers for position checks |

Prefer facts when they're available, and keep a heuristic fallback. Follow the pattern in `rust-native-ast.js`: track **which account** a check applies to, and match on the full account path (`ctx.accounts.vault.owner`), not a bare identifier.

**Package and client rules** use the `emit(rule, offset, message, opts)` reporter in their module. Pass `opts.redact: [start, end]` for secrets.

### 4. Add fixtures

Create `vulnerable*` and `safe*` fixtures in the rule's directory (`vulnerable.rs`, `vulnerable_anchor.rs`, `safe.rs`, …; for packages, directories such as `vulnerable-npm/`). Start each file with a one-line comment describing the scenario. The docs generator turns it into the example caption:

```rust
// SOL020 vulnerable: <what is wrong, in one sentence>.
```

The test suite discovers fixtures automatically and enforces two things:

- every `vulnerable*` fixture **must** trigger the rule;
- every `safe*` fixture must trigger **no rule at all**, not just this one. Rust fixtures are checked with both engines.

Write the safe fixture as the code you'd recommend, not merely code that avoids the pattern. It becomes the "fixed" side of the example in [docs/rules.md](docs/rules.md).

### 5. Test the edges

Add focused tests for the tricky cases, such as comments and strings that mention the pattern, test code, and look-alike safe code. For Rust rules with an AST path, add a case to `backend/test/rust-ast.test.js` where the heuristic engine is wrong and the AST engine is right.

### 6. Regenerate the docs and measure

```sh
npm run docs --workspace backend     # docs/rules.md + README rule tables (a test fails if stale)
npm run eval --workspace backend     # Rust rules: precision/recall on pinned public repos
```

For Rust rules, review the new rule's high/critical findings in the evaluation output by hand. Add a labeled mapping to `backend/eval/datasets.json` if a public dataset covers the class, and update `backend/eval/RESULTS.md` when the numbers move.

## Pull request checklist

- [ ] `npm test` and `npm test --workspace client` pass (with `warden-ast` built if you touched Rust rules)
- [ ] The new rule has complete metadata, including honest false positives and false negatives
- [ ] Vulnerable and safe fixtures exist; the safe ones are fully clean
- [ ] `npm run docs --workspace backend` has been run
- [ ] No secrets in snippets, prompts or docs
- [ ] Any new dependency or network call is justified in the description, and `--online`/`--ai`-style features stay opt-in
- [ ] `node backend/bin/warden.js check` still reports PASS on this repository

## Reporting a vulnerability in Warden

Please don't open a public issue for security problems in Warden itself (for example a way to make the gate pass on vulnerable code, or to read files through the dashboard). Contact the maintainers privately. A `SECURITY.md` with a contact address will be added before the first release.
