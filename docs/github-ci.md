# Warden in GitHub CI: block unsafe code before it reaches production

This guide shows how to make Warden a required check, so that a pull request can't be merged into `main` while it has findings at or above your fail-on severity.

## 1. Add the workflow

Create `.github/workflows/warden.yml` in the repository you want to protect:

```yaml
name: Warden security gate

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write   # needed to upload SARIF to code scanning

jobs:
  warden:
    name: Warden security gate          # this is the check name you will require
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: <owner>/warden@<commit-sha>  # pin to a full commit SHA
        with:
          path: .           # or e.g. programs/
          fail-on: high     # or leave empty to use warden.config.json
          # online: "true"  # OSV.dev advisory lookup (sends package names + versions)
```

On each run the Action:

- builds the `syn`-based AST helper (Rust is preinstalled on GitHub-hosted runners) and falls back to the heuristic parser if the build fails;
- runs `warden check` with your `warden.config.json` and `.wardenignore`;
- writes a **job summary** (PASS/BLOCKED plus a table of findings);
- adds **inline annotations** on the changed lines, which work on any repository, without GitHub Advanced Security;
- uploads **SARIF** to code scanning, so findings appear in the Security tab and in the pull request's code scanning review. Private repositories need GitHub Advanced Security for this; without it the upload step fails softly and the gate still runs;
- **fails the job** when the verdict is BLOCKED (exit 1), or when Warden itself can't run (exit 2).

The outputs `verdict`, `blocking` and `exit-code` are available to later steps through `steps.<id>.outputs`.

## 2. Require the check before merging to `main`

Use a **branch ruleset**: *Settings → Rules → Rulesets → New ruleset → New branch ruleset*.

1. **Enforcement status:** Active.
2. **Target branches:** *Add target → Include default branch* (and any release branches).
3. Turn on **Require a pull request before merging**.
4. Turn on **Require status checks to pass**, then *Add checks* and choose **Warden security gate**. It appears after the workflow has run at least once. Also turn on **Require branches to be up to date before merging**, so the check runs against the code that will actually land.
5. Turn on **Block force pushes**.
6. *(Optional, GitHub Advanced Security)* Turn on **Require code scanning results**, add the tool **Warden**, and set the security alert threshold (for example *High or higher*). Merges are then also blocked on open Warden alerts in code scanning.
7. Under **Bypass list**, leave it empty, or add only the people who are allowed to override in an emergency. GitHub records bypasses.

Classic branch protection rules work too: *Settings → Branches → Add branch protection rule → Require status checks to pass before merging → "Warden security gate"*.

## 3. How the local gates and CI fit together

| Gate | Where | Bypass |
|---|---|---|
| `warden install-hooks` (pre-push) | developer machine | `git push --no-verify` skips it, deliberately |
| **Warden security gate** (required check) | pull request | only the ruleset bypass list |
| `warden deploy -- <cmd>` | before `anchor deploy` / `solana program deploy` | run the deploy command directly |

The pre-push hook gives fast feedback, and the required check is the one that can't be skipped. Every run writes an audit report. In CI it's kept as the `warden-report` artifact (see the example workflow in this repository).

## 4. Triage and suppressions

- **Reviewed false positives:** suppress them in code with `// warden-ignore SOL010`, or in `.wardenignore`. Suppressions are listed in every report, so they show up in review.
- **The fail-on threshold:** set it in `warden.config.json` (`"failOn": "high"`). The Action input overrides it.
- **Measured precision:** see [backend/eval/RESULTS.md](../backend/eval/RESULTS.md) before choosing `medium`. On real-world code, about half of the high/critical findings are real issues.

## 5. Dependabot alerts on Warden's own fixtures

Warden's repository contains intentionally vulnerable fixture manifests under `backend/examples/`. `.github/dependabot.yml` excludes them from update PRs (`exclude-paths`), but GitHub has no setting that excludes paths from Dependabot **alerts**. Dismiss those alerts with the reason **"Vulnerable code is used in tests"**. This only concerns Warden's own repository, not projects that use the Action.
