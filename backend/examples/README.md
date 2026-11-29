# examples/

**These fixtures are intentionally vulnerable. Do not deploy or copy them into real code.**

Each rule gets one fixture that must trigger it and one that must not:

```
examples/
  rust/SOL001/vulnerable.rs   rust/SOL001/safe.rs
  packages/PKG001/vulnerable/package-lock.json   packages/PKG001/safe/package-lock.json
  client/CLI001/vulnerable.ts   client/CLI001/safe.ts
```

The fixtures are added along with their rules in Phases 2–4. The test suite checks every fixture automatically.
