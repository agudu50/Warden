# Rust rule accuracy: heuristic vs. syn AST engine

Measured on 2026-11-28; updated after SOL020–SOL022 were added. Reproduce the generated tables with `npm run build:ast --workspace backend && npm run eval --workspace backend`. Repositories are cloned at the pinned commits in [datasets.json](datasets.json).

| Dataset | Commit | Labels |
|---|---|---|
| Warden fixtures (`examples/rust`, 41 files) | this repo | `vulnerable*` must trigger its rule; `safe*` must trigger nothing |
| [coral-xyz/sealevel-attacks](https://github.com/coral-xyz/sealevel-attacks) (11 lessons × insecure / secure / recommended) | `24555d0` | 7 lessons mapped to rules (see datasets.json). Mapped rules must fire on `insecure` and stay silent on `secure` and `recommended` |
| [solana-developers/program-examples](https://github.com/solana-developers/program-examples) (579 .rs files) | `f766367` | Unlabeled; every high/critical finding reviewed by hand |
| [coral-xyz/anchor](https://github.com/coral-xyz/anchor) `examples/` + `tests/` (122 .rs files) | `0856c92` | Unlabeled; a sample of high/critical findings (up to 3 per rule) reviewed by hand |

## Generated results

### Labeled: Warden fixtures + sealevel-attacks

| Rule | regex TP/FP/FN | regex precision | regex recall | ast TP/FP/FN | ast precision | ast recall |
|---|---|---|---|---|---|---|
| SOL001 | 2/0/0 | 100% | 100% | 2/0/0 | 100% | 100% |
| SOL002 | 1/0/0 | 100% | 100% | 1/0/0 | 100% | 100% |
| SOL003 | 1/0/1 | 100% | 50% | 2/0/0 | 100% | 100% |
| SOL004 | 2/0/0 | 100% | 100% | 2/0/0 | 100% | 100% |
| SOL005 | 2/0/0 | 100% | 100% | 2/0/0 | 100% | 100% |
| SOL006 | 2/0/0 | 100% | 100% | 2/0/0 | 100% | 100% |
| SOL007 | 1/0/0 | 100% | 100% | 1/0/0 | 100% | 100% |
| SOL008 | 1/0/0 | 100% | 100% | 1/0/0 | 100% | 100% |
| SOL009 | 1/0/1 | 100% | 50% | 1/0/1 | 100% | 50% |
| SOL010 | 1/0/0 | 100% | 100% | 1/0/0 | 100% | 100% |
| SOL011 | 1/0/0 | 100% | 100% | 1/0/0 | 100% | 100% |
| SOL012 | 2/0/0 | 100% | 100% | 2/0/0 | 100% | 100% |
| SOL013 | 3/0/0 | 100% | 100% | 3/0/0 | 100% | 100% |
| SOL014 | 1/0/0 | 100% | 100% | 1/0/0 | 100% | 100% |
| SOL015 | 1/0/0 | 100% | 100% | 1/0/0 | 100% | 100% |
| SOL016 | 1/0/0 | 100% | 100% | 1/0/0 | 100% | 100% |
| SOL017 | 1/0/0 | 100% | 100% | 1/0/0 | 100% | 100% |
| SOL018 | 1/0/0 | 100% | 100% | 1/0/0 | 100% | 100% |
| SOL019 | 1/0/0 | 100% | 100% | 1/0/0 | 100% | 100% |
| SOL020 | 2/0/0 | 100% | 100% | 2/0/0 | 100% | 100% |
| SOL021 | 2/0/0 | 100% | 100% | 2/0/0 | 100% | 100% |
| SOL022 | 2/0/0 | 100% | 100% | 2/0/0 | 100% | 100% |
| **All** | **32/0/2** | **100%** | **94%** | **33/0/1** | **100%** | **97%** |

regex errors: FN SOL003 sealevel/2-owner-checks/insecure; FN SOL009 sealevel/6-duplicate-mutable-accounts/insecure

ast errors: FN SOL009 sealevel/6-duplicate-mutable-accounts/insecure

### Unlabeled: public example programs

| Dataset | Engine | Rust files | syn parse errors | Findings (SOL) | High/critical |
|---|---|---|---|---|---|
| program-examples | regex | 579 | 0 | 147 (SOL001: 5, SOL002: 11, SOL003: 6, SOL004: 5, SOL005: 2, SOL006: 29, SOL007: 1, SOL008: 10, SOL009: 16, SOL010: 26, SOL013: 6, SOL014: 7, SOL016: 2, SOL018: 21) | 29 |
| anchor | regex | 122 | 0 | 440 (SOL001: 15, SOL004: 28, SOL006: 102, SOL007: 187, SOL008: 19, SOL009: 26, SOL010: 12, SOL012: 4, SOL013: 16, SOL014: 5, SOL016: 2, SOL018: 13, SOL019: 11) | 58 |
| program-examples | ast | 579 | 0 | 152 (SOL001: 5, SOL002: 11, SOL003: 6, SOL004: 5, SOL005: 7, SOL006: 29, SOL007: 1, SOL008: 10, SOL009: 16, SOL010: 26, SOL013: 6, SOL014: 7, SOL016: 2, SOL018: 21) | 34 |
| anchor | ast | 122 | 0 | 445 (SOL001: 15, SOL003: 4, SOL004: 27, SOL005: 1, SOL006: 103, SOL007: 187, SOL008: 19, SOL009: 26, SOL010: 12, SOL012: 4, SOL013: 16, SOL014: 5, SOL016: 2, SOL018: 13, SOL019: 11) | 62 |

The rule counts in the generated tables include low and medium rules (for example SOL007, a missing `/// CHECK:` doc), which are hygiene findings and are expected in example code.

## Manual review of high/critical findings (AST engine)

### program-examples: all 34 reviewed

| Rule | Findings | True positive | Of which low impact | False positive | Unclear | Notes |
|---|---|---|---|---|---|---|
| SOL005 | 7 | 7 | 0 | 0 | 0 | 6 native token examples pass an unverified `token_program` to `token_instruction::initialize_mint`; 1 CPI to an unverified `lever_program` |
| SOL004 | 5 | 5 | 0 | 0 | 0 | `bubblegum_program` / `token_metadata_program` are `UncheckedAccount`s used as CPI targets |
| SOL003 | 6 | 4 | 3 | 1 | 1 | Counter and lever accounts deserialized without an owner check. Impact is low because a write to a foreign account fails at runtime. The FP is a helper taking `&AccountInfo`; the unclear case is a transfer-hook account |
| SOL001 | 5 | 0 | 0 | 5 | 0 | A recipient (`leaf_owner`), signing PDAs without a `seeds` constraint in the struct, an `owner_delegate` verified by token-2022, and a deliberately non-signing `admin` |
| SOL002 | 11 | 0 | 0 | 11 | 0 | Native examples that are permissionless by design, or whose signers are enforced by the system/token program during the CPI |
| **Total** | **34** | **16** | **3** | **17** | **1** | **Precision 48%** (16/33, unclear excluded) |

### anchor examples and tests: 16 sampled

| Rule | Sampled | True positive | False positive | Notes |
|---|---|---|---|---|
| SOL012 | 3 | 3 | 0 | auction-house drains trade-state lamports to 0 without wiping data in the same function |
| SOL004 | 3 | 3 | 0 | cashiers-check uses an `UncheckedAccount` `token_program` for CPIs |
| SOL019 | 3 | 1 | 2 | Two are realloc test fixtures with no authority semantics |
| SOL001 | 3 | 0 | 3 | A recipient owner and two delegate authorities whose signatures the token program enforces |
| SOL003 | 3 | 0 | 3 | Generic helpers taking `&AccountInfo`; callers pass typed accounts |
| SOL005 | 1 | 0 | 1 | A helper whose callers pass `Program<Token>` |
| **Total** | **16** | **7** | **9** | **Precision 44%** in the sample |

**Overall on real-world code: about 47% of high/critical findings are real issues** (23 of 49 reviewed, unclear excluded). That's acceptable for a review aid, but not for a gate that blocks on high without triage. This is where the AI triage and inline `warden-ignore` suppressions come in.

## What the evaluation changed (Phase 8)

Every change below was made because a reviewed finding was wrong, and was re-checked against the labeled sets. Labeled precision never dropped.

| Change | Effect |
|---|---|
| SOL003, SOL005: track the full account path (`ctx.accounts.token.owner`, not a deserialized local called `token`) | Fixed a false negative in sealevel lesson 2 and a false positive in lesson 5 |
| SOL001, SOL004, SOL006: recognize checks in the handler (`if !ctx.accounts.x.is_signer`, `x.key != &ID`, `require_keys_eq!`); only checking macros count, not `msg!` | Removed 4 false positives in sealevel `secure` variants |
| SOL004: accept `constraint = p.key == &ID` and Anchor's old string-literal constraints | Removed 14 AST-only false positives in the anchor tests |
| SOL001: skip PDAs (`seeds`), `address`-pinned accounts, and fields used as a `token::`/`mint::` authority | SOL001 high findings: program-examples 21 → 5, anchor 70 → 15 |
| SOL003: skip data read from typed Anchor accounts (follows `x = ...field.to_account_info()`) | Removed token-2022 false positives |
| SOL005: only builders whose first argument is the program id (SPL token, `token_instruction::`, `Instruction::new_with_*`); skip typed `Program<>` targets | Removed system `create_account` false positives, and **found 6 real issues the old pattern missed** |
| SOL019: skip `InterfaceAccount`/Metaplex accounts, and instructions where the privileged signer is bound to any account | Removed false positives in the token and NFT examples |

High/critical findings before → after these changes:

| Dataset | Heuristic engine | AST engine |
|---|---|---|
| program-examples | 57 → 29 | 60 → 34 (more true SOL005 findings) |
| anchor | 131 → 58 | 136 → 62 |

## SOL020–SOL022 (added after Phase 10)

Type cosplay (SOL020), PDA sharing (SOL021) and manual reinitialization (SOL022) cover sealevel lessons 3, 8 and 4. Each fires on its Warden fixture and on the sealevel `insecure` variant, and stays silent on the `secure` and `recommended` variants, on both engines.

On the unlabeled repositories, the first version produced two findings. Both were reviewed and were false positives, so the rules were refined:

| Finding | Why it was wrong | Refinement |
|---|---|---|
| SOL020 in program-examples `lever` | The "other type" was an instruction-argument struct; the program stores only one account type | Structs only ever deserialized from instruction data no longer count as account types |
| SOL021 in program-examples `transfer-switch` | `["extra-account-metas", mint]` is the Token-2022 transfer-hook standard PDA (one per mint), and it only signs account creation | Only functions that transfer, burn, approve or close tokens are checked |

After the refinements, all three rules produce **zero findings** on program-examples and anchor. They add no noise on real code, but their recall on real code is untested: the evidence is the fixtures and sealevel-attacks.

## Known gaps

- **Uncovered class** in sealevel-attacks: account-data matching (lesson 1). No rule targets it yet.
- **SOL009** needs `mut`. sealevel lesson 6 writes to accounts without `#[account(mut)]` (older Anchor), so it is missed by design.
- **Biggest false-positive sources:** SOL002 on native programs whose signers are enforced by the program they CPI into, and helper functions that take `&AccountInfo`. The rules don't follow calls between functions.
- **What syn sees:** syn parses but does not expand macros, so accounts created inside macros are invisible to the AST rules.
