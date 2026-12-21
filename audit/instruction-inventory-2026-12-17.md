# Instruction inventory, 2026-12-17

No root `AGENTS.md`, no `.cursor/rules`, no `.mdc` files, and no repository skill outside `tests/fixtures/`. The agent-facing corpus is 11 Markdown files, 143,412 bytes. Sixty-eight other Markdown and `SKILL.md` files, 38,754 bytes, are test fixtures. They are class F and stay.

Classes: R restates code or types. M can be a compiler check, typed API, or test. J is a judgment the compiler cannot make. E is evidence, provenance, or history.

| File | Bytes | Class | Claim |
|---|---:|---|---|
| README.md | 1,871 | R | CLI examples for `catalog`, `audit`, and `project export` repeat the implemented commands. |
| README.md | 1,871 | M | Build prerequisites repeat `bootstrap.sh`, `just check`, and the CI toolchain. |
| README.md | 1,871 | J | One-sentence product identity: local-first harness across providers. |
| IMPLEMENTATION_PLAN.md §1 | 33,381 | M | F01–F20 and the required-capability list are acceptance criteria. The phase JSON already carries the task contracts. |
| IMPLEMENTATION_PLAN.md §1 | 33,381 | J | Priority order and the meaning of "exact" when telemetry is missing. |
| IMPLEMENTATION_PLAN.md §2 | 33,381 | R | Workspace shape, record names, task states, and the 70/80/90 prompt thresholds. The thresholds are now `PromptBudgetThresholds::DEFAULT`, locked by `default_thresholds_are_the_initial_policy`. |
| IMPLEMENTATION_PLAN.md §2 | 33,381 | J | No distributed system, GUI, or compulsory cloud; when to ask the user. |
| IMPLEMENTATION_PLAN.md §2–§4 | 33,381 | J | Token-efficiency and practitioner sections are hypotheses. The backlog list only points at `roadmap/Pxx.json`. |
| IMPLEMENTATION_PLAN.md §3 | 33,381 | J | Model-profile recommendations. Not a router input. |
| IMPLEMENTATION_PLAN.md §5–§6 | 33,381 | M | Release gates, traceability table, and forbidden shortcuts. Future tests, not current behavior. |
| IMPLEMENTATION_PLAN.md §7 | 33,381 | R | Proposed `harness` CLI. It is marked unimplemented and does not match the `arma` binary. |
| IMPLEMENTATION_PLAN.md §8 | 33,381 | E | External links and the 2026-11-29 review note. |
| docs/threat-model.md | 9,490 | J | Who may grant an effect, and the fail-closed rule when a control is missing. |
| docs/threat-model.md | 9,490 | M | Boundary and threat tables. `tests/test_threat_model.py` already checks the rows and task ids. The runtime proofs are still future work. |
| docs/benchmark-budgets.md | 17,988 | M | Benchmark acceptance and the S06 envelope are protocols a harness test can own. |
| docs/benchmark-budgets.md | 17,988 | J | Paired-comparison and confidence-bound rules. |
| docs/benchmark-budgets.md | 17,988 | E | Apple Silicon calibration numbers and host targets. |
| docs/benchmark-budgets.md | 17,988 | M | Initial standard-root numbers (ceilings, 20% reserve, USD 0, SLAs, 95% floor). They exist only in this section. The ablation treats them as the alpha key. |
| docs/semantic-retrieval.md | 3,363 | R | 256 features, 320-character prefix, cosine 0.45, boost 8, 4,096 excerpts, 512 dimensions, 8 MiB, 512 examples, 32 tokens. These are now constants in `crates/store/src/semantic.rs`, locked by `retrieval_limits_are_the_implementation`. |
| docs/semantic-retrieval.md | 3,363 | E | Held-out precision, recall, and rank table. |
| docs/semantic-retrieval.md | 3,363 | J | Hybrid stays opt-in because precision fell on this corpus. |
| docs/provider-capabilities.md | 14,547 | R | Flag and account matrices. The checked source is `tests/fixtures/providers/capabilities.json`. |
| docs/provider-capabilities.md | 14,547 | E | Versioned capture notes and opt-in reproduction commands. |
| docs/token-efficiency.md | 23,976 | J | Candidate catalog and research boundaries. Not current behavior. |
| docs/token-efficiency.md | 23,976 | R | Short pointers at existing cache counters and retrieval. |
| docs/optimization-practices.md | 12,903 | R | "What exists today" points at modules that already exist. |
| docs/optimization-practices.md | 12,903 | M | Semantic-caching admission procedure. Not implemented. It is the beta key and stays out of the runtime until a paired evaluation promotes it. |
| docs/optimization-practices.md | 12,903 | J | Exact reuse, provider cache rules, and the improvement loop. |
| docs/optimization-practices.md | 12,903 | E | Practitioner citations. |
| docs/pstack-capabilities.md | 9,915 | R | Playbook, principle, and capability rows restate `tests/fixtures/pstack/0.15.51/`. |
| docs/pstack-capabilities.md | 9,915 | E | Pin `0.15.51` at `aa9d1dfec8a1e0a24e6cd71fb4f85d8ce66e75cb`, license, and host limits. |
| docs/adr/0001-standalone-rust-cli.md | 4,552 | J | Standalone CLI over a host extension or a fork. Sidecar admission rule. |
| docs/adr/0001-standalone-rust-cli.md | 4,552 | E | Empty-tree evidence at `24e4e6a` and the host inventory. |
| docs/adr/0001-standalone-rust-cli.md | 4,552 | M | Migration steps assigned to later phases. |
| docs/adr/0002-rust-platforms-and-dependencies.md | 7,426 | R | MSRV 1.89.0, edition 2024, and the lint floor. Locked by `test_msrv_edition_and_lint_floor`. `just spike` owns reproduction. |
| docs/adr/0002-rust-platforms-and-dependencies.md | 7,426 | E | Platform matrix, crate versions, and the license audit. `cargo deny` already checks the license policy. |
| tests/fixtures/** | 38,754 | F | Skill, playbook, and capture fixtures. Not instructions for this repository. |

Root Cursor rules: none. Root skills: none.
