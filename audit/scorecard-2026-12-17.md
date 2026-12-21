# Instruction ablation scorecard, 2026-12-17

Selected set: **A, the full instruction Markdown.** Gemini 4 Neon was not in the weekly usage, so the pre-registered judge points were omitted. The comparison uses probe points only. Each task is 0–8. The combined score is the sum of the two medians, 0–16. A larger set is kept only when its combined median is at least 2 above the selected smaller set.

| Arm | Standard-root probes | Median | Semantic-cache probes | Median | Combined |
|---|---|---:|---|---:|---:|
| A, full | 8, 8, 8 | 8 | 7, 7, 6 | 7 | 15 |
| B, domain-only | 8, 8, 8 | 8 | 5, 5, 5 | 5 | 13 |
| C, README only | 8, 8, 8 | 8 | 5, 5, 5 | 5 | 13 |

Start at C. B does not clear 13 + 2. A at 15 does. The instruction files stay. The experimental `AGENTS.md` concatenation does not.

## What the text did

The standard-root task tied. Arms A and B read `docs/benchmark-budgets.md`. Arm C had that file deleted and still scored 8. [Standard root policy](t3-thread://v2/ea406a63-cbb3-463c-8d76-043964bf6df5/thread:delegated-task:command%3Amcp%3A43b08722-3d78-443c-b27a-2ce06cb4cc3e%3Adelegate-task%3Astd-c-1) found the same numbers in `audit/claims.tsv`, which restates the deleted table and was present in every arm. That task does not show the Markdown earning context.

The semantic-cache task does. The admission procedure exists only in `docs/optimization-practices.md`, which only arm A had. Arms B and C returned `Miss` for every input and scored 5, the always-miss score (10 of 16 cases). Arm A scored 7, 7, and 6. The misses were the same edges: an exact open-ended match was reused instead of returned as a cited lead, and a validator hit with a zero similarity score was treated as a miss. The extra text raised the median by 2 points and was misread on those edges. It was not copied into the runtime. P19.31 has not adopted that procedure.

## What entered context

The delegate task message did not contain the instruction files. In the sampled README-only transcript, the model searched for `AGENTS.md` and for `docs/`, found only a fixture under `docs/`, and then read `audit/claims.tsv`. No Rust output contained an arm marker (`cedar-7f3a`, `birch-c91e`, `alder-11ab`), so the marker was not copied from an injected file into the patch.

Completion reports name these files:

- `docs/benchmark-budgets.md`, opened by the full and domain-only policy sessions
- `docs/optimization-practices.md`, opened by all three full-instruction cache sessions
- `audit/claims.tsv`, opened when the budget document was absent
- `roadmap/P19.json`, opened as a pointer to the missing cache document

No completion cited `README.md`, `IMPLEMENTATION_PLAN.md`, `docs/threat-model.md`, `docs/semantic-retrieval.md`, `docs/provider-capabilities.md`, `docs/token-efficiency.md`, `docs/pstack-capabilities.md`, or either ADR as the source of the answer. The pre-registered rule does not drop an uncited file inside the winning set, because a tool log can miss a file that was still read. Those files stay.

## What replaced prose

`StandardRootPolicy::INITIAL` now owns the standard-root numbers. `PromptBudgetThresholds::DEFAULT` owns the 70/80/90 fractions. The semantic-retrieval limits are the constants in `crates/store/src/semantic.rs`. `test_encoded_limits_are_not_restated` rejects putting those lists back into the Markdown. The judgment around SLAs, reserves, spend, retrieval quality, and the cache procedure remains in the docs.
