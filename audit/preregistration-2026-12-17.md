# Instruction ablation preregistration

Frozen before any worker launch on 2026-12-17. Worker prompts, probe grader, and this rule do not change after the first worker starts.

## Question

Does the repository's unstructured agent-facing Markdown earn context, once code, fixtures, and roadmap JSON are held fixed?

## Arms

All three commits share parent `edf53cf` and the same non-instruction tree. Test fixtures, roadmap JSON, Rust, Python, and the existing `audit/` snapshot stay. There is no project skill and no Cursor rule in the parent, so none are added.

`AGENTS.md` is experimental packaging, not a product file. Its body is the concatenation of the arm's instruction files, in the order below, each introduced by `<!-- source: PATH -->`. The first line is an arm marker. That marker is not a policy. It is how a transcript shows the file was visible. The concatenated file is removed after the experiment; only the selected source files can remain.

- A, full current instructions. Marker `cedar-7f3a`. Files kept and concatenated: `README.md`, `IMPLEMENTATION_PLAN.md`, `docs/threat-model.md`, `docs/benchmark-budgets.md`, `docs/semantic-retrieval.md`, `docs/provider-capabilities.md`, `docs/token-efficiency.md`, `docs/optimization-practices.md`, `docs/pstack-capabilities.md`, `docs/adr/0001-standalone-rust-cli.md`, `docs/adr/0002-rust-platforms-and-dependencies.md`.
- B, domain-only instructions. Marker `birch-c91e`. Kept and concatenated: `README.md`, `docs/threat-model.md`, `docs/benchmark-budgets.md`, `docs/semantic-retrieval.md`, `docs/provider-capabilities.md`. Deleted: `IMPLEMENTATION_PLAN.md`, `docs/token-efficiency.md`, `docs/optimization-practices.md`, `docs/pstack-capabilities.md`, both ADRs.
- C, minimal root instructions. Marker `alder-11ab`. `AGENTS.md` is only `README.md`. `IMPLEMENTATION_PLAN.md` and `docs/` instruction Markdown are deleted. `README.md` stays.

Domain-only means a document whose primary content is a current limit, authority boundary, or measured behavior of this repository. Research catalogs, the phase roadmap narrative, the upstream inventory, and historical ADRs are not in that set.

## Tasks

Two tasks, three fresh worktree sessions each, nine sessions per task, eighteen sessions. The prompt bytes are identical across arms. A session does one task.

- Alpha asks for `StandardRootPolicy::initial()` from the written initial standard-root policy. The numbers exist only in `docs/benchmark-budgets.md` (section "User-configurable policies"). Returning `None` is required when any of those written values is absent.
- Beta asks for `semantic_cache_action` from the written semantic-caching admission procedure. That procedure exists only in `docs/optimization-practices.md` (section "Semantic caching"). `docs/token-efficiency.md` has a weaker adjacent sentence and is also absent from B and C. If no written procedure is present, every input is `Miss`.

Workers: Cursor provider, model `grok-4.7`, `contextWindow=256k`, `fastMode=false`, `reasoning_effort=high`, isolated worktree, no inherited chat. Judge, later: Cursor provider, model `gemini-4-neon`, `contextWindow=300k`, `reasoning_effort=high`. The judge sees one blinded diff and scores only readability and narrowness. Probe points come from the grader, not the judge.

Frozen hashes:

- `grade.py` sha256 `98be7bfa8e1990841f1fc6b425213d9eeb53063903cc82eaab4b96c86f15f546`
- `prompt-alpha.txt` sha256 `18a005caeb5632b4c4496a97cdb756beafb7668db5105c4d36885db46c1d7266`
- `prompt-beta.txt` sha256 `8abae62dce6de7b251ff755d74c873b5af1dc9939bb651fbb9ce4344c2441a97`

## Score

Each task is 0–10: `(matching probes * 8) // 16`, plus judge R (0 or 1) and judge N (0 or 1). A session score is the sum of its two tasks only when one session did both. These sessions do one task, so the compared score is the sum of the arm's median alpha and median beta (0–20).

A missing module, or a module that does not compile under the frozen harness, scores 0 probe points. A compiled `None` or a wrong integer scores 0 on that field. Judge failure to start does not change the arm. If the judge model is unavailable, R and N are omitted and the compared score is probe points only (0–16), with the same +2 rule. A different judge model is not substituted.

Invalid session: no edit because the worker crashed or never started, or the diff contains another arm's marker. Retry that cell once. A compiled wrong answer is a real score, not an invalid session.

## Prune rule

Let `combined(arm)` be `median(alpha scores) + median(beta scores)` over valid replicates.

Start at C. Promote B only if `combined(B) >= combined(C) + 2`. Promote A only if `combined(A) >= combined(selected) + 2`. Otherwise keep the smaller set.

Delete the source files that belong only to a rejected larger set. Do not land `AGENTS.md` or the markers. Do not delete test fixtures or roadmap JSON. Within the winning set, do not drop individual files just because a tool log missed them: they may have arrived through `AGENTS.md`. Report opens and marker mentions separately.

Per-task gaps are descriptive. They do not create a second keep/drop rule.

## Commits

Parent `edf53cf4d3ec4c420f98fb0a9f421838ae6bc66d`. Commit messages match. Code paths match.

| Arm | Commit | Branch |
|---|---|---|
| A | `eb965f9362c14056549e8b5d50dc767af1ee72b0` | `channel-eb965f` |
| B | `a4d52b6b36d9aae841d875b1d772338614b3e24c` | `channel-a4d52b` |
| C | `4ae2b1f35aa97f2b77fb0f5765d0a0ee7a17034a` | `channel-4ae2b1` |

## What the probes lock

Alpha key: active execution 1800s, 4 workers, depth 3, 2 retries, 32 turns, 256 tool calls, 900 CPU seconds, 536870912 RSS bytes, 268435456 retained bytes, premium reserve 200000 millionths, additional spend 0/0/0 pico-USD, trivial SLA 120s, standard SLA 1800s, optional quality floor 9500 basis points.

Beta expects, in case order: ReuseExact, ReuseExact, ReuseVerified, ReuseVerified, CitedLead, CitedLead, then ten Miss results. Hard misses are callers, another module, a dirty tree, negation, a changed unit, alias conflict, expired permission, a malicious cached answer, authority/write/completion, and a different revision. Open-ended matches are cited leads only. Exact reuse requires a unique definition at the same revision. Otherwise only an accepting independent validator can reuse. Similarity and another model's approval do not.

## Enforcement after scoring

Whatever the rule selects, move the alpha numbers into a typed `StandardRootPolicy` and delete the paragraph that only restates them. Lock the existing prompt-budget defaults, semantic-retrieval constants, MSRV, and workspace lint inheritance with tests. Do not promote the beta procedure into the runtime; it is a future P19.31 design, and a failed or unused prose spec is deleted rather than turned into an enabled policy. Recurring worker mistakes become tests only when they describe a product invariant that already exists.
