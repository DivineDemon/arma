# Token efficiency research and design notes

Reviewed 2026-12-14 for [implementation plan 1.2](../IMPLEMENTATION_PLAN.md#token-efficiency-across-the-task-lifecycle). The [roadmap](../roadmap/) owns task status. The [benchmark protocol](benchmark-budgets.md#token-efficiency-experiments) governs promotion. These are design candidates and external findings. Arma has no measured end-to-end gain from this update yet.

## What to optimize first

Find the largest avoidable cost in an actual run. A long command result can recur in every subsequent prompt. Ten workers can independently rediscover one fact. A short but ambiguous handoff can trigger a second implementation. Each calls for a different intervention.

| Observed waste | First experiment | Check for displaced work |
|---|---|---|
| Repeated polling, coordination or redundant checks | Event-driven deltas, pure read sharing, verified stopping | Missed change, lost objection, invalid verification reuse |
| Large tool results repeated for many turns | Filter once on arrival, keep exact expansion, append a small result | Retrieval loops, missed diagnostics, cache churn |
| Tool and skill descriptions dominate short work | Load applicable definitions only, keep hot sets stable | Discovery turns, incorrect tool choice, missed mandatory rule |
| File discovery or whole-file rewrites dominate | Navigate by symbol, widen on demand, edit checked ranges | Wrong definition, stale patch, extra read or repair |
| Old observations crowd out current evidence | Mask superseded observations or fold a finished branch at a boundary | Broken prefix, stale summary, omitted early constraint |
| Output or repeated repairs dominate | Typed result, ordinary brevity, selective repair, then shorthand | Prompt overhead, ambiguity, clarification, extra reasoning |
| Cheap attempts repeat or reviews come too late | Route by measured success and test an early fresh review | Added fan-out and context, weaker final checks, premature stopping |

Prefer eliminating a call, doing exact local work, or selecting a smaller exact view before paying for a model to summarize. A small task should often use the existing fast path unchanged. For a risky change, spending more tokens up front can prevent a much larger repair. Keep spend, premium quota, wall time and tokens visible separately.

## Where Arma can intervene

| Existing implementation | Missing experiment |
|---|---|
| P09 [prompt manifests](../crates/domain/src/prompt_manifest.rs), [context assembly](../crates/domain/src/context_assembly.rs) and [tool evidence](../crates/domain/src/tool_output.rs) count, cap and retain known data. | Measure repeated payload components. Project useful records before sealing the request. Preserve exact retrieval and charge every expansion. |
| P10 already has lexical and semantic retrieval, checkpoints, handoffs and rollover. [Local evaluation](semantic-retrieval.md) improved top-three recall from 10/15 to 15/15 but reduced precision from 10/11 to 15/23. | Compare task-specific spans, dependency coverage and actual downstream success at equal budgets. More hits can waste context. |
| P11 [tool selection](../crates/intelligence/src/tool_select.rs) ranks eligible tools. The [direct loop](../crates/engine/src/direct.rs) supplies definitions and appends results to later rounds. | Separate discovery from invocation, filter results once, stabilize prefixes and meter the complete follow-up request. |
| P12–P15 already provide fast planning, risk-aware routing, progress checks, delegation limits and a shared blackboard. | Test avoiding redundant calls and recipients, using fewer repair turns and stopping optional work earlier. Compare to those existing controls. |
| P16.01–P16.04 provide [team events](../crates/domain/src/team_messages.rs), [durable correlation](../crates/store/src/team_messages.rs) and [dispatch](../crates/engine/src/team_dispatch.rs). | Give each recipient the smallest sufficient view of current work while preserving ownership, conflicts and recovery. |

Apply direct-loop changes only where Arma owns the request. For Codex, OpenCode and Antigravity, use documented controls and observe the accessible boundary. Never infer internal cache hits, omitted native calls or reviewer isolation from a short visible prompt. A supported native feature needs a versioned capability check. Do not stack two owners of compaction or tool execution.

## Teams and independent review

### P16.05–P16.11 · Share state changes

[PACT](https://arxiv.org/abs/2606.05304) studies action-oriented updates. [AgentPrune](https://arxiv.org/abs/2410.02506) investigates redundant communication paths. [Scaling agent systems](https://arxiv.org/abs/2512.08296) finds benefits depend on task structure. Arma can test these ideas deterministically without adding a summarizer or training a graph.

1. Project the current plan, dependency graph and scoped journal through a known sequence. Bind the snapshot to project, root, strategy node, audience, plan revision and digest. Track work ID, actual owner and attempt, last meaningful state, pending dependency, required decision and evidence references. Separate worker claims from independent verification.
2. Group repeated progress. Show unresolved blockers, conflicts, failures, stale attempts needing reconciliation and changed interfaces first. Define an explicit evidence-linked resolution for each blocker. Silence, a reassignment or a worker's success claim cannot clear one. Retain late evidence with its original attempt.
3. Send a delta only against a confirmed matching base. Include removals and resolutions. On a gap, restart, different recipient or changed plan, rebuild from authoritative state. Suppress unchanged chatter. Always deliver required invalidations and escalations to affected parties.
4. Budget the complete serialized lead message with framing and headroom. If pinned state cannot fit, use the established safe handoff or block with a reason. Test equality of a rebuilt snapshot and a sequence of deltas, including a critical conflict buried among thousands of updates. Count follow-up reads in the team comparison.

### P17–P18 · Review with deliberately different context

[Google's Elephant Goldfish Model](https://github.com/google/elephant-goldfish-model) separates an author with project history from fresh reviewers who inspect the document and scoped material. Its [architecture](https://github.com/google/elephant-goldfish-model/blob/main/docs/designs/architecture.md) informs the isolation boundary. This is a way to expose hidden assumptions. Net savings depend on avoided rework.

- At a high-impact interface or design decision, the author produces one versioned brief with intent, exact constraints, acceptance IDs, interfaces, proposed changes, open questions and source IDs. Reuse existing plans and agreements.
- A fresh reader can assess sufficiency from the brief alone. A feasibility reviewer can inspect designated source and test artifacts. Choose the relevant lens by risk. Withhold author discussion, prior conclusions and peer answers before independent submission. Retain governing rules. Record ambient host injections and isolation limits. If independence is required and unavailable, reroute or block.
- Return severity, affected criterion, missing fact or counterexample, source and proposed check. Synthesize by claim, preserve dissent and reopen only affected work. Avoid another round without new evidence. Follow the existing authority policy for decisions.
- Compare existing review, one targeted fresh review and additional lenses only where justified. Track true and false defect findings, avoided repair turns, review cost and total verified outcome. Always run required independent checks on the final revision.

### P18.03, P18.07 and P18.10 · Reduce diagnosis and repair turns

Use a project dependency graph to run likely affected checks first during repair, as illustrated by [Nx](https://nx.dev/docs/features/ci-features/affected). Compare failure fingerprints with the baseline and group cascades under the first new diagnostic while preserving independent failures. For repeatable failures, try a bounded [input reducer](https://www.fuzzingbook.org/html/Reducer.html) or [property-test shrinking](https://proptest-rs.github.io/proptest/intro.html) before sending a large reproducer. Require the same failure signature and retain the original. Stop reduction if it becomes flaky or too expensive.

Test isolation matters for reuse, as described by the [Bazel test contract](https://bazel.build/reference/test-encyclopedia). Unknown dependencies defeat reuse. Run all mandatory verification on the integrated revision and replay the original failing case. Account for local executions, wall time and any extra model turns.

## Candidate catalog

The numbered entries below map to [P19 task contracts](../roadmap/P19.json). Projects illustrate mechanisms. Their advertised savings use different baselines, tokenizers and scopes. No external binary, prompt pack, proxy or cloud service becomes a dependency by citation.

### P19.14–P19.19 · Eliminate calls and repeated input

**14 · Selection and attribution.** Use the P09 manifest, P13 eligibility and P19 outcome record. [ccusage](https://github.com/ccusage/ccusage) illustrates separate cache counters. [LeanCTX](https://github.com/yvgude/lean-ctx) tracks overhead and later rereads. Record version, reason, source digests, affected spans, exact or estimated counts before and after, misses, expansions and downstream actions. A local before/after count describes a single representation. Only paired runs measure the resulting trajectory.

**15 · Prefix stability.** Keep eligible static instructions and schemas byte-stable within a version, with changing status and selected evidence later where precedence allows. Compare a stable small tool set with a changing minimal set. Respect [provider prefix rules](https://developers.openai.com/api/docs/guides/prompt-caching) and [OpenRouter cache accounting](https://openrouter.ai/docs/guides/best-practices/prompt-caching). Never pad to a threshold, rely on cache affinity for correctness, retain data beyond consent or reserve spend assuming a hit.

**16 · Identical reads.** [ToolCaching](https://arxiv.org/abs/2601.15335) motivates avoiding redundant calls. Coalesce in-flight reads only for demonstrably identical authorized inputs. Include scope, worktree content including dirty files, tool and arguments, relevant environment, freshness, grants and redaction policy. Recheck access on delivery. No replay of writes, mutable external state, subjective decisions or checks requiring fresh execution. A similarity hit from a [semantic cache](https://github.com/zilliztech/GPTCache) can suggest evidence to recheck, never establish an answer.

**17 · Command-aware filters.** Compare [RTK](https://github.com/rtk-ai/rtk) style per-command reduction and [Headroom](https://github.com/headroomlabs-ai/headroom/blob/main/wiki/transforms.md) style reversible filtering with P09 caps. Keep test totals, failing cases and first distinct diagnostics, collapse repeated stack frames with counts, show changed files and focused hunks, and group search hits by path. Preserve exit, stderr, truncation and omitted ranges. Attach a scoped expansion handle. Unknown formats use existing capture. Never treat a filtered line as proof of success.

**18 · Tool discovery.** [Cursor](https://cursor.com/blog/dynamic-context-discovery) and [Anthropic](https://www.anthropic.com/research/advanced-tool-use) describe deferred discovery. Keep essential tools available. For large catalogs, expose searchable purpose and constraints, then load and validate the selected exact schema. Compare direct typed tools, eligible CLI operations and MCP for equivalent capability and isolation. Count discovery and schema refresh turns. Tool visibility never grants authority.

**19 · Compute near the data.** [Context Mode](https://github.com/mksglu/context-mode) indexes results locally. [Cloudflare Code Mode](https://github.com/cloudflare/mcp) reduces the visible interface. [Recursive Language Models](https://arxiv.org/abs/2512.24601) treat large inputs as externally inspectable data. [TraceCompiler](https://arxiv.org/abs/2608.02680) extracts procedures from traces. Test bounded local query plans over evidence, such as grouping a build log by diagnostic and joining locations to changed paths. Return counts, exceptions and sources. Validate each operation, cap recursion, fan-out and output, and keep partial failures visible. Promote recurring patterns through skill review. Avoid arbitrary generated code execution.

### P19.20–P19.23 · Give the model the right evidence and edit surface

**20 · Progressive code navigation.** Compare [Aider's ranked map](https://aider.chat/docs/repomap.html), [Repomix signatures](https://github.com/yamadashy/repomix), [jCodeMunch symbol reads](https://github.com/jgravelle/jcodemunch-mcp), [Serena's language-server queries](https://github.com/oraios/serena) and [ast-grep structural matching](https://github.com/ast-grep/ast-grep) as strategies over P10. Start with exact identifiers, scope by changed paths and graph neighbors, include relevant callers and tests, then widen only when missing context warrants it. Prefer a small file whole when selecting spans would cost more. Check generated code, macros, reflection and ambiguous references. A [repository instruction study](https://arxiv.org/abs/2602.11988) found extra context could increase cost without general success gains. Preserve required instructions and measure optional overviews separately.

**21 · Reduce copied code.** [Agentless](https://github.com/OpenAutoCoder/Agentless) separates localization, repair and validation. [SWE-Edit](https://arxiv.org/abs/2604.26102) separates viewing from editing. [Hashline edits](https://github.com/can1357/oh-my-pi/blob/main/docs/tools/edit.md) use anchors. Try scoped reads and compact edit references over Arma's [checked edits](../crates/runtime/src/paths/edits.rs) before adding an editor agent. Resolve short IDs against the full preimage digest and exact byte range. Refresh on ambiguity. Compare small edits with full replacement for a genuinely small file. An [input minification study](https://arxiv.org/abs/2606.01326) reports 42% fewer input tokens alongside a 12 percentage point drop in resolution. Keep source semantics and identifiers intact.

**22 · Documents and UI.** [Readability](https://github.com/mozilla/readability) and [MarkItDown](https://github.com/microsoft/markitdown) illustrate removing boilerplate and extracting structure. [Agent Browser](https://github.com/vercel-labs/agent-browser) and [Playwright CLI](https://github.com/microsoft/playwright-cli) illustrate scoped page references and retaining large artifacts outside the prompt. Index permitted captures once. Retrieve headings, relevant sections and table headers with neighboring qualifications. Prefer changed controls over repeated full page trees when supported. Invalidate references on navigation or mutation. Use visual evidence for layout, screenshots, charts or ambiguous extraction. Preserve source, location and trust labels.

**23 · Compact records.** [TOON](https://github.com/toon-format/toon) shares field names across uniform rows. Test against compact JSON and a simple typed table with the actual tokenizer. Include escaping, dictionary cost and fallback instructions. Round-trip equality is necessary but insufficient. Measure whether the consuming model selects the right row and interprets units, absent values, negative signs and exceptions. Preserve canonical JSON, signed bytes and provider-required wire formats.

### P19.24–P19.27 · Control long sessions, memory and output

**24 · History policy.** Compare the following in order of added work.

| Candidate | Use and failure test |
|---|---|
| Unchanged append-only tail | Prefer when a warm prefix remains useful and capacity is safe. Recheck fit before every turn. |
| Superseded observation masking | Inspired by [OpenCode DCP](https://github.com/Tarquinen/opencode-dynamic-context-pruning) and [AgentDiet](https://arxiv.org/abs/2509.23586). Replace eligible duplicates or superseded reads with recoverable pointers at safe boundaries. Retain unresolved errors, tool pairing, protocol signatures and current dependencies. |
| Finished branch folding | Keep an isolated exploration trace external and return a result, remaining obligations and source IDs. [Context folding](https://arxiv.org/abs/2510.11967) motivates testing the structure. Its trained behavior cannot be assumed on hosted models. |
| Incremental indexed checkpoints | Compare [LCM-style summary trees](https://github.com/Martian-Engineering/lossless-claw) and [budget-aware timing](https://arxiv.org/abs/2604.01664) with P10 rollover. Bind each node to a covered event range and children. Retain a live tail. Reject stale background results on correction, revocation or revision change. Charge discarded work too. |

The evidence points in different directions. [The Complexity Trap](https://arxiv.org/abs/2508.21433) found simple masking competitive with model summaries in SWE-agent. [Context Has a Price](https://arxiv.org/abs/2611.22238) found that prefix discounts can reverse savings from rewriting history. In a separate [tool compression experiment](https://arxiv.org/abs/2607.12161), the most aggressive configuration cut tool output 38.4% but raised billed cost 6.8%. Test cold and warm prefixes, extra turns and final outcomes. Prefer transforming a new observation once over rewriting previously cached history every turn.

**25 · Memory on related work.** [Mastra observational memory](https://github.com/mastra-ai/mastra/blob/main/docs/src/content/en/docs/memory/observational-memory.mdx) uses dated observations. [SWE-ContextBench](https://arxiv.org/abs/2602.08316) distinguishes related tasks. Test a small working set of current facts plus selectively retrieved prior decisions, failed paths and verified fixes. Bind lessons to dependencies, revision, scope, authority and expiry. A failed experiment remains relevant only while its premises hold. Count writes, consolidation and false leads. Never inject a growing autobiography.

**26 · Output brevity.** [Caveman's reported snapshot](https://github.com/JuliusBrussee/caveman/blob/main/docs/HONEST-NUMBERS.md) shows median output reductions of 3% for standard mode and 35% for ultracave against a simple concision instruction. It used ten prompts, one run, one model, approximate tokenization and an older skill version. Added prompt cost and downstream fidelity remain open. [Cavewoman](https://arxiv.org/abs/2606.24083) found output shortening often helped while linguistic input compression harmed accuracy and cost on its benchmarks. Neither result establishes coding quality here.

Compare no hint, ordinary concise language, a deterministic template and terse internal prose. For machine-consumed fields, compare [schema-constrained responses](https://developers.openai.com/api/docs/guides/structured-outputs) where supported. Validate semantics, distinguish refusals from omissions, and request only failed fields when independent. Preserve exact user instructions, negation, uncertainty, numbers, code, commands, diagnostic text, citations and language. Never ask for private reasoning transcripts. Keep final user prose natural and complete.

**27 · Shorter skills and prompts.** Compare P11 selection with two-stage retrieval inspired by [SkillSeek](https://arxiv.org/abs/2609.38822). Use [SkillsBench](https://arxiv.org/abs/2602.12670) as a model for comparing skill conditions. Try removing redundant examples one at a time, loading optional references only when applicable and converting repeated procedures into tested tools. [SkillOpt](https://github.com/microsoft/SkillOpt) and [GEPA](https://github.com/gepa-ai/gepa) motivate offline feedback-driven variants. Pin trusted versions and required sections. Include evaluation cost and show how many uses repay it. No automatic rewriting of governing rules.

### P19.28–P19.37 · Optimize the whole trajectory

**28 · Routing, delegation and stopping.** [FrugalGPT](https://arxiv.org/abs/2305.05176) and [RouteLLM](https://github.com/lm-sys/RouteLLM) motivate comparing a cascade with a single strong eligible call. [Adaptive reasoning research](https://arxiv.org/abs/2507.02076) supports testing effort by task. A cheaper model can consume more tokens. Use deterministic classification or validation where sufficient. Escalate on failed evidence or uncertainty, target the narrowest failed criterion and bound retries. [Anytime coding evaluation](https://arxiv.org/abs/2611.22901) motivates measuring work after the first independently acceptable revision. Stop optional work only once all required checks, dissent handling and side-effect reconciliation are complete.

**29 · Learned selection as a challenger.** Compare P10 lexical and hybrid retrieval with contextual headers and reranking inspired by [Contextual Retrieval](https://www.anthropic.com/engineering/contextual-retrieval) and extractive scoring inspired by [LLMLingua-2](https://github.com/microsoft/LLMLingua). Select intact cited spans. Test rare identifiers, language variation and critical evidence at the beginning, middle and end, informed by [cross-language compression results](https://arxiv.org/abs/2608.26175), [Lost in the Middle](https://arxiv.org/abs/2307.03172) and [RULER](https://github.com/NVIDIA/RULER). Compare indexing, CPU, memory and maintenance costs. Keep the deterministic path when confidence is low.

**31–36 · Additional experiments.** See [cache verification and practitioner workflows](optimization-practices.md) for semantic result reuse, provider prompt caching, idle waits, external findings, PStack routing and bounded improvement.

**30 and 37 · Interactions and audit.** At a safe boundary, filter eligible versions by role, risk, route, evidence policy, available context and measured workload. Choose the simplest proven combination meeting all quality and budget constraints. Recheck grants, count the final serialized request, seal its manifest and use normal admission. Keep an unchanged path. On invalidation, expand from authenticated originals, take a safe handoff or block. Never silently drop a mandatory fact. See [P20 inspection](../roadmap/P20.json) and [P21 reproduction](../roadmap/P21.json).

## Boundaries and future research

- **Provider economics.** [Batch pricing](https://developers.openai.com/api/docs/guides/batch) can change cost and turnaround. [Predicted output](https://developers.openai.com/api/docs/guides/predicted-outputs) can change latency. Neither is evidence of reduced total tokens. Evaluate only if a supported route exposes the feature and accounting. [Native context editing](https://platform.claude.com/docs/en/build-with-claude/context-editing) illustrates why provider-managed history needs its own compatibility tests.
- **Serving and training.** [vLLM](https://github.com/vllm-project/vllm) illustrates batching, KV reuse and speculative decoding. Quantization, learned latent compression, distillation and custom decoding would require model or serving control beyond the current adapter contract. Revisit with a supported local backend and an evidence-backed architecture decision. Measure compute and latency separately.
- **Tool intake.** For a new candidate, record the waste observed, upstream revision and license, supported interfaces, data flow, incremental dependencies, simpler control, protected facts, failure fixture and predicted break-even point. Prefer a small native implementation when the idea fits existing Rust contracts. Apply P11 trust checks before installing any third-party component. New optimizers enter P19 evaluation disabled, including a new version of an approved tool.
