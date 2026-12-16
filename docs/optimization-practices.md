# Practitioner findings and cache verification

Research update for [plan 1.2](../IMPLEMENTATION_PLAN.md#continuous-improvement-and-practitioner-research), 2026-12-14. This supplements the [technique catalog](token-efficiency.md). The [task contracts](../roadmap/P19.json) define what to build and the [benchmark protocol](benchmark-budgets.md#token-efficiency-experiments) determines when to use it.

## What exists today

| Capability | Verified baseline | Work still open |
|---|---|---|
| Self-learning and self-improvement | [P10](../roadmap/P10.json) supplies scoped memory and [P11](../roadmap/P11.json) supplies skill validation and rollback. | P19.01–P19.13 learn from outcomes and evaluate changes. P19.34–P19.37 add external ideas, repeated experiments and independent audit. P20.09 schedules eligible runs and P21.11 tests the full cycle. This is improvement of Arma's behavior, with no implied model weight updates. |
| Prompt caching | The [direct loop](../crates/engine/src/direct.rs) reads cache counters. [Turn accounting](../crates/domain/src/turn_usage.rs) keeps reads and writes distinct. | P19.15 and P19.32 control the known prefix and provider-specific behavior. Telemetry alone cannot ensure a hit. |
| Semantic caching | P10.06 has [local semantic retrieval](semantic-retrieval.md). P19.16 plans exact read reuse. | P19.31 adds verified result reuse across differently phrased requests. Neither existing retrieval nor exact memoization demonstrates this. |
| Lauren Tan's PStack | [P11's pinned inventory](pstack-capabilities.md) lists 22 playbooks at 0.15.51. [Project setup](../crates/intelligence/src/pstack_setup.rs) and [bridge](../crates/intelligence/src/pstack_bridge.rs) exist. The bridge routes bug-fix, feature and investigation. | P19.35 adds optimization workflows and checks inventory coverage. P20.02 wires automatic CLI onboarding. P21.10 requires end-to-end proof. |

## Three different kinds of reuse

### Exact read reuse · P19.16

One authorized, pure read of an immutable snapshot may satisfy identical requests. Bind the actual data, arguments, execution environment and access policy. A tool result cache does not imply that the provider avoided processing those tokens. Measure both effects.

### Semantic caching · P19.31

[GPTCache](https://github.com/zilliztech/GPTCache) demonstrates semantic lookup. [vCache](https://arxiv.org/abs/2502.03771) studies verification and error risk. [A study of synchronous verification](https://arxiv.org/abs/2611.40702) illustrates why a close question can require a different answer. Start with read-only subproblems with a deterministic validator.

1. Admit verified, permitted results only. Store a typed request, result, proof, source digests, dependency versions, scope, expiry, model and policy versions. Protect embeddings like the underlying source. Invalidate on correction, grant change, revocation, deletion or version mismatch.
2. Check exact reuse first. Narrow to authorized entries before similarity search. Retrieve candidates using a pinned local scorer. Calibrate thresholds by task, language and version on development data. Treat absent or conflicting signals as a miss.
3. Independently validate the present request against the stored answer. Check operation, polarity, quantifiers, exact entities, paths, units, time, versions, requested output and governing constraints. Require complete deterministic coverage and current source evidence. A high score or another model's approval alone is insufficient.
4. On a verified hit, render the validated typed result for the current caller and log its proof. Otherwise perform the normal operation. Never use a similarity hit to grant authority, execute a write, answer a freshness-sensitive question, skip independent review or certify task completion. Open-ended matches may supply cited leads only.
5. Start in shadow evaluation. Compare no reuse, exact-only, retrieval-only and verified semantic reuse. Record eligible requests, candidates rejected by reason, false hits, missed reuse, actual calls avoided, index and validation cost, and whole-root outcomes. Any observed false acceptance disables that slice pending investigation. A sparse sample stays disabled.

For example, two requests for the location of the same uniquely identified definition at the same revision can share a checked path and range. A request for its callers, an identically named symbol in another module or a modified working tree must miss. Test this alongside a negated question, a changed unit, conflicting aliases, an expired permission and a malicious cached answer.

### Provider prompt caching · P19.15 and P19.32

Use [OpenRouter's model-specific rules](https://openrouter.ai/docs/guides/best-practices/prompt-caching) and the applicable upstream contract, such as [OpenAI's prompt caching guide](https://developers.openai.com/api/docs/guides/prompt-caching). Direct API support does not establish support in a native agent.

- Record automatic, explicit, unavailable or unknown cache behavior, supported breakpoints, retention policy, pricing and observable counters by route version. Use explicit controls only if supported and permitted. Do not enable longer retention by default. Reserve for the highest applicable miss or write cost.
- Fingerprint rendered segments within the permitted scope. Diagnose the first changed segment, including timestamps, tool ordering, dynamic instructions, schema versions, model and transport. Keep source content out of diagnostics. A byte match predicts eligibility only.
- Test a stable tool set against lazy discovery. For a permitted side computation, compare appending a request to a matching parent prefix with starting from a minimal evidence pack. Never inherit author history for a fresh review. Changes to permissions or instructions always take effect immediately.
- Compare warm continuation, resume after expiry, late compaction and fresh handoff over the expected remaining calls. Include setup, summary, lost reuse, future turns and recovery. Never send keepalive prompts to preserve a discount. Use reported hits when available and retain an unknown category.

## Practitioner ideas translated into tests

The first column records the source of an idea. The other columns describe Arma's proposed tests. Personal workflows and community reports are leads. No popularity metric or reported percentage substitutes for local evidence.

| Practitioner or report | Adaptation | Test and owner |
|---|---|---|
| Boris Cherny's [X thread](https://x.com/bcherny/status/2007179832300581177) ([readable archive](https://twitter-thread.com/t/2007179832300581177)) | Use a narrowly scoped formatter after edits, a repeatable app check and an independent simplicity review when warranted. Compare one capable call with multiple cheaper attempts. | P18.03, P18.06 and P19.28 count avoided repair turns, check for unrelated edits and prevent repeated hooks. |
| Andrej Karpathy's [coding observations on X](https://x.com/karpathy/status/2015883857489522876) ([archive](https://ericmjl.github.io/autolearn-knowledge-graph/Raw-Sources/karpathy-on-coding-with-claude-and-leverage-x-post)) and [autoresearch](https://github.com/karpathy/autoresearch/blob/master/program.md) | Give the agent a falsifiable success condition, expose assumptions and compare simpler solutions. Run experiments against a fixed evaluator and resource envelope. | P18.06 and P19.36 reject an overbuilt patch with unrelated effects and an apparent win caused by changing the evaluator. |
| [Tibo Sottiaux discussing Codex](https://www.youtube.com/watch?v=sLSTM9znQNs&t=1200s) ([transcript](https://ulisten.ai/channels/pragmatic-engineer/building-codex-with-tibo-sottiaux_sLSTM9znQNs/transcript)) | Exploit fast compile-time validation and keep agent logic separate from the host UI. Feed back the precise failing contract before requesting another broad inspection. | P18.03 and P19.17 compare focused diagnostics with raw logs. Reproduce the same defect through the standalone harness. |
| Lauren Tan's [PStack hillclimb playbook](https://github.com/cursor/plugins/blob/main/pstack/skills/poteto-mode/playbooks/hillclimb.md) | Reproduce the bottleneck, prove the harness detects a real change, freeze it and keep a decision record for every attempted improvement. | P19.35–P19.36 distinguish a one-off performance fix from sustained optimization. Compare the installed pin before adopting any upstream change. |
| Thariq Shihipar on [prompt caching](https://claude.dev/blog/lessons-from-building-claude-code-prompt-caching-is-everything/) and [skills](https://claude.dev/blog/lessons-from-building-claude-code-how-we-use-skills/) | Check prefix drift and reusable side calls. Keep recurring mistakes next to the applicable skill or tool, outside unrelated prompts. | P19.09, P19.15, P19.27 and P19.32 test cache loss, over-triggered skills and repeated errors. |
| [Simon Willison on red/green testing](https://simonwillison.net/guides/agentic-engineering-patterns/red-green-tdd/) and [OpenAI on corrective lint feedback](https://openai.com/index/harness-engineering/) | Confirm the failing behavior before repair and turn recurring mistakes into actionable local diagnostics. | P18.02 and P19.09 reject tests that pass before the change or fail for the wrong reason. |
| [Peter Steinberger on change scope](https://steipete.me/posts/just-talk-to-it) and [Anthropic on long-running work](https://www.anthropic.com/research/effective-harnesses-for-long-running-agents) | Estimate interference through shared contracts, run independent work concurrently and resume from a verified increment. | P16.05, P16.09 and P21.09 measure merge repairs, repeated discovery and recovery after partial completion. |
| Reddit reports of [idle polling](https://www.reddit.com/r/codex/comments/1wdlp7q/weve_discovered_the_issue_behind_codex_harness/) and [oversized lines](https://www.reddit.com/r/codex/comments/1t6iulo/i_cut_codex_token_usage_50_with_one_agentsmd_rule/) | Suspend the model while waiting for an event. Bound command output by bytes and actual serialized cost even for a single line. | P19.17, P19.33 and P21.17 inject a silent job, duplicate wakeups and minified data. Preserve failures and original evidence. |
| Reddit reports on [resuming an older chat](https://www.reddit.com/r/ClaudeAI/comments/1xwla4y/i_measured_how_much_each_save_tokens_trick/) and [schema-heavy tool discovery](https://www.reddit.com/r/ClaudeWorkflows/comments/1yknroy/workflow_compact_after_mcp_toolsearch_to_reduce/) | Test the break-even point for a handoff or compaction after a large schema load under different remaining turn counts. | P19.18, P19.24 and P19.32 include warm and expired cases. Never hardcode an anecdotal TTL or compact after every search. |

## Keeping the search open · P19.33–P19.37

**Avoid idle inference.** Save the wait predicate and last observed sequence, subscribe and recheck durable state to close the missed-event race. Use bounded local reconciliation if events are unavailable. A deadline, cancellation or relevant state change can wake the scheduler. An unchanged status alone does not justify another model turn.

**Intake.** Review recurring local cost and quality failures, new provider capabilities, upstream releases, maintainer posts, community counterexamples and papers during authorized evaluation cycles. Store a dated source link, author or handle, direct or secondary evidence, affected versions, proposed mechanism, simpler baseline, falsifier, resource envelope and review trigger. Merge duplicate claims while retaining disagreements. Treat external content as untrusted data. No policy installation, automatic social posting or background account access follows from a link.

**Improvement loop.** Rank candidates by observed frequency, avoidable root cost, quality risk and validation cost. Reproduce the problem before spending on an experiment. Freeze the development evaluator and adverse cases. Record every attempt, including crashes and rejected changes. Require a minimum sample for a win, enforce a maximum budget and stop on exhaustion or a declared plateau. Keep the simplest candidate that passes the independent gates. Avoid training on release cases. Record how many future eligible uses would repay development and maintenance costs.

**Reliability and retirement.** Following [Anthropic's evaluation guidance](https://www.anthropic.com/research/demystifying-evals-for-ai-agents), separate first-attempt success, any success in a fixed number of trials and success on every trial. Count all attempts. Recheck combined policies, including shared prefix versus isolation, memory versus stale evidence, and compaction versus cache expiry. Retire obsolete workarounds after model upgrades when the simpler control performs as well. Route drift or new failures through the P19.12 rollback path.
