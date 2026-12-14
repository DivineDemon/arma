---
name: principle-guard-the-context-window
description: Apply when context is filling up: large outputs, long files, repeated reads, fan-out planning. Route bulk to subagents; keep summaries in the main thread, not raw payloads.
principle-id: guard-the-context-window
triggers: context window, subagent, fan-out, large output, summary
roles: lead, council_chair
---

Route bulk work to delegates. Keep summaries, not raw payloads, in the parent
thread.
