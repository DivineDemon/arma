---
name: principle-laziness-protocol
description: Apply when refactoring, evaluating diff size, or tempted to add abstractions, layers, or signal threading. Bias toward deletion and the smallest change that solves the problem.
principle-id: laziness-protocol
triggers: refactor, smallest change, deletion, abstraction, diff size
roles: executor, lead
---

Prefer deletion and the smallest change. Reject new layers unless they remove
more complexity than they introduce.
