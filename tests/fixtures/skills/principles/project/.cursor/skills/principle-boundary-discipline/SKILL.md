---
name: principle-boundary-discipline
description: Apply when wiring validation, error handling, or framework adapters. Concentrate guards at system boundaries; trust internal types.
principle-id: boundary-discipline
triggers: validation, adapter, CLI boundary, error handling, external API
roles: executor, lead
---

Put guards at system boundaries. Keep business logic pure and trust internal
types once validated.
