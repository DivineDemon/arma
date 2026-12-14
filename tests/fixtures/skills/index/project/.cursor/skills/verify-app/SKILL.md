---
name: verify-app
description: Drive the app like a user and prove behavior. Use for /verify-app, acceptance, smoke.
triggers: /verify-app, acceptance, smoke
inputs: feature-map, workspace
outputs: evidence
dependencies: create-verification-skill
token-cost: high
verification: behavioral
roles: verification
providers: cursor
---

BODY_MARKER_VERIFY
