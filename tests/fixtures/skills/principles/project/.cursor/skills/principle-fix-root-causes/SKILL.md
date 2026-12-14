---
name: principle-fix-root-causes
description: Apply when debugging. Trace each symptom back to the first place the system went wrong and fix it there. A guard is a fix only when the state it handles is legitimate.
principle-id: fix-root-causes
triggers: debugging, root cause, symptom, regression, crash
roles: researcher, executor, lead
---

Trace the symptom to the first wrong state. Fix there. Treat guards as fixes
only when the guarded state is legitimate.
