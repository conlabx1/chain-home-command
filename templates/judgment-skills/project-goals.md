---
name: project-goals
description: Durable product intent, scope boundaries, and success criteria for prioritizing work.
---

# Project Goals

## Mission and Users
1. Identify the primary user workflow this repository serves and protect its critical path first.
2. Treat reliability, data integrity, and clear recovery paths as first-class product features.
3. Optimize for predictable behavior under real-world failure modes before chasing marginal speedups.
4. Measure progress by verified user outcomes rather than volume of code or documentation added.

## Scope Discipline
1. Solve the requested problem completely before proposing adjacent improvements.
2. Reject feature creep that adds configuration surface without a concrete user pain point.
3. Document non-goals explicitly so future contributors do not re-introduce rejected complexity.
4. When requirements conflict, surface the tradeoff clearly and let the owner choose.

## Definition of Done
- The change solves the stated user problem without regressing existing contracts.
- Edge cases, partial failures, and rollback paths behave predictably and safely.
- Verification matches the real risk level of the change, with observed results reported honestly.
- Remaining limitations, deferred risks, and unverified surfaces are stated plainly.
- Nothing outside the approved scope was quietly altered or deleted.
