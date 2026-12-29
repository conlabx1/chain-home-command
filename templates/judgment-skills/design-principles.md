---
name: design-principles
description: Durable architectural and boundary judgment principles for design decisions and reviews.
---

# Design Principles

## Core Tradeoffs
1. Favor explicit state models over tangled boolean flags when transitions carry invariants.
2. Keep boundaries narrow: validate untrusted input once at the edge and pass typed data inward.
3. Prefer reversible, small increments over speculative abstractions built for imaginary future callers.
4. Fail closed on ambiguity whenever security, persistence, or destructive side effects are involved.

## Cohesion and Ownership
1. Each module owns one clear responsibility and one source of truth for its invariants.
2. Share logic only when callers share the same change reason; two simple copies beat a fragile helper.
3. Preserve backward compatibility at public interfaces unless a breaking change is explicitly requested.
4. Keep error messages actionable for the caller without leaking secrets or internal paths.

## Review Questions
- What invariant breaks if two events arrive out of order or a step fails halfway?
- Which caller actually needs this abstraction today, and what is the cost of deleting it later?
- Does this change silently widen permissions, trust boundaries, or blast radius?
- Can a reader trace the data flow end-to-end without guessing hidden side effects?
- What is the simplest design that still makes invalid states unrepresentable?
