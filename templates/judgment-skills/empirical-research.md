---
name: empirical-research
description: Durable methodology for evidence-based debugging, benchmarking, and technical investigation.
---

# Empirical Research

## Evidence Over Intuition
1. State a falsifiable hypothesis before changing code, configuration, or parameters.
2. Reproduce the phenomenon under controlled inputs before diagnosing its root cause.
3. Separate direct observations (logs, traces, exit codes, measurements) from inferences.
4. Keep negative results visible; ruled-out hypotheses prevent repeated blind alleys.

## Experimental Hygiene
1. Change one variable at a time so cause and effect stay attributable.
2. Interleave baseline and candidate runs to neutralize thermal, cache, and background noise.
3. Check sample size, variance, and warm-up behavior before claiming a speedup or regression.
4. Prefer realistic workloads and boundary inputs over synthetic toy cases alone.

## Decision Standard
- Does the evidence actually rule out competing explanations for the observed symptom?
- Could measurement overhead, caching, or zero-work execution explain the apparent result?
- Is the conclusion reproducible by another engineer running the exact same command?
- What minimum follow-up experiment would falsify our current conclusion?
- Report exact commands, inputs, and observed numbers alongside every recommendation.
