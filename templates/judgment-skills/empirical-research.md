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
2. Interleave baseline and candidate runs in ABBA order to neutralize thermal, cache, and background noise.
3. Check sample size, variance, and warm-up behavior before claiming a speedup or regression.
4. Prefer realistic workloads and boundary inputs over synthetic toy cases alone.

## Benchmark Checklist
1. Limiter ("why not double?"): name the concrete bottleneck preventing 2x throughput or half the latency.
2. Tuned production config: measure with release flags, production pool sizes, and production logging instead of debug defaults.
3. Arithmetic and physical limits: compare observed latency or throughput against CPU, memory bandwidth, disk, or network ceilings.
4. Error count: verify zero errors, timeouts, dropped operations, or fallback paths inside the timed window.
5. Interleaved (ABBA) repeatability: repeat interleaved baseline and candidate trials and confirm the delta holds across repeats.
6. Workload relevance: exercise representative data shapes, concurrency, and boundary cases instead of synthetic micro-inputs alone.
7. Confirm real work happened: verify output counts, side effects, or checksums so skipped work or cache hits cannot masquerade as speed.

## Decision Standard
- Does the evidence actually rule out competing explanations for the observed symptom?
- Could measurement overhead, caching, or zero-work execution explain the apparent result?
- Is the conclusion reproducible by another engineer running the exact same command?
- What minimum follow-up experiment would falsify our current conclusion?
- Report exact commands, inputs, baseline, treatment, delta, and observed error counts alongside every recommendation.
