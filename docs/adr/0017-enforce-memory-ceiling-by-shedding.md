# ADR-0017: Enforce the memory ceiling by shedding, not by capping OCR

Status: accepted

## Context

ARCHITECTURE.md §7 sets the agent's RSS ceiling at 250 MB, a hard product
requirement. The decision engine already bounds most of its memory: the
verdict cache is a 4096-entry LRU, OCR is a single tesseract run at a time
with capped image and output sizes, and each file read stops at the 8 MiB
inspect budget. The one unbounded quantity is the product of `MaxInFlight`
(64) and that per-decision content: a cache-miss wave of full-size files can
hold a gigabyte in flight and hand the OOM killer the excuse to take the
agent down, which costs the machine its protection and the telemetry that
would say so.

Two candidate controls: cap OCR harder (it is already the heaviest per-file
step and already bounded), or bound the engine's total held content at
admission.

## Decision

1. The verdict engine charges each in-flight decision its expected content
   bytes — `min(request size, inspect budget)` — against a process-wide cap,
   `verdict.DefaultMaxInflightBytes` (six inspect budgets: ~48 MiB of raw
   content, headroom reserved for the extracted text each one produces).
2. A request that would exceed the cap is shed: answered allow without a
   decision, exactly as a queue-saturated request is, and counted into the
   existing `Overloaded` counter the heartbeat reports. The P1-3 visibility
   chain (daily critical alert, the ring's promotion gate, the Overview tile)
   therefore sees memory-driven shedding without a new field.
3. Shedding is deliberate fail-open, per ADR-0004: an operation the engine
   explicitly declined to decide passes, and the pass is the recorded
   outcome. An OOM kill would leave no such record at all.
4. The kernel-shim socket path and the in-process fanotify path charge the
   same budget: one engine, one process, one cap.

## Consequences

- Under a content wave the engine fails open at the ceiling rather than
  dying. The fleet is told, by the same counter it is told for queue
  saturation, and a rollout whose devices shed for memory is held by the
  promotion gate the way one that times out is.
- Requests naming no content (zero size) charge nothing and are never
  shed: shedding a cheap operation to protect a heavy one would withhold
  protection for no memory saved.
- The charge is an estimate of held bytes, not a measurement of RSS; the
  heartbeat still reports the real figure, and the rollout's `MaxRSSBytes`
  gate catches a build whose footprint is wrong anyway.
