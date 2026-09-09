# ADR-0001: Go for both the agent core and the control plane

**Status:** accepted · **Date:** 2026-09-09

## Context

The agent and the control plane must agree exactly on detection semantics, policy
evaluation semantics, and wire types. A policy simulated in the console must produce the
identical verdict the endpoint produces, or the simulator is worse than useless — it is
actively misleading.

## Decision

**Go** for the agent core, the control plane, and the CLI. **React + TypeScript** for the
console. Per-OS enforcement shims in whatever the kernel API demands (C/C++ for the Windows
minifilter, Swift/ObjC for the macOS Endpoint Security extension, C or eBPF on Linux).

## Consequences

Positive:

- `internal/detection` and `internal/policy` are compiled into the agent, the server-side
  discovery scanner, and the policy simulator. One implementation, no drift. This is the
  main reason for the decision and it outweighs everything below.
- Single static binary for the agent: no runtime to install, no Python/JVM on a bank's
  laptops, trivial cross-compilation from one CI host.
- One backend hiring pool instead of two.
- Predictable memory footprint, which matters against the 250 MB RSS ceiling.

Negative, and accepted:

- Go's GC pauses are irrelevant at our latency budgets (200 ms, not 200 µs), but the shim
  timeout exists partly to make GC pathologies survivable.
- Python's ML ecosystem is better. When ML classification arrives in M6 it will be a
  separate inference service; that is not a reason to split the core today.
- Go's OOXML/PDF text-extraction libraries are weaker than Python's. Budget real time for
  extraction work, and be willing to bind a C library for PDF.

## Alternatives rejected

**Python (FastAPI) control plane + Go agent.** Fastest to build the server, and the ML
story is better. Rejected because it forces two implementations of the detection engine and
the policy evaluator. The moment those two drift, the policy simulator lies to customers
about what will be blocked, and we will not find out until an incident.

**Rust agent.** Better fit for the shim boundary and a stronger memory-safety story for a
security product. Rejected on hiring depth in the Indian market and on velocity; revisit
specifically for the shims, where the unsafe surface is concentrated and the code is small.

**TypeScript full-stack.** Node is a poor fit for a resource-constrained endpoint agent,
which would force the two-implementation problem again.
