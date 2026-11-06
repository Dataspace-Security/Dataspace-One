> **SCAFFOLDING -- NOT FUNCTIONAL, NOT SIGNED, NEVER BUILT OR LOADED. Contains no kernel or system-extension code.**
> UNVERIFIED.

# Windows shim design: minifilter + WFP callout

No `.c` or `.sys` source exists here. This is the design the future driver
follows. Protocol: `../include/dssone_verdict.h`.

## File operations: filesystem minifilter

- Register pre-operation callbacks for `IRP_MJ_CREATE` and `IRP_MJ_SET_INFORMATION` (rename/delete/link).
- For an operation of interest, build a request frame (header plus the nine strings in header order) and send it to the agent.
- Transport: a filter communication port (`FltSendMessage` style) or a client of the named pipe `\\.\pipe\dataspace-dlp-verdict`. The pipe side already exists in `listener_windows.go`: SYSTEM and Administrators only in the DACL, and `FILE_CREATE` first-instance protection against name squatting.
- Wait at most `DSVR_SHIM_TIMEOUT_MS` (5000 ms). On timeout, allow.
- Allow on any failure: pipe absent, short read, bad magic, version mismatch, unknown decision byte.
- Apply `DSVR_DECISION_DENY` by completing the create/set-information with `STATUS_ACCESS_DENIED`. Never block a kernel thread on user mode without a timeout.

## Network egress: WFP callout

- Callout at the ALE connect/flow-established layers to report egress destination and owning process.
- Same request frame, same timeout, same allow-on-failure rule.
- Classify as permit when no verdict arrives in time.

## Kill switch

Rollback and safe-mode kill-switch procedure: ADR-0004 control 4. The driver
must be disable-able from safe mode and by a service control that makes it
pass everything through. Document the exact steps in the signing checklist
before any lab load.

## Attach reporting

`ShimAttached` is true while a driver connection is live on the pipe. See `docs/ENFORCEMENT_SHIMS.md`.
