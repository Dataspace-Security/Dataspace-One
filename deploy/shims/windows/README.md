> **NOT FUNCTIONAL -- SOURCE WRITTEN, NEVER COMPILED OR BUILT, NEVER SIGNED, NEVER LOADED.**
> The driver source in this directory exists and has been reviewed only by reading it. It has never been through the WDK compiler, Code Analysis, Driver Verifier, a test-signed lab VM or attestation signing. No Windows endpoint blocks anything through it.

# Windows enforcement shim: minifilter (+ optional WFP callout)

One driver, `dssonefilter.sys`. The design is ADR-0004's split: the driver is
dumb, the agent is smart, and every failure on the driver's side is ALLOW.

| Path | What it is | Status |
| --- | --- | --- |
| `minifilter/driver.c` | Registration, filter communication port, unload | Source only |
| `minifilter/instance.c` | Attach to removable (USB/SD/MMC/1394) and MUP volumes only | Source only |
| `minifilter/operations.c` | Pre-create (write intent), pre-write (unvetted handles), pre-set-information (rename) | Source only |
| `minifilter/request.c` | Gather SID / image / name, build the frame, `FltSendMessage` with the 5 s budget | Source only |
| `minifilter/dsvr_frame.c/.h` | DSVR frame encoder and response check, plain C99 | **Compiled and tested on the Linux CI host** with gcc (`deploy/shims/shims_test.go`): byte-identical to Go's encoder, fail-open on every malformed reply |
| `minifilter/dssone_port.h` | Port name and control-message layout | Constants checked against Go by `internal/agent/verdict/fltport_header_test.go` |
| `minifilter/dssonefilter.inf`, `.vcxproj` | Install and build files | Never run through stampinf, InfVerif or msbuild |
| `wfp/dssone_wfp.c/.h` | WFP callout skeleton for user-mode SMB (TCP 445) connects, linked only with `/p:DssOneEnableWfp=true` | Source only; the agent permits everything it would ask (see `wfp/README.md`) |

The user-mode half that talks to this driver is Go and is built and tested on
every change: `internal/agent/verdict/fltport.go` (framing, readers,
reconnect, `shim_healthy`) and `listener_windows_fltport.go` (the fltlib.dll
calls; compiles for windows/amd64 and windows/386, never run).

## How a USB copy is decided

1. Explorer opens `E:\payroll.xlsx` for write. `DsPreCreate` sees write intent
   on a volume `DsInstanceSetup` classified removable.
2. `DsAskAgent` sends one DSVR frame through the port: SID, `usb`, `write`,
   the image path, the NT file path, `removable`, the NT volume name and the
   storage serial number.
3. The agent (`RunFilterPort` -> `ServeFilterPort`) rewrites the NT paths to
   `E:\...`, resolves the SID to `DOMAIN\user`, runs the same decision loop as
   every other channel, and replies within its 2 s budget.
4. `DSVR_DECISION_DENY` -> the create completes with `STATUS_ACCESS_DENIED`.
   Anything else -- ALLOW, a timeout at 5 s, a disconnected agent, a reply
   that does not validate -- lets the create through and is counted.

A copy is decided at create time, when the destination file is still empty,
so it is a device-control decision (which device, which user, which process),
not a content one. A rename on the volume (`DsPreSetInformation`) is the
content check: by then the file has its bytes and the agent can inspect them.

## Lifetime and kill switch (ADR-0004 control 4)

- The service is **demand-start**. The agent loads it with `FilterLoad` only
  in enforce mode (`internal/agent/shim.go`, `filterPortLoop`). A
  monitor-mode machine never has it in its kernel.
- Safe mode boots without it: the agent service does not run there.
- `fltmc unload dssonefilter` removes it at any time with no agent involved;
  the driver never refuses an unload or a detach.
- With no agent connected every operation is allowed without waiting.

## Static review checklist

Every line here was checked by reading the source, not by any tool. A
reviewer with the WDK should re-check each against the code and then against
Code Analysis (`/analyze` with the driver rule set, which the `.vcxproj`
enables), Static Driver Verifier and Driver Verifier.

### IRQL

- [x] Every path that calls `FltSendMessage`, `FltGetFileNameInformation`,
      `SeQueryInformationToken`, `SeLocateProcessImageName`,
      `RtlUnicodeToUTF8N` or `FltQueryInformationFile` first checks
      `KeGetCurrentIrql() == PASSIVE_LEVEL` and allows (counted as
      `Skipped`) otherwise: `DsShouldAsk` (operations.c), `DsAskStrings`
      and `DsAskAgent` (request.c).
- [x] Operation callbacks are not in a pageable section (write and
      set-information pre-callbacks can run at APC_LEVEL). Only DriverEntry
      (INIT), unload, instance setup/teardown, port callbacks and the
      PASSIVE-only helpers are `alloc_text(PAGE, ...)`, each with
      `PAGED_CODE()`.
- [x] Post-create does no work that needs more than PASSIVE_LEVEL guarantees
      and returns at once when `FLTFL_POST_OPERATION_DRAINING` is set.
- [x] `IoBuildDeviceIoControlRequest` + `KeWaitForSingleObject` (instance.c)
      run only from `DsInstanceSetup`, which is always PASSIVE_LEVEL.
- [x] WFP classify (DISPATCH_LEVEL possible) only allocates non-paged pool,
      takes a spin lock, allocates and queues a work item and pends; the
      question is asked from the work item at PASSIVE_LEVEL.
- [ ] Confirm with SDV (`IrqlExAllocatePool`, `IrqlFltApis` rule sets).

### Paging and deadlock

- [x] Paging I/O is excluded at registration
      (`FLTFL_OPERATION_REGISTRATION_SKIP_PAGING_IO` on IRP_MJ_WRITE and
      IRP_MJ_SET_INFORMATION) and again by `IRP_PAGING_IO` in `DsPreWrite`.
- [x] Paging-file opens, volume opens, directory opens and the rename
      target-directory open (`SL_OPEN_TARGET_DIRECTORY`) are never asked
      about.
- [x] Kernel-mode requestors are never asked about (`RequestorMode`).
- [x] The agent's own I/O is never asked about (`DsIsAgentRequest`
      compares the requestor with the process that connected), so content
      inspection cannot wait on itself.
- [x] No lock of the driver's own is held across `FltSendMessage`.
- [x] Every wait on user mode is bounded: `FltSendMessage` with a relative
      `DSVR_SHIM_TIMEOUT_MS` timeout.
- [x] `STATUS_TIMEOUT` is tested before `NT_SUCCESS()` -- it is a success
      code and would otherwise read an unwritten reply buffer.
- [x] Fast I/O writes on a handle that needs a decision return
      `FLT_PREOP_DISALLOW_FASTIO` so the IRP path decides.
- [ ] Driver Verifier with I/O verification, deadlock detection and
      low-resources simulation in the lab VM, with a stalled agent (SIGSTOP
      equivalent: suspend the service process) to prove the 5 s fail-open.

### Buffer validation

- [x] `DsPortMessage`: length checked before access; the user buffer is read
      once into a local copy inside `__try/__except`; the output is written
      once inside `__try/__except`; `*ReturnOutputBufferLength` is set only
      on success.
- [x] The agent's reply is judged by `dsvr_response_decision` (length, magic,
      version, echoed id, decision byte); tested with gcc on CI.
- [x] Frames are built by `dsvr_frame_write`, which bounds every write by the
      allocation and refuses frames over `DSVR_MAX_FRAME_BYTES`; tested with
      gcc and UBSan on CI.
- [x] `IOCTL_STORAGE_QUERY_PROPERTY` output: `Information` checked against
      the buffer size and the `BusType` field before use; `SerialNumberOffset`
      checked against `Information`; the serial is scanned for its NUL within
      the returned bytes and reduced to printable ASCII.
- [x] `FILE_RENAME_INFORMATION` is deliberately not read (the destination is
      on the same volume by construction and the wire has no field for it).
- [x] UTF-16 to UTF-8 conversion allocates 3 bytes per code unit, the proven
      upper bound, and checks the converted length against it.
- [ ] Fuzz `DsPortMessage` from user mode (random lengths, unmapped buffers)
      under Driver Verifier.

### Contexts and unload

- [x] Instance context strings are freed in the context cleanup callback, and
      on the `FltSetInstanceContext` failure path by the same callback when
      the last reference drops.
- [x] Every `FltGetInstanceContext`/`FltGetStreamHandleContext`/
      `FltAllocateContext` is paired with `FltReleaseContext`; every
      `FltGetFileNameInformation` with `FltReleaseFileNameInformation`;
      `SeLocateProcessImageName` output with `ExFreePool`;
      `RtlConvertSidToUnicodeString` output with `RtlFreeUnicodeString`;
      `PsReferencePrimaryToken` with `PsDereferencePrimaryToken`.
- [x] Stream-handle contexts are used only where
      `FltSupportsStreamHandleContexts` says so; without them the write path
      does not ask (no per-write storm).
- [x] Unload order: WFP stop (filters removed, rundown waited, callouts
      unregistered, pending list freed, device deleted), close the server
      port, `FltUnregisterFilter` (disconnects the agent, waits for callbacks
      in flight).
- [x] The client port is closed in the disconnect callback through
      `FltCloseClientPort(&g_Ds.ClientPort)`, and every send passes
      `&g_Ds.ClientPort`, which is how the filter manager synchronises them.
- [x] DriverEntry failure paths undo exactly what succeeded.
- [ ] `!fltkd.filters`, `!fltkd.contexts` and `!poolused` (tags DsSc DsSs DsSf
      DsSt DsSw) after a load/stress/unload cycle show nothing left behind.

## Building and signing

`BUILD.md` (steps) and `SIGNING_CHECKLIST.md` (what each step needs from
Phase 0). Summary of what blocks each step:

| Step | Needs |
| --- | --- |
| Compile, Code Analysis, SDV | Visual Studio 2022 + WDK on a Windows build machine (none exists here) |
| Test-sign and load in a lab VM | A Windows lab VM (none exists here); a test certificate (self-made) |
| Altitude | An altitude allocated by Microsoft (request to the filter manager team) |
| Attestation-signed package | EV code-signing certificate + Microsoft Partner Center (Hardware Dev Center) account |
| WHQL (optional) | HLK lab + the above |
