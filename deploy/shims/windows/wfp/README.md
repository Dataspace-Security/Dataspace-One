> **NOT FUNCTIONAL -- SKELETON. SOURCE WRITTEN, NEVER COMPILED OR BUILT, NEVER SIGNED, NEVER LOADED.**
> Off by default. Even when built, the agent answers ALLOW to every question it asks today (see "What is left").

# WFP callout: user-mode SMB connections

`dssone_wfp.c` is linked into `dssonefilter.sys` only with
`msbuild ... /p:DssOneEnableWfp=true`. It is not a second driver: it asks the
agent through the minifilter's filter communication port, through the
`DsBridge*` functions in `../minifilter/request.c`.

## Does it fit the design?

Partly, and only narrowly. What it can do without breaking ADR-0004:

- **Classify outbound TCP 445 connects** at `ALE_AUTH_CONNECT_V4/V6`, pend
  them (`FwpsPendOperation0`), ask the agent at PASSIVE_LEVEL from a work
  item, complete (`FwpsCompleteOperation0`) and apply the answer in the
  reauthorization classify. Every failure permits. Implemented.
- **Only for user-mode processes.** Ordinary share access -- Explorer,
  `copy`, `robocopy`, Office -- goes through the SMB redirector, whose
  connections belong to the System process and whose file I/O the minifilter
  already gates on the MUP volume, file by file, with paths. The callout
  skips PID 4. What remains is a program that speaks SMB itself.
- **No allow-list in the kernel.** "Non-allow-listed host" is policy; the
  callout asks about every such connect and the agent decides.

What it cannot do, and does not try to:

- See *what* is written over a connection. A connect has no file and no
  content; per-write SMB inspection would mean parsing SMB2/3 (signed and
  often encrypted) in the kernel, which ADR-0004 forbids.
- Cover "uploads outside the browser" in general (curl, sync clients,
  FTP). The same objection applies to every protocol, and the decision is
  per-connection at best. That is a user-mode proxy or a per-application
  rule in the agent, not a callout.

## What is left

1. **Agent rule shape.** The callout sends channel `network_share`,
   operation `connect`, destination kind `share`, and `\\<ip>` as path and
   volume. `connect` is not in the collector vocabulary
   (`internal/agent/collector`), and the decision loop skips an observation
   with no file content, so every request is allowed. Needed: an operation
   constant, a policy shape for "SMB to hosts outside destination group X",
   and a decision-loop path that evaluates it without content.
2. **Name, not address.** The callout reports the remote IP. Matching a
   policy written against `fs01.corp.example` needs a reverse lookup or DNS
   correlation in the agent.
3. **Build and lab.** Compile with the WDK; check the WFP header include
   order with `fltKernel.h` in the same image; confirm in a lab VM that the
   reauthorization classify arrives with `FWP_CONDITION_FLAG_IS_REAUTHORIZE`
   after `FwpsCompleteOperation0` for a pended TCP connect, and that a
   stalled agent leaves the connect pending for no more than 5 s.
4. **Signing.** Same package and certificate as the minifilter; nothing
   additional beyond the minifilter's Phase 0 items.
