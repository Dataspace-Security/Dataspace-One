# ADR 0025: Print, screen, Bluetooth, messaging, RDP and file-transfer channels in user mode

Status: accepted, 2026-12-10.

## Context

PRD 2.3, 2.4, 2.9 and 37 ask for print control, screen-capture control,
Bluetooth, messaging-app, Remote Desktop and FTP/SFTP channels on Windows,
macOS and Linux. Linux has fanotify. The Windows minifilter and the macOS
Endpoint Security extension build in CI but are not signed or loaded, so on
those systems anything built now runs in user mode: the agent service and
the per-user session helper. Rule 10 asks that the product say exactly what
each system enforces and what it only records.

## Decision

- **Print holds the job, everywhere.** The print queue itself is the hook:
  the Windows spooler (pause on the add-job notification, then resume or
  cancel) and CUPS (a queue default hold while a print policy is active,
  then IPP Release-Job or Cancel-Job over the local socket). No driver, port
  monitor or CUPS filter is installed. This is real enforcement in user
  mode, with two stated races (a print-now job, a job printed before the
  pause lands) that are decided late.
- **Watermarks are drawn where it is safe.** A held CUPS PostScript or text
  spool file is rewritten in place; PDF is not stamped (it would need a PDF
  writer in the agent); Windows keeps the unbuilt print-path plugin. Events
  say `print_stamped` only when a line was drawn. The screen watermark is a
  click-through overlay drawn by the session helper.
- **Sampling, not blocking, for app reads on Windows and macOS.** The open
  files of the listed senders are sampled every two seconds (the handle
  table as SYSTEM; lsof as root) and decided after the fact. Observations
  carry `MonitorOnly`, so the decision loop never records them as enforced.
  ETW file I/O was considered for Windows: it sees every read but needs a
  real-time trace session whose event layouts vary by build, for a result
  that still cannot block; sampling is smaller and honest about its gap.
- **Clipboard paths enforce through the helper.** A paste into a Remote
  Desktop client is decided when focus moves to it, and a clipboard image is
  reported; both are cleared on Block, like a text copy.
- **One table says all of it.** `internal/capabilities` holds the support
  matrix; `docs/SUPPORT_MATRIX.md` and the console's per-channel levels are
  generated from it and a test fails when they drift.

## Consequences

- Windows and macOS Bluetooth, messaging, FTP/SFTP and redirected-drive
  reads are monitor-only, and a read shorter than two seconds can be missed;
  they become enforceable when the shims are signed.
- A job held by the gate stays held if the agent stops before deciding it:
  printing fails closed. The CUPS queue defaults are put back on stop and,
  after a crash, on the next start.
- No system prevents a screen capture; a saved capture is moved to the vault
  after the fact.
