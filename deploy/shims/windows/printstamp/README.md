> **NOT FUNCTIONAL — SOURCE WRITTEN, NEVER COMPILED, NEVER SIGNED, NEVER LOADED.**
> This print processor exists so the print-watermark path is real source, not a
> console claim. Until it is built with the Windows SDK, installed as a print
> processor, and signed, every print event reports `print_stamped=false`.

# Windows print stamp (print processor)

Overlays the MarkPrint line (`user · CLASSIFICATION`) on each page of a
spooled job, then tells the agent over
`\\.\pipe\dataspace-dlp-printstamp` whether the stamp succeeded.

| Path | What |
| --- | --- |
| `dssone_printstamp.h` | Pipe name and ACK JSON shape (mirrored in `internal/agent/printstamp`) |
| `processor.c` | Print processor entry points: open / print document / close |
| `stamp.c` | Draw the mark line onto an EMF page (GDI) |
| `ack.c` | Write one JSON line to the agent pipe |
| `dssone_printstamp.inf` | Install as a print processor (never run through InfVerif) |

## How a page gets stamped

1. The spooler hands the job to `DssOnePrintDocumentOnPrintProcessor`.
2. For each page EMF, `DssStampPage` draws the mark at the bottom margin.
3. `DssAckStamp` writes `{"v":1,"ok":true,...}` to the agent pipe.
4. The agent's print collector sees the job via winspool and, if the cache
   has a matching successful ACK, sets `Observation.PrintStamped`.

A failed draw or a missing agent pipe reports `ok:false`. The agent never
claims a watermark from a failed ACK.

## Lifetime

- Demand-loaded by the spooler when a printer is configured to use this
  processor (or when set as the default for a driver).
- Removing the DLL / INF clears stamping; jobs still print unstamped.
- Monitor vs enforce does not apply: stamping is observation of a rewrite,
  not a block. Policy block on print remains record-only today.

## Build (never run in this repository's CI)

Needs the Windows SDK print-processor headers and a VS / MSBuild host.
There is no WDK requirement (user-mode DLL). Signing for production
deployment follows the same EV Authenticode path as the agent MSI.
