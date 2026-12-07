> **COMPILED, NOT YET LOADED OR SIGNED.** `make` builds the DLL with mingw-w64
> under `-Wall -Wextra -Werror` and exports the six print-processor entry
> points. It has not been loaded by a Windows spooler or Authenticode-signed;
> until it is, and a printer uses it, print events report `print_stamped=false`.

# Windows print stamp (print processor)

Overlays an attribution line (`user · machine · date time · job N`) on each
page of a spooled job, then tells the agent over
`\\.\pipe\dataspace-dlp-printstamp` whether the stamp succeeded.

| Path | What |
| --- | --- |
| `dssone_printstamp.h` | Pipe name and ACK JSON shape (mirrored in `internal/agent/printstamp`) |
| `processor.c` | Print processor entry points: open / print document / close |
| `stamp.c` | Draw the mark line onto an EMF page (GDI) |
| `ack.c` | Write one JSON line to the agent pipe |
| `dssone_printstamp.def` | Export list |
| `Makefile` | mingw-w64 cross build |
| `install.ps1` | Copy into the spooler's print-processor directory, `AddPrintProcessor`, point printers at it (`-Uninstall` restores winprint) |

## How a page gets stamped

1. The spooler hands the job to `DssOnePrintDocumentOnPrintProcessor`.
2. For each EMF page it plays the page, then `DssStampPage` draws the line
   on top at the bottom margin (7 pt grey).
3. `DssAckStamp` writes `{"v":1,"ok":true,...}` to the agent pipe: ok only
   when every page was stamped. A RAW job (printer language) cannot be drawn
   on: it is passed through unchanged and reported `ok:false`.

The processor does not know the document's classification: the agent decides
that, after the job is spooled. The line identifies who printed it, where and
when, which is what a leaked page is traced by.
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

## Build

```
make            # x86_64-w64-mingw32-gcc; no WDK, no Windows SDK headers beyond mingw's
```

Signing for production follows the same EV Authenticode path as the agent
MSI. Before shipping: load it on a test VM with a real and a PDF printer,
print EMF and RAW jobs, check pause/resume/cancel, and run the spooler under
Application Verifier.
