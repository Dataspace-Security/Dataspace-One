> **NOT FUNCTIONAL -- SOURCE WRITTEN, BUILT UNSIGNED IN CI (shims.yml), NEVER SIGNED, NEVER LOADED.**
> Only `dsvr_frame.c` has been compiled (with gcc, on Linux, by `deploy/shims/shims_test.go`). Everything else here has been read, not built.

# dssonefilter.sys -- filesystem minifilter

Design, review checklist and lifetime: `../README.md`. Build and sign:
`../BUILD.md`, `../SIGNING_CHECKLIST.md`.

| File | Contents |
| --- | --- |
| `dssone_minifilter.h` | Globals, contexts, the `DS_ASK` question, prototypes |
| `driver.c` | `DriverEntry`, `FLT_REGISTRATION`, port connect/disconnect/message, unload |
| `instance.c` | `DsInstanceSetup`: MUP and removable disk volumes only; storage bus type and serial |
| `operations.c` | `DsPreCreate`/`DsPostCreate`, `DsPreWrite`, `DsPreSetInformation` |
| `request.c` | SID and image of the requestor, UTF-16 -> UTF-8, `DsAskStrings` (the one `FltSendMessage`), WFP bridge |
| `dsvr_frame.c/.h` | Pure C99 DSVR codec, shared with `test/frame_harness.c` |
| `dssone_port.h` | `\DssOneVerdictPort`, one connection, DSMF stats message |
| `dssonefilter.inf` | Primitive-driver INF, demand start, **placeholder altitude** |
| `dssonefilter.vcxproj` | WDK 10 project; `/p:DssOneEnableWfp=true` adds `../wfp` |
| `test/frame_harness.c` | Host-compiled test of the codec (not part of the driver) |

## What it asks about

| Operation | Condition | Wire `operation` | `size` |
| --- | --- | --- | --- |
| `IRP_MJ_CREATE` | write data / append / generic write, or a supersede/overwrite disposition; user-mode requestor; not a directory, volume, paging-file or rename-target open | `write` | 0 |
| `IRP_MJ_WRITE` | non-paging, user-mode, on a handle with no stream-handle context from us (opened before the instance attached or the agent connected, or opened with `MAXIMUM_ALLOWED`) | `write` | 0 |
| `IRP_MJ_SET_INFORMATION` | `FileRenameInformation` / `FileRenameInformationEx`, not a directory | `rename` | end of file |

Channel and destination kind come from the instance: `usb`/`removable` or
`network_share`/`share`. The agent's own I/O, kernel-mode
requestors and paging I/O are never asked about.

## Before the first build

Expect to fix things the first time this meets a compiler. Specifically:

- Open `dssonefilter.vcxproj` in Visual Studio 2022 with the WDK installed and
  let it upgrade property names it does not recognise.
- Compare `dssonefilter.inf` with the current Windows-driver-samples
  minifilter INF (DIRID 13, `Parameters\Instances`, `LegacyUninstall`) and
  run `infverif /w`.
- Confirm the Content Screener class GUID in the INF against the docs.
- Replace the altitude with one Microsoft allocates.
- Build Debug, fix every `/W4 /WX` and Code Analysis finding, then run SDV.
