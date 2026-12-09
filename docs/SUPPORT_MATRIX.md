# DSS One support matrix (PRD Part M)

Generated from `internal/capabilities` -- edit the table there, then run
`go test ./internal/capabilities -run TestTheGeneratedFilesAreCurrent -update`.
The console's per-channel coverage text reads the same table, so the two cannot disagree.

One cell per capability and operating system:

- **enforce** -- the endpoint carries the policy out: it stops, holds, clears or draws.
- monitor -- seen, classified and recorded, and an incident raised when the policy asks; a Block is
  recorded as "would have blocked" (or, for a file that already exists, moved to the vault after the fact).
- absent -- nothing on that system sees it; a rule never fires there.

The Windows minifilter and the macOS Endpoint Security extension build in CI but are not signed or loaded
(docs/ENFORCEMENT_SHIMS.md). Every Windows and macOS cell below is what user mode -- the agent service and the
per-user session helper -- does without them.

## Browser and AI

| Capability | Windows | macOS | Linux | Notes |
|---|---|---|---|---|
| **Upload or paste in the browser** (`browser_upload`) | **enforce** | **enforce** | **enforce** | The DSS ONE browser extension: block, warn, ask for a reason, approve, or redact. |
| **AI assistant prompts** (`ai_prompt`) | **enforce** | **enforce** | **enforce** | The browser extension, in the assistants it watches; a copy in a desktop AI app goes through the session helper. |
| **AI assistant replies** (`ai_response`) | monitor | monitor | monitor | The reply has already appeared when it is seen: it can be flagged and recorded, never stopped. |
| **Email: webmail and Outlook** (`email`) | **enforce** | **enforce** | **enforce** | Webmail through the extension, desktop Outlook through the add-in. Other mail clients are not seen. |

## Storage and files

| Capability | Windows | macOS | Linux | Notes |
|---|---|---|---|---|
| **Copy to USB storage** (`usb`) | monitor | absent | **enforce** | Linux blocks through fanotify. Windows records; blocking needs the signed minifilter, which is built but not signed or loaded. |
| **Copy to a network share** (`network_share`) | monitor | absent | **enforce** | Linux blocks opens on mounted network shares; Windows records. |
| **Files written in watched folders** (`file`) | monitor | absent | monitor | Scanned after the write; a quarantine verdict moves the file to the vault. |
| **Changes to protected system files** (`fim`) | monitor | absent | monitor | A tripwire: the change is recorded after it happens. |
| **Cloud-sync folders** (`cloud_sync`) | monitor | monitor | monitor | Scanned after the write, before the sync client uploads. Linux has Dropbox only. |
| **Archives** (`archive`) | absent | absent | absent | Nothing reports this channel yet. |
| **git push** (`code_push`) | **enforce** | **enforce** | **enforce** | A system-wide pre-push hook; --no-verify or a repository's own hooks path is not seen. |

## Clipboard

| Capability | Windows | macOS | Linux | Notes |
|---|---|---|---|---|
| **Clipboard copy** (`clipboard`) | **enforce** | **enforce** | **enforce** | The session helper checks each text copy; Block clears the clipboard. A paste in the moment before the answer gets through and is recorded. |

## Print

| Capability | Windows | macOS | Linux | Notes |
|---|---|---|---|---|
| **Print** (`print`) | **enforce** | **enforce** | **enforce** | The print gate holds each job until it is decided: the Windows spooler (pause, then resume or cancel) and CUPS on Linux and macOS (queues hold new jobs while a print policy is active). Runs when a policy names this channel. |
| Hold a job, read it, and cancel it on Block | **enforce** | **enforce** | **enforce** | Content read: PDF, PostScript, XPS and text spool files; a Windows EMF spool file as the text it draws. A job printed with an explicit print-now hold (CUPS) or spooled and printed before the pause lands (Windows) is decided as it prints, and cancelled late. |
| Printer allow and block lists | **enforce** | **enforce** | **enforce** | print.printers, with not{} for an allow list. |
| Per-person print rules | **enforce** | **enforce** | **enforce** | subject.users and directory groups. Departments are absent everywhere: the directory provides none. |
| Pages per job and per day | **enforce** | **enforce** | **enforce** | Pages from the spooler or counted in PDF and PostScript; a job nobody could count does not trip a page rule. The day's count is per device. |
| Approval before a job prints | **enforce** | **enforce** | **enforce** | The job stays held until an approver answers; cancelled on a refusal or after an hour. |
| Watermark on printed pages | absent | **enforce** | **enforce** | CUPS PostScript and plain-text jobs only; PDF jobs are not stamped. Windows needs the print-path plugin, which is not built. Events say print_stamped only when a line was drawn. |
| Print to PDF or XPS: the written file is decided | monitor | monitor | monitor | Virtual queues are detected; the file they write is found in the person's folders and decided as a file created on the device (a quarantine verdict moves it to the vault). macOS Save as PDF in the print dialog is not a queue and is not seen. |

## Screen capture

| Capability | Windows | macOS | Linux | Notes |
|---|---|---|---|---|
| **Screenshots** (`screenshot`) | monitor | monitor | monitor | A saved capture is read with OCR and a Block moves it into the vault; the capture itself is not prevented. Runs when a policy names this channel. |
| Saved screenshot read with OCR; Block moves it to the vault | monitor | monitor | monitor | Windows: Pictures\Screenshots, Videos\Captures and capture-named files. macOS: the screencapture location. Linux: any screenshot tool's save, through fanotify. |
| Screenshot copied to the clipboard: Block clears it | **enforce** | **enforce** | **enforce** | Any image appearing on the clipboard (Print Screen, a snipping tool, a copied picture); its pixels are not read, so only a rule without a data condition matches it. |
| Capture or recording tool started | monitor | monitor | absent |  |
| Apps holding the screen-recording permission | absent | monitor | absent | macOS TCC database; needs Full Disk Access. Windows has no such permission. |
| Screen watermark (person, device, time) | **enforce** | **enforce** | **enforce** | Drawn by the session helper when a policy asks. Linux needs an X display (X11 or XWayland); a Wayland-only session shows nothing. A person able to end their own processes can end it. |
| Stop the capture itself, or hide windows from capture | absent | absent | absent | Needs the kernel shims or OS hooks. SetWindowDisplayAffinity only protects a process's own windows, and the agent shows no protected content of its own. |

## Bluetooth

| Capability | Windows | macOS | Linux | Notes |
|---|---|---|---|---|
| **File sent over Bluetooth** (`bluetooth`) | monitor | monitor | **enforce** | Linux decides each open before it happens and blocks. Windows (Bluetooth File Transfer wizard) and macOS (Bluetooth File Exchange, AirDrop) sample the files the sender holds open every two seconds: recorded and alerted, not stopped; a very quick send can be missed. |

## Messaging apps

| Capability | Windows | macOS | Linux | Notes |
|---|---|---|---|---|
| **File read by a messaging app to send** (`messaging`) | monitor | monitor | **enforce** | WhatsApp, Telegram, Signal, Teams, Slack, Discord, Zoom and others. Linux blocks; Windows and macOS sample open files every two seconds and record. |
| Text typed into a messaging app | absent | absent | absent | A copy is the clipboard channel; typing is not seen. |

## Remote Desktop and file transfer

| Capability | Windows | macOS | Linux | Notes |
|---|---|---|---|---|
| **Remote Desktop** (`rdp`) | monitor | monitor | **enforce** | Linux blocks a local file the RDP client reads for the remote session and clears a blocked paste; Windows and macOS clear a blocked paste but only record redirected-drive reads. |
| Paste into a remote session: Block clears the clipboard first | **enforce** | **enforce** | **enforce** | Text on the clipboard is decided again when focus moves to the RDP client. On Linux and macOS focus is read every three seconds; on Linux it needs an X display. |
| Copy inside a session this machine hosts | **enforce** | absent | absent | Windows knows a Remote Desktop session (SM_REMOTESESSION); a blocked copy is cleared before the client can paste it. |
| Redirected drive: local file read by the RDP client | monitor | monitor | **enforce** |  |
| Copy to \\tsclient on this host | monitor | absent | absent | Explorer or a shell in a Remote Desktop session writing to the client's drive; the content is the local file of the same name when one is held open. |
| **File read by an FTP, SFTP or SCP client** (`file_transfer`) | monitor | monitor | **enforce** | FileZilla, WinSCP, sftp, scp, lftp, Cyberduck and others. rsync is left out (as often a backup as a transfer). |
