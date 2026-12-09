// Package capabilities is the support matrix (PRD Part M, Rule 10): what the
// endpoint can enforce, only monitor, or not see at all, per capability and
// per operating system, as the code in internal/agent is built today.
//
// It is the one place that says so. docs/SUPPORT_MATRIX.md and the console's
// per-channel levels (web/console/src/lib/supportMatrix.generated.ts, read by
// lib/enforcement.ts) are generated from it, and TestTheGeneratedFilesAreCurrent
// fails when either is out of date:
//
//	go test ./internal/capabilities -run TestTheGeneratedFilesAreCurrent -update
//
// A cell changes here when the code behind it changes, in the same commit.
package capabilities

// Level is what one system can do for one capability.
type Level string

const (
	// Enforce: the endpoint carries the policy out -- stops, holds, clears
	// or draws -- not only records it.
	Enforce Level = "enforce"
	// Monitor: seen, classified and recorded, and an incident raised when
	// the policy asks; a Block is recorded as "would have blocked" (or, for
	// a file that already exists, the file is moved to the vault after the
	// fact, as the note says).
	Monitor Level = "monitor"
	// Absent: nothing on that system sees it; a rule never fires there.
	Absent Level = "absent"
)

// Row is one capability.
type Row struct {
	Area string
	// Channel is the policy channel this row summarises, for a channel's
	// own row (Summary true); the console reads those.
	Channel string
	Summary bool
	Name    string
	Windows Level
	MacOS   Level
	Linux   Level
	// Asks: the endpoint can show the person a warning or ask for a reason
	// on this channel (the console's "asks"). Only on summary rows.
	Asks bool
	Note string
}

// Matrix is the support matrix, in the order the document shows it.
var Matrix = []Row{
	// --- Browser, email, AI ------------------------------------------------
	{Area: "Browser and AI", Channel: "browser_upload", Summary: true, Name: "Upload or paste in the browser",
		Windows: Enforce, MacOS: Enforce, Linux: Enforce, Asks: true,
		Note: "The DSS ONE browser extension: block, warn, ask for a reason, approve, or redact."},
	{Area: "Browser and AI", Channel: "ai_prompt", Summary: true, Name: "AI assistant prompts",
		Windows: Enforce, MacOS: Enforce, Linux: Enforce, Asks: true,
		Note: "The browser extension, in the assistants it watches; a copy in a desktop AI app goes through the session helper."},
	{Area: "Browser and AI", Channel: "ai_response", Summary: true, Name: "AI assistant replies",
		Windows: Monitor, MacOS: Monitor, Linux: Monitor, Asks: true,
		Note: "The reply has already appeared when it is seen: it can be flagged and recorded, never stopped."},
	{Area: "Browser and AI", Channel: "email", Summary: true, Name: "Email: webmail and Outlook",
		Windows: Enforce, MacOS: Enforce, Linux: Enforce, Asks: true,
		Note: "Webmail through the extension, desktop Outlook through the add-in. Other mail clients are not seen."},

	// --- Storage and files -------------------------------------------------
	{Area: "Storage and files", Channel: "usb", Summary: true, Name: "Copy to USB storage",
		Windows: Monitor, MacOS: Absent, Linux: Enforce,
		Note: "Linux blocks through fanotify. Windows records; blocking needs the signed minifilter, which is built but not signed or loaded."},
	{Area: "Storage and files", Channel: "network_share", Summary: true, Name: "Copy to a network share",
		Windows: Monitor, MacOS: Absent, Linux: Enforce,
		Note: "Linux blocks opens on mounted network shares; Windows records."},
	{Area: "Storage and files", Channel: "file", Summary: true, Name: "Files written in watched folders",
		Windows: Monitor, MacOS: Absent, Linux: Monitor,
		Note: "Scanned after the write; a quarantine verdict moves the file to the vault."},
	{Area: "Storage and files", Channel: "fim", Summary: true, Name: "Changes to protected system files",
		Windows: Monitor, MacOS: Absent, Linux: Monitor, Note: "A tripwire: the change is recorded after it happens."},
	{Area: "Storage and files", Channel: "cloud_sync", Summary: true, Name: "Cloud-sync folders",
		Windows: Monitor, MacOS: Monitor, Linux: Monitor,
		Note: "Scanned after the write, before the sync client uploads. Linux has Dropbox only."},
	{Area: "Storage and files", Channel: "archive", Summary: true, Name: "Archives",
		Windows: Absent, MacOS: Absent, Linux: Absent, Note: "Nothing reports this channel yet."},
	{Area: "Storage and files", Channel: "code_push", Summary: true, Name: "git push",
		Windows: Enforce, MacOS: Enforce, Linux: Enforce, Asks: true,
		Note: "A system-wide pre-push hook; --no-verify or a repository's own hooks path is not seen."},

	// --- Clipboard ---------------------------------------------------------
	{Area: "Clipboard", Channel: "clipboard", Summary: true, Name: "Clipboard copy",
		Windows: Enforce, MacOS: Enforce, Linux: Enforce,
		Note: "The session helper checks each text copy; Block clears the clipboard. A paste in the moment before the answer gets through and is recorded."},

	// --- Print (PRD 2.4) ---------------------------------------------------
	{Area: "Print", Channel: "print", Summary: true, Name: "Print",
		Windows: Enforce, MacOS: Enforce, Linux: Enforce,
		Note: "The print gate holds each job until it is decided: the Windows spooler (pause, then resume or cancel) and CUPS on Linux and macOS (queues hold new jobs while a print policy is active). Runs when a policy names this channel."},
	{Area: "Print", Name: "Hold a job, read it, and cancel it on Block",
		Windows: Enforce, MacOS: Enforce, Linux: Enforce,
		Note: "Content read: PDF, PostScript, XPS and text spool files; a Windows EMF spool file as the text it draws. A job printed with an explicit print-now hold (CUPS) or spooled and printed before the pause lands (Windows) is decided as it prints, and cancelled late."},
	{Area: "Print", Name: "Printer allow and block lists",
		Windows: Enforce, MacOS: Enforce, Linux: Enforce, Note: "print.printers, with not{} for an allow list."},
	{Area: "Print", Name: "Per-person print rules",
		Windows: Enforce, MacOS: Enforce, Linux: Enforce,
		Note: "subject.users and directory groups. Departments are absent everywhere: the directory provides none."},
	{Area: "Print", Name: "Pages per job and per day",
		Windows: Enforce, MacOS: Enforce, Linux: Enforce,
		Note: "Pages from the spooler or counted in PDF and PostScript; a job nobody could count does not trip a page rule. The day's count is per device."},
	{Area: "Print", Name: "Approval before a job prints",
		Windows: Enforce, MacOS: Enforce, Linux: Enforce,
		Note: "The job stays held until an approver answers; cancelled on a refusal or after an hour."},
	{Area: "Print", Name: "Watermark on printed pages",
		Windows: Absent, MacOS: Enforce, Linux: Enforce,
		Note: "CUPS PostScript and plain-text jobs only; PDF jobs are not stamped. Windows needs the print-path plugin, which is not built. Events say print_stamped only when a line was drawn."},
	{Area: "Print", Name: "Print to PDF or XPS: the written file is decided",
		Windows: Monitor, MacOS: Monitor, Linux: Monitor,
		Note: "Virtual queues are detected; the file they write is found in the person's folders and decided as a file created on the device (a quarantine verdict moves it to the vault). macOS Save as PDF in the print dialog is not a queue and is not seen."},

	// --- Screen capture (PRD 37) -------------------------------------------
	{Area: "Screen capture", Channel: "screenshot", Summary: true, Name: "Screenshots",
		Windows: Monitor, MacOS: Monitor, Linux: Monitor,
		Note: "A saved capture is read with OCR and a Block moves it into the vault; the capture itself is not prevented. Runs when a policy names this channel."},
	{Area: "Screen capture", Name: "Saved screenshot read with OCR; Block moves it to the vault",
		Windows: Monitor, MacOS: Monitor, Linux: Monitor,
		Note: "Windows: Pictures\\Screenshots, Videos\\Captures and capture-named files. macOS: the screencapture location. Linux: any screenshot tool's save, through fanotify."},
	{Area: "Screen capture", Name: "Screenshot copied to the clipboard: Block clears it",
		Windows: Enforce, MacOS: Enforce, Linux: Enforce,
		Note: "Any image appearing on the clipboard (Print Screen, a snipping tool, a copied picture); its pixels are not read, so only a rule without a data condition matches it."},
	{Area: "Screen capture", Name: "Capture or recording tool started",
		Windows: Monitor, MacOS: Monitor, Linux: Absent},
	{Area: "Screen capture", Name: "Apps holding the screen-recording permission",
		Windows: Absent, MacOS: Monitor, Linux: Absent,
		Note: "macOS TCC database; needs Full Disk Access. Windows has no such permission."},
	{Area: "Screen capture", Name: "Screen watermark (person, device, time)",
		Windows: Enforce, MacOS: Enforce, Linux: Enforce,
		Note: "Drawn by the session helper when a policy asks. Linux needs an X display (X11 or XWayland); a Wayland-only session shows nothing. A person able to end their own processes can end it."},
	{Area: "Screen capture", Name: "Stop the capture itself, or hide windows from capture",
		Windows: Absent, MacOS: Absent, Linux: Absent,
		Note: "Needs the kernel shims or OS hooks. SetWindowDisplayAffinity only protects a process's own windows, and the agent shows no protected content of its own."},

	// --- Bluetooth (PRD 2.9) -----------------------------------------------
	{Area: "Bluetooth", Channel: "bluetooth", Summary: true, Name: "File sent over Bluetooth",
		Windows: Monitor, MacOS: Monitor, Linux: Enforce,
		Note: "Linux decides each open before it happens and blocks. Windows (Bluetooth File Transfer wizard) and macOS (Bluetooth File Exchange, AirDrop) sample the files the sender holds open every two seconds: recorded and alerted, not stopped; a very quick send can be missed."},

	// --- Messaging apps (PRD 37) -------------------------------------------
	{Area: "Messaging apps", Channel: "messaging", Summary: true, Name: "File read by a messaging app to send",
		Windows: Monitor, MacOS: Monitor, Linux: Enforce,
		Note: "WhatsApp, Telegram, Signal, Teams, Slack, Discord, Zoom and others. Linux blocks; Windows and macOS sample open files every two seconds and record."},
	{Area: "Messaging apps", Name: "Text typed into a messaging app",
		Windows: Absent, MacOS: Absent, Linux: Absent, Note: "A copy is the clipboard channel; typing is not seen."},

	// --- Remote Desktop and file transfer (PRD 2.3, 2.9) -------------------
	{Area: "Remote Desktop and file transfer", Channel: "rdp", Summary: true, Name: "Remote Desktop",
		Windows: Monitor, MacOS: Monitor, Linux: Enforce,
		Note: "Linux blocks a local file the RDP client reads for the remote session and clears a blocked paste; Windows and macOS clear a blocked paste but only record redirected-drive reads."},
	{Area: "Remote Desktop and file transfer", Name: "Paste into a remote session: Block clears the clipboard first",
		Windows: Enforce, MacOS: Enforce, Linux: Enforce,
		Note: "Text on the clipboard is decided again when focus moves to the RDP client. On Linux and macOS focus is read every three seconds; on Linux it needs an X display."},
	{Area: "Remote Desktop and file transfer", Name: "Copy inside a session this machine hosts",
		Windows: Enforce, MacOS: Absent, Linux: Absent,
		Note: "Windows knows a Remote Desktop session (SM_REMOTESESSION); a blocked copy is cleared before the client can paste it."},
	{Area: "Remote Desktop and file transfer", Name: "Redirected drive: local file read by the RDP client",
		Windows: Monitor, MacOS: Monitor, Linux: Enforce},
	{Area: "Remote Desktop and file transfer", Name: "Copy to \\\\tsclient on this host",
		Windows: Monitor, MacOS: Absent, Linux: Absent,
		Note: "Explorer or a shell in a Remote Desktop session writing to the client's drive; the content is the local file of the same name when one is held open."},
	{Area: "Remote Desktop and file transfer", Channel: "file_transfer", Summary: true, Name: "File read by an FTP, SFTP or SCP client",
		Windows: Monitor, MacOS: Monitor, Linux: Enforce,
		Note: "FileZilla, WinSCP, sftp, scp, lftp, Cyberduck and others. rsync is left out (as often a backup as a transfer)."},
}
