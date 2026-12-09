// Package collector defines what the agent observes and how platform-specific
// watchers report it.
//
// Collectors are deliberately dumb. They notice that something happened and say
// so; they do no inspection, no classification, and no policy evaluation. That
// keeps the per-platform code -- the part that cannot be tested off its own
// operating system -- as small and as boring as possible, and it puts every
// interesting decision in one place that runs everywhere.
package collector

import (
	"context"
	"time"
)

// Channel names must match the server's allowlist in internal/server/ingest.
const (
	ChannelFile          = "file"
	ChannelUSB           = "usb"
	ChannelClipboard     = "clipboard"
	ChannelPrint         = "print"
	ChannelNetworkShare  = "network_share"
	ChannelCloudSync     = "cloud_sync"
	ChannelBrowserUpload = "browser_upload"
	// ChannelAIPrompt is text on its way into an AI assistant. Distinct from
	// browser_upload because it is a different question for a policy author and
	// a different line in a report: "somebody uploaded a file to a website" and
	// "somebody pasted the customer table into ChatGPT" are not the same
	// incident, even though both leave through a browser.
	ChannelAIPrompt = "ai_prompt"
	// ChannelAIResponse is an AI assistant's reply arriving back through the
	// browser, the opposite direction from ChannelAIPrompt. By the time this
	// is observed the reply has already rendered on the user's screen -- see
	// OpResponse below and internal/agent/browser.Server.Handle's response
	// branch for what that means for enforcement.
	ChannelAIResponse = "ai_response"
	ChannelArchive    = "archive"
	// ChannelFIM is a change to one of a small, explicitly configured set of
	// security-critical files -- a system binary, a hosts file, a driver.
	// Distinct from ChannelFile, which reports every write on a much broader
	// tree for content inspection: this channel carries no content and no
	// destination, because nothing left the machine. The signal is that the
	// file changed at all, not what it now contains.
	ChannelFIM = "fim"
	// ChannelEmail is a message, or an attachment added to one, on its way
	// out of a webmail page (the browser extension) or Outlook (the add-in,
	// which reports to the server directly). The destination is the
	// recipients' domains, never their addresses.
	ChannelEmail = "email"
	// ChannelCodePush is the outgoing diff of a `git push`, checked by the
	// system-wide pre-push hook (internal/agent/githook). The destination is
	// the remote's host.
	ChannelCodePush = "code_push"

	// ChannelBluetooth is a file opened by a Bluetooth sender (OBEX).
	ChannelBluetooth = "bluetooth"
	// ChannelMessaging is a file opened by a desktop messaging app to upload.
	ChannelMessaging = "messaging"
	// ChannelRDP is data crossing a Remote Desktop session (clipboard or a
	// redirected drive).
	ChannelRDP = "rdp"
	// ChannelFileTransfer is a file an FTP/SFTP/SCP client opens to send.
	ChannelFileTransfer = "file_transfer"
	// ChannelScreenshot is a screen capture a screenshot tool saved.
	ChannelScreenshot = "screenshot"
)

// Operations an observation can describe.
const (
	OpCreate = "create"
	OpModify = "modify"
	OpCopy   = "file_copy"
	OpRename = "rename"
	OpDelete = "delete"
	OpRead   = "read"

	// OpWrite is an open whose intent is to put data *onto* a destination --
	// the write-to-USB direction. The Linux fanotify blocking path
	// (internal/agent/verdict) cannot read an opener's flags, so it classifies
	// every gated open on a removable mount as this: on a stick, the risk is
	// data leaving the machine. A policy that blocks writes to removable media
	// engages there. The risk on a network share runs the other way -- data
	// being pulled -- so those stays OpRead. "write" is already a known
	// operation string end to end (the server stores and the console filters on
	// it); this constant is the shared name, not a new wire value.
	OpWrite   = "write"
	OpCopyOut = "clipboard_copy"
	OpPrint   = "print_job"
	OpMount   = "volume_mount"

	// OpUpload is a file leaving through a web page: a file picker, a drag into
	// a drop zone, a form submission carrying an attachment.
	OpUpload = "upload"
	// OpPrompt is a prompt submitted to an AI assistant -- typed as often as
	// pasted, which is why intercepting paste alone would miss most of it.
	OpPrompt = "prompt"
	// OpPasteOut is text pasted *into* a web page, which is the same
	// exfiltration with no file involved -- a customer list pasted into a
	// webmail compose window never touches the disk.
	OpPasteOut = "paste_out"
	// OpResponse is an AI assistant's reply, captured after it has already
	// rendered -- there is no interception point before the user sees it,
	// unlike OpPrompt and OpPasteOut which both stop a send in flight. A
	// block or quarantine verdict on this operation is recorded as a finding,
	// not enforced, the same detective-only shape the desktop AI client
	// collector's own doc comment already describes for a different reason.
	OpResponse = "response"

	// OpIntegrityChanged is a watched file's content changing since it was
	// last checked -- the baseline hash no longer matches.
	OpIntegrityChanged = "integrity_changed"
	// OpIntegrityDeleted is a watched file no longer being there. Reported
	// once, not on every check that follows, the same way OpIntegrityChanged
	// is reported once per actual change rather than once per interval.
	OpIntegrityDeleted = "integrity_deleted"

	// OpAttach is a file attached to an email being written; OpSend is the
	// message itself being sent (its subject and body).
	OpAttach = "attach"
	OpSend   = "send"
	// OpPush is a `git push`: the commits it would publish, as a diff.
	OpPush = "push"
)

// PrintJob is one print job as the print gate saw it.
type PrintJob struct {
	// Printer is the queue's name.
	Printer string
	// Virtual is a queue that writes a file instead of paper: Microsoft
	// Print to PDF, the XPS writer, CUPS-PDF, a FILE: port.
	Virtual bool
	// Pages is the job's pages times copies; 0 when it could not be told.
	Pages int
	// PagesToday is the person's printed pages today, this job included.
	PagesToday int
}

type Actor struct {
	User    string
	Process string
	SID     string
}

type Object struct {
	// Path is empty for observations with no file behind them, such as a
	// clipboard copy.
	Path string
	Size int64
	// SourceDomains are the hosts the file was downloaded from, as the
	// operating system recorded them (internal/agent/origin). Filled by the
	// decision loop when it evaluates a file on disk.
	SourceDomains []string
	// TrueType is what the file's bytes show it to be (extract.TrueType),
	// and Disguised whether its name claims something else; nil when that
	// could not be decided. Filled by the decision loop from the bytes it
	// reads, never by a collector: a collector's word about a file's type
	// would be the name again.
	TrueType  string
	Disguised *bool
}

type Destination struct {
	// Kind is the vocabulary the risk model scores on: removable, external,
	// personal, printer, share, internal.
	Kind   string
	Volume string
	// Serial identifies one device. Prefer the hardware serial from the USB
	// descriptor: the volume serial is set at format time, so an allow-list built
	// on it is one right-click from being defeated.
	Serial string
	// USBVID and USBPID identify the device model -- "only IronKey devices" --
	// and survive a reformat. policy.DestinationSel has matched on them since it
	// was written; until these fields existed there was nowhere to carry them, so
	// such a policy compiled, signed, distributed and could never fire.
	USBVID string
	USBPID string
	// Encrypted is whether the volume is encrypted (BitLocker To Go,
	// dm-crypt/LUKS, encrypted APFS), as far as the collector could tell; nil
	// when it could not. What destination.encrypted matches on.
	Encrypted *bool
	Domain    string
	Path      string

	// AccountDomain and AccountConsumer are what the browser extension could
	// read about the account signed in to the destination site: its email
	// domain, or that the site only hosts personal accounts at all. Hints
	// from the page, never an address. Account is the decision loop's
	// classification of them against the bundle's corporate domains
	// (policy.ClassifyAccount): personal, corporate, or empty for unknown.
	AccountDomain   string
	AccountConsumer bool
	Account         string

	// Recipients are an email's recipient domains, as the extension or the
	// add-in read them -- never the addresses. The decision loop classifies
	// them against the bundle's corporate domains (policy.ClassifyRecipients)
	// and sets Kind, Domain and Account from the result.
	Recipients []string
}

// Observation is one thing a collector noticed.
type Observation struct {
	Channel     string
	Operation   string
	OccurredAt  time.Time
	Actor       Actor
	Object      Object
	Destination Destination

	// Justification is the business reason a user gave when a policy demanded
	// one before letting the operation through, and Declined says they were
	// asked and refused. Exactly one of them is ever set, and only on a channel
	// that has somewhere to ask.
	Justification string
	Declined      bool

	// Approved says a remote approver granted this exact operation before it
	// was re-evaluated, and ApprovalDenied says one reviewed it and refused.
	// Set by the agent itself from its own record of that decision, never by
	// anything upstream -- unlike Justification and Declined, there is no
	// message carrying either in from outside, because the decision happened
	// on a previous, separate evaluation of the same content, not as a
	// second answer to this one. Exactly one is ever true, and only once a
	// decision exists; neither is set while one is still pending.
	Approved       bool
	ApprovalDenied bool

	// Inline carries content that exists only in memory -- clipboard text, a
	// print job's spooled body. When it is set, the decision loop inspects it
	// directly instead of opening Object.Path.
	Inline []byte

	// MonitorOnly says nothing on this path can stop the operation: it was
	// seen after it happened, or by sampling while it ran (the Windows and
	// macOS app-read samplers, a capture tool starting). The verdict is still
	// computed and recorded, but never as enforced, so a Block reads "would
	// have blocked" on the event rather than claiming a stop that did not
	// happen (Rule 10).
	MonitorOnly bool

	// Print carries what the print gate knows about a job, for the print
	// policy selector (policy.PrintSel): nil off the print channel.
	Print *PrintJob

	// PrintStamped is set on ChannelPrint when a print-path stamp ACK
	// confirmed the MarkPrint line was drawn on the page. False means not
	// stamped (or the plugin is absent). Never set true from a failed ACK.
	PrintStamped bool

	// CorrelationID ties this observation to the others of the same user
	// action (protocol.Event.CorrelationID). A producer that knows several
	// observations are one action -- one print job, one multi-file upload --
	// sets it; when it is empty the decision loop groups by what it can see
	// (decision.Correlator).
	CorrelationID string
	// Source names the agent component that produced the observation, for
	// protocol.Event.SourceComponent: the collector's Name(), or the
	// synchronous channel ("shim", "browser", "ai_proxy"). The agent stamps a
	// collector's name on everything it emits (see Tag), so a collector does
	// not have to remember to.
	Source string
}

// Tag forwards observations from in to out, setting Source to name on every
// one that does not already say where it came from. It returns when ctx ends
// or in is closed, and never blocks shutdown (it sends through Emit).
//
// One goroutine per collector, between the collector and the shared decision
// channel: cheaper and harder to forget than asking every collector -- some
// platform-specific and built only on one OS -- to stamp its own name.
func Tag(ctx context.Context, name string, in <-chan Observation, out chan<- Observation) {
	for {
		select {
		case <-ctx.Done():
			return
		case obs, ok := <-in:
			if !ok {
				return
			}
			if obs.Source == "" {
				obs.Source = name
			}
			if !Emit(ctx, out, obs) {
				return
			}
		}
	}
}

// Collector watches one channel.
//
// Run blocks until ctx is cancelled and must not panic: a collector runs in the
// same process as the decision loop, and taking that down would stop protection
// on the endpoint entirely. Implementations recover internally and report
// through the health counters rather than propagating a panic.
type Collector interface {
	// Name identifies the collector in health reporting and logs.
	Name() string
	// Run emits observations until ctx ends. Sending must respect ctx so a
	// slow consumer cannot wedge shutdown.
	Run(ctx context.Context, out chan<- Observation) error
}

// Emit sends an observation without blocking shutdown.
//
// Every collector uses this rather than a bare channel send. A collector
// blocked forever on a full channel is a collector that never notices ctx is
// done, and the agent then hangs on stop -- which on Windows means the service
// control manager kills it, which looks like a crash in the health counters.
func Emit(ctx context.Context, out chan<- Observation, obs Observation) bool {
	if obs.OccurredAt.IsZero() {
		obs.OccurredAt = time.Now().UTC()
	}
	select {
	case out <- obs:
		return true
	case <-ctx.Done():
		return false
	}
}
