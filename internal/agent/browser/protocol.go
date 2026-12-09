// Package browser is the endpoint's web channel: uploads and pastes into web
// pages, seen from inside the browser rather than from the network.
//
// ADR-0005 chose an extension over TLS interception. That decision shapes this
// package: the extension sees a file the moment the user picks it and the text
// the moment it is pasted, with the page's own origin attached -- which is
// exactly what a policy wants to reason about, and is information no proxy
// downstream of the TLS handshake can recover.
//
// # Three processes, and why
//
//	[extension] --native messaging--> [dssone-browser-host] --local socket--> [dssone-agent]
//
// The host in the middle looks like a pointless relay and is not. The browser
// spawns it, so it runs as the logged-in user; the agent runs as a service. The
// decision has to happen in the agent because everything needed to make it --
// the signed policy bundle, the tenant's exact-match indexes, the spool key --
// lives in the service's data directory, and an ordinary user must not be able
// to read any of it. A host that decided for itself would be a host that had to
// be handed the customer-record index of the bank it is installed in.
//
// # What a hostile local process can do
//
// The agent's endpoint here is reachable by the logged-in user, because the
// browser's child process is the logged-in user. That is not fixable by
// authentication: whatever secret the host holds, the user can read. So the
// protocol is designed to make the reachable surface worth as little as
// possible. It is strictly additive -- a caller can cause an event to be
// recorded and can be told "deny", but there is no message that suppresses an
// event, lowers a verdict, retrieves policy, or reads back anything about the
// tenant. The worst a local attacker achieves is noise in their own tenant's
// console, which they could also achieve by copying files to a USB stick.
package browser

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/dataspace-security/dssone/internal/coaching"
)

// Limits on one message.
const (
	// MaxMessageBytes bounds a single native-messaging frame.
	//
	// Chrome's own ceiling for extension-to-host is larger, but nothing useful
	// needs it: the decision loop truncates its inspection well below this, so
	// a bigger frame buys no extra detection and does buy a way to make the
	// agent allocate. The extension sends a prefix of a large file and says so.
	MaxMessageBytes = 1 << 20

	// MaxContentBytes is how much inspectable content one request may carry.
	// Kept under MaxMessageBytes so that the JSON envelope, a long URL, and
	// base64's 4/3 expansion all still fit.
	MaxContentBytes = 512 << 10
)

// Kinds of request the extension sends.
const (
	// KindUpload is a file on its way out through a page: a file picker, a drag
	// into a drop zone, a form with an attachment.
	KindUpload = "upload"

	// KindPaste is text pasted into a page. The same exfiltration with no file
	// anywhere -- a customer list pasted into a webmail compose window never
	// touches the disk, so no file collector will ever see it.
	KindPaste = "paste"

	// KindPrompt is text on its way into an AI assistant.
	//
	// Separate from KindPaste because most of it is typed, not pasted: somebody
	// describing a customer's account in their own words is the case that
	// matters and the case a paste handler never sees.
	KindPrompt = "prompt"

	// KindHello is the extension announcing itself. It is what makes "the
	// extension was disabled" a detectable event rather than silence; ADR-0005
	// is explicit that detection, not prevention, is the goal there.
	KindHello = "hello"

	// KindResponse is an AI assistant's reply, sent back through for
	// inspection after it has already rendered on the user's screen.
	//
	// Every other kind here stops something in flight: a paste, an upload, a
	// prompt, all cancelled synchronously before the data leaves. A response
	// has no equivalent moment -- the extension sees it only once the page has
	// already shown it to the user, so there is nothing left to hold or
	// rewrite. Handle's response branch reflects that: Allow is always true
	// for this kind, and Reason carries a finding (ReasonFlagged, ReasonWarn)
	// for the extension to surface as a notice, not a decision to enforce.
	// See docs/features/03-ai-native-dlp.md for why this is scoped as
	// detective rather than preventive.
	KindResponse = "response"

	// KindException is the person who was just stopped asking for an
	// exception to the policy that stopped them: one click on the prompt,
	// a reason, and how long they need it for. It carries no content. It
	// quotes the ExceptionToken from the response that offered it, which is
	// how the agent knows which policy and which destination it is about
	// without believing the extension's word for either. See exceptions.go.
	KindException = "exception"

	// KindFalsePositive is the person who was just stopped or warned saying
	// the policy got it wrong: one click, an optional comment. It carries no
	// content; it quotes the ReportToken from the answer that offered it,
	// which is how the agent knows which event it is about. See fpreport.go.
	KindFalsePositive = "false_positive"
	// KindExceptionCode is a person typing an offline one-time exception
	// code into the block panel. KindNotices is the extension asking, on a
	// page load, whether there is anything to tell the person about their
	// exception requests. Neither carries content. See exception_codes.go.
	KindExceptionCode = "exception_code"
	KindNotices       = "notices"

	// KindMailAttach is a file attached to a message in a webmail page, and
	// KindMailSend is the message itself being sent: its subject and body as
	// Content. Both carry RecipientDomains and are the email channel -- but
	// only from a page on a webmail host (WebmailHosts). From anywhere else
	// they are read as the upload and paste they would otherwise be, so a
	// page cannot move its own traffic off the browser_upload channel by
	// naming a different kind. See mail.go.
	KindMailAttach = "mail_attach"
	KindMailSend   = "mail_send"

	// KindCodePush is the outgoing diff of a `git push`, sent by the
	// pre-push hook (dssone-browser-host git-pre-push) rather than by the
	// extension. RemoteURL is where it is going. See codepush.go.
	KindCodePush = "code_push"

	// KindMissed is the extension reporting checks it allowed while it could
	// not reach the agent (DLP-4): it queues a minimal record of each and
	// sends them once the agent answers again. Carries Missed, no content.
	// See missed.go.
	KindMissed = "missed"
)

// Request is one question from the extension.
type Request struct {
	// ID correlates the response. The extension picks it; the agent echoes it
	// and never interprets it.
	ID uint64 `json:"id"`

	Kind string `json:"kind"`

	// PageURL is the tab the user is looking at. TargetURL is where the data is
	// actually going, which is frequently a different origin -- an upload widget
	// on a corporate page that posts to a third-party storage bucket is the
	// case that matters, and treating the tab's origin as the destination would
	// get it exactly backwards.
	PageURL   string `json:"page_url,omitempty"`
	TargetURL string `json:"target_url,omitempty"`

	FileName string `json:"file_name,omitempty"`
	FileSize int64  `json:"file_size,omitempty"`

	// Content is base64 of the bytes to inspect, truncated to MaxContentBytes.
	// Base64 rather than a string field because an upload is frequently not
	// text, and JSON string escaping of arbitrary bytes is a decoder bug
	// waiting to happen.
	Content string `json:"content,omitempty"`
	// Truncated says Content is a prefix. It rides through to the event so that
	// "no match" and "no match in the part we saw" stay distinguishable.
	Truncated bool `json:"truncated,omitempty"`

	Browser          string `json:"browser,omitempty"`
	ExtensionVersion string `json:"extension_version,omitempty"`

	// Justification is the business reason the user typed when a policy asked
	// for one. Its presence is what turns a refused request into a permitted
	// one, on the same ID as the request that was refused.
	//
	// The agent does not believe the extension about *who* typed it or whether
	// they were really asked -- it cannot, on the user's own machine. What the
	// record is worth is the same as a signed paper form: it establishes that
	// someone claimed a reason at a moment, which is what an investigation and
	// an auditor both need.
	Justification string `json:"justification,omitempty"`
	// Declined says the user was asked for a reason and refused to give one.
	Declined bool `json:"declined,omitempty"`

	// AccountDomain is the email domain of the account signed in to the
	// page, when the page shows one (see web/extension/account.js); never
	// the address. AccountConsumer says the site itself only hosts personal
	// accounts (outlook.live.com, onedrive.live.com). Both are hints the
	// page gave the extension: the agent classifies them against the
	// tenant's corporate domains, and an absent or malformed hint is an
	// unknown account, which no account condition matches.
	AccountDomain   string `json:"account_domain,omitempty"`
	AccountConsumer bool   `json:"account_consumer,omitempty"`

	// ExceptionToken, Reason and Duration make up a KindException request:
	// the token from the response that offered it, why the person needs
	// the exception, and for how long (ExceptionDurations).
	ExceptionToken string `json:"exception_token,omitempty"`
	Reason         string `json:"reason,omitempty"`
	Duration       string `json:"duration,omitempty"`

	// ReportToken and Comment make up a KindFalsePositive request: the
	// token from the answer that offered it, and the person's optional
	// comment (at most MaxReportCommentChars).
	ReportToken string `json:"report_token,omitempty"`
	Comment     string `json:"comment,omitempty"`
	// ExceptionCode is what the person typed into "Enter an exception code"
	// (KindExceptionCode).
	ExceptionCode string `json:"exception_code,omitempty"`

	// RecipientDomains are the domains a webmail message is addressed to
	// (KindMailAttach, KindMailSend): domains only, which the extension cuts
	// the addresses down to before sending, and which the agent normalises
	// again on arrival (policy.NormaliseRecipientDomains).
	RecipientDomains []string `json:"recipient_domains,omitempty"`
	// RemoteURL is the git remote a KindCodePush is going to, as `git push`
	// named it to the hook: https, ssh or scp-style.
	RemoteURL string `json:"remote_url,omitempty"`

	// Missed are the checks a KindMissed request reports, oldest first.
	Missed []MissedCheck `json:"missed,omitempty"`
}

// MissedCheck is the extension's minimal record of one check it allowed
// because the agent was unreachable: what kind it was, the page's host (not
// its URL), and when, in unix milliseconds. Deliberately nothing else -- no
// content, no file name -- because it waits in the browser's storage.
type MissedCheck struct {
	Kind string `json:"kind"`
	Host string `json:"host,omitempty"`
	At   int64  `json:"at,omitempty"`
}

// Response is the agent's answer.
type Response struct {
	ID    uint64 `json:"id"`
	Allow bool   `json:"allow"`

	// Reason is a stable machine-readable code for the extension's logging.
	Reason string `json:"reason,omitempty"`
	// Message is shown to the user when a policy asked for it. Empty means show
	// nothing: a block that silently fails is better than one that explains a
	// rule the user was not meant to know.
	Message string `json:"message,omitempty"`

	// AssistantHosts is the authoritative list of AI assistants, sent on the
	// hello so the extension can watch a newly sanctioned one without waiting
	// for a store review. Empty on every other response.
	AssistantHosts []string `json:"assistant_hosts,omitempty"`

	// RedactedContent is base64 of the text to use in place of what the
	// extension sent, present only when Reason is ReasonRedacted. Base64 for
	// the same reason Request.Content is: this rides through the same JSON
	// envelope as everything else here, and a decoder bug in a raw string
	// field is a worse failure mode than a few wasted bytes.
	RedactedContent string `json:"redacted_content,omitempty"`

	// SanitizedContent is base64 of the disarmed file to use in place of
	// what the extension sent, present only when Reason is ReasonSanitized.
	SanitizedContent string `json:"sanitized_content,omitempty"`

	// Reasons are the business reasons the policy author listed, present only
	// when Reason is ReasonJustify and the policy named some. The extension
	// offers them as choices beside a free-text box and sends the chosen one
	// back as Request.Justification, so the agent and the record need nothing
	// new: an extension that ignores this field still asks for free text.
	Reasons []string `json:"reasons,omitempty"`
	// What the person is told about the policy that decided, on a block,
	// warn, justify, redact or approval prompt: its name, the kinds of data
	// it was about in plain words, and the administrator's "do this
	// instead" line. Empty when no policy decided, or the kill switch is
	// thrown.
	PolicyName string   `json:"policy_name,omitempty"`
	DataTypes  []string `json:"data_types,omitempty"`
	Instead    string   `json:"instead,omitempty"`
	// ApprovedToolURL and ApprovedToolName are the AI assistant the
	// organisation sanctions, for an AI prompt the policy stopped or
	// redacted: "Use <name> instead".
	ApprovedToolURL  string `json:"approved_tool_url,omitempty"`
	ApprovedToolName string `json:"approved_tool_name,omitempty"`
	// Translations are the policy's message in other languages, keyed by
	// language tag, as the administrator wrote them; the extension shows the
	// one for the browser's language in place of Message. PolicyLink is the
	// organisation's data-handling policy, already checked to be https.
	Translations map[string]string `json:"translations,omitempty"`
	PolicyLink   string            `json:"policy_link,omitempty"`
	// ExceptionToken, when set, means the prompt may offer "Ask for an
	// exception": a KindException request quoting it files one. Opaque,
	// single-use, and good for ExceptionOfferTTL.
	ExceptionToken string `json:"exception_token,omitempty"`
	// ReportToken, when set, means the message may offer "Report as false
	// positive": a KindFalsePositive request quoting it reports the event
	// this answer recorded. Opaque, single-use, good for ReportOfferTTL.
	ReportToken string `json:"report_token,omitempty"`
	// Coaching is the short notes the message links to ("why this
	// matters, and what to do instead"), in English and Hindi, already in
	// the tenant's own wording where it has one. Empty when the tenant
	// switched coaching off. See internal/coaching.
	Coaching []coaching.Note `json:"coaching,omitempty"`
	// NoticeURL is the tenant's published "What DSS ONE records on this
	// device" page, which the message links to. Empty when none is
	// published; already checked to be https (decision.noticeURL).
	NoticeURL string `json:"notice_url,omitempty"`
	// ProductName and BrandColor are the workspace's own branding (PRD 15)
	// for the prompt; empty means the prompt's own wording and colour.
	// Already checked to be plain text and #rrggbb (decision.branding).
	ProductName string `json:"product_name,omitempty"`
	BrandColor  string `json:"brand_color,omitempty"`

	// Notices answers KindNotices: what to tell the person about their
	// exception requests, each once.
	Notices []ExceptionNotice `json:"notices,omitempty"`
}

// Reason codes.
const (
	ReasonAllowed     = "allowed"
	ReasonPolicyDeny  = "policy_deny"
	ReasonSuppressed  = "suppressed"   // the tenant's kill switch is thrown
	ReasonUnavailable = "unavailable"  // the agent could not decide
	ReasonTooLarge    = "too_large"    // the request exceeded a limit
	ReasonMalformed   = "malformed"    // the request did not parse
	ReasonAcknowledge = "acknowledged" // a hello

	// ReasonWarn permits the operation and asks the extension to show the
	// policy author's message. The user is told; nothing waits for them.
	ReasonWarn = "warn"
	// ReasonJustify refuses for now and asks for a business reason. The
	// extension prompts, sends the answer back on the same request id, and the
	// agent then permits and records what was written.
	ReasonJustify = "justify"
	// ReasonJustified is the answer to that second message.
	ReasonJustified = "justified"
	// ReasonDeclined is what comes back when the user was asked for a reason and
	// chose not to give one. The operation does not proceed, and the record says
	// they were asked -- which is the point of the control.
	ReasonDeclined = "declined"

	// ReasonRedacted permits the operation with different content than the
	// extension sent: RedactedContent replaces it before the extension puts
	// anything where it was going. Allow is always true alongside it -- an
	// operation the endpoint has already made safe is not one to also refuse.
	ReasonRedacted = "redacted"

	// ReasonSanitized is ReasonRedacted's counterpart for a whole-file
	// rewrite: SanitizedContent replaces what the extension sent, with its
	// embedded macros stripped, before the extension puts anything where it
	// was going. Allow is always true alongside it, for the same reason.
	ReasonSanitized = "sanitized"

	// ReasonApprovalPending refuses for now: a remote approver has not yet
	// decided this exact content, and, unlike ReasonJustify, nothing on this
	// connection will ever carry their answer back -- the extension's only
	// path to a different outcome is trying again later.
	ReasonApprovalPending = "approval_pending"
	// ReasonApproved permits the operation: a remote approver granted this
	// exact content on an earlier attempt.
	ReasonApproved = "approved"
	// ReasonApprovalDenied refuses the operation: a remote approver reviewed
	// this exact content on an earlier attempt and declined it.
	ReasonApprovalDenied = "approval_denied"

	// ReasonFlagged answers a KindResponse request whose content matched a
	// policy severe enough to Block or Quarantine an ordinary channel. Allow
	// is still true alongside it -- unlike ReasonPolicyDeny, which refuses an
	// operation still in flight, there is nothing left here to refuse. The
	// event is recorded and, if the policy asked for one, an incident is
	// opened; this code only tells the extension there is something to show
	// the user, not that anything was stopped.
	ReasonFlagged = "flagged"

	// ReasonExceptionRequested answers a KindException request that was
	// queued for the control plane; Message says what happens next.
	ReasonExceptionRequested = "exception_requested"
	// ReasonExceptionUnavailable answers one that could not be: the offer
	// expired or was already used, or the queue is full. Message says which.
	ReasonExceptionUnavailable = "exception_unavailable"

	// ReasonReported answers a KindFalsePositive request that was queued for
	// the control plane; ReasonReportUnavailable one that could not be (the
	// offer expired or was used, or the queue is full). Message says which.
	ReasonReported          = "reported"
	ReasonReportUnavailable = "report_unavailable"
	// ReasonExceptionGranted answers a KindExceptionCode request whose code
	// was accepted; Message says for which policy and until when.
	// ReasonExceptionCodeRefused answers one that was not; Message says why.
	ReasonExceptionGranted     = "exception_granted"
	ReasonExceptionCodeRefused = "exception_code_refused"
	// ReasonNotices answers a KindNotices request.
	ReasonNotices = "notices"
)

var (
	ErrTooLarge = errors.New("browser: message exceeds the size limit")
	ErrClosed   = errors.New("browser: stream closed")
)

// There is deliberately no ErrUnsupported. Every platform this agent builds for
// has a browser channel -- a named pipe on Windows, a Unix socket everywhere
// else -- so "no channel on this platform" is not a state Listen can be in. A
// sentinel for it existed here and the agent branched on it; nothing returned
// it, so the branch could not fire, and a channel that genuinely failed to open
// took the path meant for a real error. Which is correct: a channel that should
// have opened and did not is a failure, and saying "not supported here" about
// it would hide one.

// ReadMessage reads one native-messaging frame.
//
// Chrome's framing: a four-byte length in the host's native byte order,
// followed by that many bytes of UTF-8 JSON. Native order is Chrome's choice,
// not ours; both platforms this ships on are little-endian, and a big-endian
// port would have to revisit this line deliberately rather than inherit a
// silent misparse.
func ReadMessage(r io.Reader, v any) error {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		if errors.Is(err, io.EOF) {
			return ErrClosed
		}
		return fmt.Errorf("browser: read length: %w", err)
	}

	n := binary.LittleEndian.Uint32(header[:])
	// Checked before allocating. A frame claiming four gigabytes must cost us
	// nothing but the four bytes already read.
	if n == 0 || n > MaxMessageBytes {
		return fmt.Errorf("%w: %d bytes", ErrTooLarge, n)
	}

	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return fmt.Errorf("browser: read body: %w", err)
	}
	if err := json.Unmarshal(body, v); err != nil {
		return fmt.Errorf("browser: parse message: %w", err)
	}
	return nil
}

// WriteMessage writes one native-messaging frame.
func WriteMessage(w io.Writer, v any) error {
	body, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("browser: encode message: %w", err)
	}
	if len(body) > MaxMessageBytes {
		return fmt.Errorf("%w: %d bytes", ErrTooLarge, len(body))
	}

	var header [4]byte
	binary.LittleEndian.PutUint32(header[:], uint32(len(body)))

	// One write, not two. A reader on the other end that sees a length and then
	// waits on a body that is still buffered here is a deadlock at worst and a
	// latency spike at best, and the shim taught us to write the frame whole.
	frame := make([]byte, 0, len(header)+len(body))
	frame = append(frame, header[:]...)
	frame = append(frame, body...)

	if _, err := w.Write(frame); err != nil {
		return fmt.Errorf("browser: write message: %w", err)
	}
	return nil
}
