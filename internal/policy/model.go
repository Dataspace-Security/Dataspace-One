// Package policy holds the policy model and its evaluator.
//
// Like detection, this package is compiled into both the agent and the server so
// that the console's policy simulator produces exactly the verdict the endpoint
// will produce. A simulator that disagrees with the endpoint is worse than no
// simulator; see docs/POLICY_MODEL.md §3.
package policy

import (
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/coaching"
	"github.com/dataspace-security/dssone/internal/detection"
	"github.com/dataspace-security/dssone/internal/edm"
	"github.com/dataspace-security/dssone/internal/fingerprint"
)

// Verdict is what the agent does with an intercepted operation.
type Verdict string

const (
	Allow      Verdict = "allow"
	Log        Verdict = "log"
	Warn       Verdict = "warn"
	Justify    Verdict = "justify"
	Approve    Verdict = "approve"
	Block      Verdict = "block"
	Quarantine Verdict = "quarantine"
	Encrypt    Verdict = "encrypt"
	// Pending is the timeout state: the inline budget expired before a verdict
	// could be produced, so the operation is held pending a decision from the
	// real-time policy. Only valid in enforce mode; in monitor mode the verdict
	// falls back to Log.
	Pending Verdict = "pending"
)

// Channel is the data-movement path an operation took.
type Channel string

const (
	USB           Channel = "usb"
	Print         Channel = "print"
	Clipboard     Channel = "clipboard"
	BrowserUpload Channel = "browser_upload"
	Email         Channel = "email"
	CloudSync     Channel = "cloud_sync"
	NetworkShare  Channel = "network_share"
	Archive       Channel = "archive"
	Screenshot    Channel = "screenshot"
	AIPrompt      Channel = "ai_prompt"
	// AIResponse is an AI assistant's reply flowing back to the user, the
	// opposite direction from AIPrompt. Distinct for the same reason
	// AIPrompt is distinct from BrowserUpload: "block a prompt containing a
	// secret" and "flag a response that surfaces another user's confidential
	// document" are different incidents for an analyst and different rows an
	// admin turns on independently, even though both ride the same browser
	// channel. By the time this fires the reply is already rendered on the
	// user's screen -- see Action's own doc comments on RedactContent and
	// SanitizeAttachment for why neither can act on this channel,
	// internal/server/api/policies.go's validate() for why Justify is
	// refused here too (its answer has nowhere to come back to, and the
	// event would be lost rather than merely unenforced), and
	// docs/features/03-ai-native-dlp.md for the detective-only scope this
	// implies for every verdict here, not only those three.
	AIResponse Channel = "ai_response"
	// FIM is a change to a security-critical file the agent tripwires. Carries
	// no destination -- nothing left the machine -- so a policy matching this
	// channel is asking about file integrity, not data movement.
	FIM Channel = "fim"
	// File is a write the agent's file watcher saw in a watched tree, inspected
	// for content. It reports no destination beyond "internal": the question a
	// policy on it asks is "is there sensitive data at rest where it should
	// not be", not "where is it going". Distinct from FIM, which is a change to
	// one tripwired system file with no content.
	File Channel = "file"
	// CodePush is source code leaving through `git push`: the outgoing diff,
	// checked by the system-wide pre-push hook the agent installs. The
	// destination is the remote's host. See internal/agent/githook.
	CodePush Channel = "code_push"
	// Bluetooth is a file sent to a nearby device over Bluetooth (OBEX):
	// obexd, bluetooth-sendto, blueman opening the file to send it.
	Bluetooth Channel = "bluetooth"
	// Messaging is a file a desktop messaging app (Slack, Teams, Discord,
	// Signal, Telegram, WhatsApp, Zoom...) opens to upload. The destination
	// is the app's service, by name.
	Messaging Channel = "messaging"
	// RDP is data crossing a Remote Desktop session: text copied into or out
	// of it through the session's clipboard, a local file read by the RDP
	// client for a redirected drive, or a copy to \\tsclient on the host.
	// The destination is the remote session.
	RDP Channel = "rdp"
	// FileTransfer is a file a file-transfer client (FileZilla, WinSCP,
	// sftp, scp, Cyberduck...) opens to send to a server.
	FileTransfer Channel = "file_transfer"
)

// Names reports whether an enabled policy in b names channel c explicitly.
// The agent starts a channel's sensor only then: a policy with no channel
// list applies to that channel's events, but does not by itself make the
// agent watch for them.
//
// The channel is looked for through all and any, not only at the top: the
// API stores one clause per node, so a real rule reads
// all: [{channel: [print]}, {data: ...}], and a check of the top node alone
// never started a sensor for any rule written through it. A channel under a
// not is not named: "not print" is a rule about everything else.
func (b *Bundle) Names(c Channel) bool {
	if b == nil {
		return false
	}
	var walk func(m Condition) bool
	walk = func(m Condition) bool {
		for _, ch := range m.Channel {
			if ch == c {
				return true
			}
		}
		for _, sub := range m.All {
			if walk(sub) {
				return true
			}
		}
		for _, sub := range m.Any {
			if walk(sub) {
				return true
			}
		}
		return false
	}
	for _, p := range b.Policies {
		if p.Enabled && walk(p.Match) {
			return true
		}
	}
	return false
}

// NamesFile reports whether an enabled policy in b has a file condition
// anywhere in its match. The agent reads the first bytes of a file it would
// otherwise skip unread (a program, a video) only then.
func (b *Bundle) NamesFile() bool {
	if b == nil {
		return false
	}
	var walk func(c Condition) bool
	walk = func(c Condition) bool {
		if c.File != nil {
			return true
		}
		for _, sub := range c.All {
			if walk(sub) {
				return true
			}
		}
		for _, sub := range c.Any {
			if walk(sub) {
				return true
			}
		}
		return c.Not != nil && walk(*c.Not)
	}
	for _, p := range b.Policies {
		if p.Enabled && walk(p.Match) {
			return true
		}
	}
	return false
}

// EvidenceMode controls how much of a match leaves the endpoint. Tenant-gated,
// and surfaced in the console rather than hidden in a config file, because it is
// the first thing a privacy reviewer asks about.
type EvidenceMode string

const (
	EvidenceNone     EvidenceMode = "none"
	EvidenceRedacted EvidenceMode = "redacted"
	EvidenceFull     EvidenceMode = "full"
	// EvidenceHash keeps what matched and how often, tied to the SHA-256 of
	// the content that was inspected, and no part of any value -- not even
	// a mask (PRD 38). It answers "which exact file, and what was in it" for
	// a workspace that may not keep any fragment of an employee's data.
	//
	// The hash is of the whole inspected content, not of each matched
	// value: an unkeyed hash of a twelve-digit identifier is undone by
	// trying every twelve-digit number, so a per-value hash would be the
	// identifier under another name.
	EvidenceHash EvidenceMode = "hash"
)

// Policy is one rule. Policies are immutable once published: editing writes a
// new version, and incidents reference the exact version that produced them.
type Policy struct {
	ID       string `json:"id"`
	Version  int    `json:"version"`
	Name     string `json:"name"`
	Enabled  bool   `json:"enabled"`
	Severity string `json:"severity"`
	Order    int    `json:"order"` // lower evaluates first; ties broken by ID

	Match      Condition   `json:"match"`
	Action     Action      `json:"action"`
	Exceptions []Exception `json:"exceptions,omitempty"`

	// Stage is how far this policy has got from trial to enforcement:
	// StageSimulate or StageNotify, or empty for enforcing. The server has
	// already applied it to Action when compiling (see ApplyStage), so an
	// agent that predates stages behaves safely: it sees a log or warn
	// verdict and nothing else. IntendedVerdict is the policy's own verdict,
	// kept so a reader can say what an event "would have" done.
	Stage           Stage   `json:"stage,omitempty"`
	IntendedVerdict Verdict `json:"intended_verdict,omitempty"`

	// --- Scheduled activation (PRD 3.1); see context.go ActiveAt ---
	//
	// The policy applies from ActiveFrom (inclusive) until ActiveUntil
	// (exclusive), on the endpoint's own decision clock, offline too. Nil is
	// unbounded on that side. omitempty keeps every unscheduled policy
	// byte-identical to before these existed.
	ActiveFrom  *time.Time `json:"active_from,omitempty"`
	ActiveUntil *time.Time `json:"active_until,omitempty"`
}

// Action is what happens when Match is satisfied.
type Action struct {
	Verdict         Verdict      `json:"verdict"`
	NotifyUser      bool         `json:"notify_user"`
	Message         string       `json:"message"`
	CreateIncident  bool         `json:"create_incident"`
	CaptureEvidence EvidenceMode `json:"capture_evidence"`

	// RedactContent asks the endpoint to mask the matched spans and let the
	// masked content through, instead of only applying Verdict to the
	// operation wholesale.
	//
	// It composes with Verdict rather than replacing it: a Block paired with
	// this stops nothing that redaction alone cannot make safe and lets the
	// rest of the text or file through masked, which is what turns a control
	// people route around into one they use. Independent of CaptureEvidence,
	// which is about what an *incident* retains for an analyst, not about
	// what leaves the endpoint for its original destination.
	//
	// Only the ai_prompt and browser_upload channels have the synchronous
	// machinery to act on it, because acting on it means answering a request
	// with different content than was sent, and those are the only channels
	// internal/agent/browser.Server.Handle serves (ai_prompt for a typed
	// prompt, browser_upload for a paste -- see redactSafeChannels in
	// internal/server/api/policies.go for why a paste lands on that channel
	// rather than its own). Refused at publish time on any other channel
	// (conditionIsChannelSafe, same check approve and sanitize_attachment
	// already use) rather than left to evaluate and silently do nothing --
	// the same position Message and NotifyUser are already in outside a
	// synchronous consumer, not a new one.
	RedactContent bool `json:"redact_content"`

	// SanitizeAttachment asks the endpoint to strip embedded macros from an
	// OOXML file (internal/cdr.Sanitize) and let the disarmed copy through,
	// instead of only applying Verdict to the upload wholesale. Composes with
	// Verdict the same way RedactContent does: a Block paired with this stops
	// nothing that disarming alone cannot make safe.
	//
	// Only the browser_upload channel can currently act on it, and for the
	// same reason RedactContent needs a synchronous channel: rewriting what
	// leaves the endpoint needs a synchronous caller to hand the rewritten
	// bytes back to. A file already on disk (USB, email, cloud_sync) has
	// nowhere synchronous to send a disarmed copy back to -- see
	// docs/features/04-policy-enforcement.md's CDR entry. ai_prompt is
	// excluded even though it shares the same synchronous machinery: the
	// browser extension only classifies a file picker or drop zone as
	// browser_upload, never as ai_prompt, so a macro-bearing document never
	// actually arrives on that channel. Refused at publish time on any other
	// channel, the same check RedactContent's own doc comment describes.
	SanitizeAttachment bool `json:"sanitize_attachment"`

	// FailClosed asks a user-mode enforcer to DENY, rather than allow, when
	// the 2 s decision budget expires while this policy could have applied
	// (ADR-0004 control 2). It is never a default: the zero value keeps the
	// fail-open stance every other path has.
	//
	// It only has meaning on a blocking Verdict (Verdict.Blocks); the API
	// refuses it on any other verdict at publish time. The endpoint honours it
	// only on budget expiry while enforcement is applied -- not on a decider
	// error, a panic, overload, the 5 s hard watchdog, monitor mode or the
	// kill switch, all of which still allow.
	FailClosed bool `json:"fail_closed,omitempty"`

	// Watermark asks the endpoint to mark what the person produces with who
	// they are: on the print channel, a line naming the person, the device
	// and the time on every page where the endpoint can draw it (a CUPS
	// PostScript or plain-text job; the event's print_stamped says whether it
	// did); on the screenshot channel, the same line shown across the screen
	// by the session helper for as long as the policy applies. It does not
	// change the verdict: a log policy can watermark. Refused at publish time
	// on any other channel, where nothing would draw it.
	Watermark bool `json:"watermark,omitempty"`

	// Reasons are the business reasons a Justify prompt offers the user to
	// choose from, in the order the author listed them. The user may still
	// write their own, and the one they pick (with anything they add) is what
	// arrives as the event's justification, so the record reads the same with
	// or without a list. Empty keeps the free-text prompt every earlier
	// bundle carried; omitempty keeps those bundles byte-identical. The API
	// refuses it on any verdict but Justify, where nothing would ask.
	Reasons []string `json:"reasons,omitempty"`
	// --- What the person who is stopped is told ---

	// Instead is one line the administrator writes for the person who was
	// stopped: what to do instead ("Use the approved file share"). Shown
	// beside the reason on a block, warn or justify prompt in the browser.
	// Plain text, never interpreted.
	Instead string `json:"instead,omitempty"`
	// ApprovedAITool is the https URL of the AI assistant the organisation
	// has sanctioned. When a rule on ai_prompt stops or redacts a prompt, the
	// prompt offers "Use <tool> instead" linking here. Optional.
	ApprovedAITool string `json:"approved_ai_tool,omitempty"`
	// Translations are the Message in other languages, keyed by a language
	// tag ("hi", "ta", "pt-BR"), entered by the administrator -- never
	// machine-translated. The prompt shows the one matching the language the
	// person's browser uses and falls back to Message. Empty keeps every
	// earlier bundle byte-identical (gap GA24).
	Translations map[string]string `json:"translations,omitempty"`
	// PolicyLink is the https URL of the organisation's own data-handling
	// policy, which the prompt links to. Optional (gap GA24).
	PolicyLink string `json:"policy_link,omitempty"`
}

// Exception suppresses a policy for a subset of subjects or devices. Exceptions
// are time-bounded on purpose: a permanent exception is a policy change, and it
// should go through the same review.
type Exception struct {
	Subject Subject    `json:"subject"`
	Device  DeviceSel  `json:"device,omitempty"`
	Expires *time.Time `json:"expires,omitempty"`
	Ticket  string     `json:"ticket,omitempty"`
	Reason  string     `json:"reason,omitempty"`
}

func (e Exception) active(at time.Time) bool {
	return e.Expires == nil || at.Before(*e.Expires)
}

// --- Conditions -----------------------------------------------------------

// Condition is a node in a policy's condition tree. Exactly one field is set.
type Condition struct {
	All []Condition `json:"all,omitempty"`
	Any []Condition `json:"any,omitempty"`
	Not *Condition  `json:"not,omitempty"`

	Channel     []Channel       `json:"channel,omitempty"`
	Data        *DataCondition  `json:"data,omitempty"`
	Subject     *Subject        `json:"subject,omitempty"`
	Device      *DeviceSel      `json:"device,omitempty"`
	Destination *DestinationSel `json:"destination,omitempty"`
	Application *ApplicationSel `json:"application,omitempty"`

	// Operation matches literal values from collector.Op* (create, modify,
	// file_copy, rename, delete, read, clipboard_copy, print_job, ...) --
	// what distinguishes a write from a read on the same channel. Before
	// this field existed, a USB or file policy could only be allow-or-deny
	// for the whole channel: a "read-only" rule (let a contractor's own
	// reference files still work, block anything copied off the drive) had
	// no selector to write against, even though the endpoint has always
	// reported which one happened -- see docs/features/02-data-channels.md's
	// "Granular device-control modes" entry.
	Operation []string `json:"operation,omitempty"`

	// Before matches an operation that happened strictly before this
	// instant, read from Input.At: the decision time on the endpoint, the
	// event's own time in the simulator's replay. It is how a rule with an
	// end date stops by itself, at that moment, on every device, without
	// waiting for a publish (DeviceRule.ExpiresAt is the one writer today).
	//
	// An agent built before this field existed decodes the node as an empty
	// condition, which matches nothing: a rule carrying it then never applies
	// there, the same as if it had already expired. That is the safe side
	// for an Allow -- it exempts nothing -- and is why the field is a match
	// node rather than a bundle-level setting such an agent would ignore.
	Before *time.Time `json:"before,omitempty"`

	// --- Context conditions (PRD 3.2); see context.go ---
	//
	// Each is a leaf like the selectors above: one per node. An agent built
	// before these existed decodes such a node as an empty condition, which
	// matches nothing (see THREAT_MODEL.md, policy context conditions).
	Time       *TimeSel       `json:"time,omitempty"`
	Network    *NetworkSel    `json:"network,omitempty"`
	Location   *LocationSel   `json:"location,omitempty"`
	Risk       *RiskSel       `json:"risk,omitempty"`
	Compliance *ComplianceSel `json:"compliance,omitempty"`
	Owner      *OwnerSel      `json:"owner,omitempty"`
	// File matches what a file really is, read from its content on the
	// endpoint rather than from its name (PRD 37). See FileSel.
	File *FileSel `json:"file,omitempty"`

	// Print matches a print job: which printer, whether the queue writes a
	// file (print to PDF or XPS), and how many pages. See PrintSel.
	Print *PrintSel `json:"print,omitempty"`
}

// PrintSel matches a print job as the endpoint's print gate saw it (PRD
// 2.4). Every field given must hold. A job off the print channel matches
// nothing, and a page count the endpoint could not establish (a spool
// format it does not count) matches neither min_pages nor
// min_pages_today: "more than 50 pages" is not claimed for a job nobody
// counted. An agent built before this field existed decodes the node as an
// empty condition, which matches nothing (see Condition.Before).
//
// Allow and block lists are written with it: "block every printer but
// these" is a block whose match is not{print: {printers: [...]}}, and "only
// Finance may print to the cheque printer" is a block on that printer with
// not{subject: ...}.
type PrintSel struct {
	// Printers are queue names, compared case-insensitively; "*" matches
	// any run of characters ("Finance-*", "*PDF*").
	Printers []string `json:"printers,omitempty"`
	// Virtual true matches a queue that writes a file instead of paper
	// (Microsoft Print to PDF, the XPS writer, CUPS-PDF, a FILE: port);
	// false matches a real printer.
	Virtual *bool `json:"virtual,omitempty"`
	// MinPages matches a job of at least this many pages (pages times
	// copies).
	MinPages int `json:"min_pages,omitempty"`
	// MinPagesToday matches when the person's pages printed today on this
	// device, this job included, reach this many: a daily quota.
	MinPagesToday int `json:"min_pages_today,omitempty"`
}

func (p *PrintSel) empty() bool {
	return p == nil || (len(p.Printers) == 0 && p.Virtual == nil && p.MinPages == 0 && p.MinPagesToday == 0)
}

func (p *PrintSel) matches(in Input) bool {
	if p.empty() || in.Channel != Print || in.Print.Printer == "" {
		return false
	}
	if len(p.Printers) > 0 {
		hit := false
		for _, pat := range p.Printers {
			if globFold(pat, in.Print.Printer) {
				hit = true
				break
			}
		}
		if !hit {
			return false
		}
	}
	if p.Virtual != nil && *p.Virtual != in.Print.Virtual {
		return false
	}
	if p.MinPages > 0 && (in.Print.Pages <= 0 || in.Print.Pages < p.MinPages) {
		return false
	}
	if p.MinPagesToday > 0 && (in.Print.PagesToday <= 0 || in.Print.PagesToday < p.MinPagesToday) {
		return false
	}
	return true
}

// globFold matches s against pattern case-insensitively, where "*" is any
// run of characters and everything else is literal.
func globFold(pattern, s string) bool {
	p, t := strings.ToLower(pattern), strings.ToLower(s)
	parts := strings.Split(p, "*")
	if len(parts) == 1 {
		return p == t
	}
	if !strings.HasPrefix(t, parts[0]) {
		return false
	}
	t = t[len(parts[0]):]
	for _, mid := range parts[1 : len(parts)-1] {
		i := strings.Index(t, mid)
		if i < 0 {
			return false
		}
		t = t[i+len(mid):]
	}
	return strings.HasSuffix(t, parts[len(parts)-1])
}

// FileSel matches the type the endpoint detected from a file's bytes
// (internal/extract.TrueType), and whether the file's name claims a
// different type -- a spreadsheet renamed to holiday.jpg.
//
// Both fields must hold when both are given. A file whose type the endpoint
// could not establish (unread, or bytes no known format starts with) matches
// neither a true_type list nor disguised: true or false, the same stance
// ApplicationSel.Signed takes on an unverified claim. An agent built before
// this field existed decodes the node as an empty condition, which matches
// nothing (see Condition.Before for why that is the usual way a new
// selector arrives).
type FileSel struct {
	// TrueTypes is a list of extract.TrueTypes values ("xlsx", "pdf",
	// "exe", ...). The file's detected type must be one of them.
	TrueTypes []string `json:"true_type,omitempty"`
	// Disguised, when set, matches only a file whose extension names a
	// different type from its content (true), or only one whose extension
	// agrees or makes no claim (false).
	Disguised *bool `json:"disguised,omitempty"`
}

// DataCondition matches on what the detection engine found.
type DataCondition struct {
	Detector      string  `json:"detector,omitempty"`
	Label         string  `json:"label,omitempty"`
	MinCount      int     `json:"min_count,omitempty"`
	MinConfidence float64 `json:"min_confidence,omitempty"`

	// Dataset names one of the tenant's indexed record sets (exact data
	// matching). Where Detector asks "does this look like an Aadhaar number",
	// Dataset asks "is this one of ours" -- a certainty rather than a
	// probability, and the only way to match the fields no pattern describes:
	// customer names, internal account numbers, policy numbers.
	Dataset string `json:"dataset,omitempty"`
	// MinRecords is how many of the tenant's records must appear. Default 1.
	MinRecords int `json:"min_records,omitempty"`
	// MinFields is how many indexed values must sit together on one line before
	// that line counts as a record. Default 2; see edm.DefaultMinFields for why
	// one is not enough.
	MinFields int `json:"min_fields,omitempty"`

	// Fingerprint names one of the tenant's own document fingerprints
	// (internal/fingerprint), the document-shaped counterpart to Dataset's
	// record-shaped exact match. Where Dataset asks "is this one of our
	// customer records", Fingerprint asks "is this one of our own
	// known-sensitive documents, or an excerpt of one". A match always
	// raises the label to Restricted regardless of whether any policy names
	// it (internal/agent/decision's own matchFingerprints) -- this selector
	// adds composability on top of that unconditional raise, the same way
	// Dataset composes with EDM's own unconditional raise: a tenant can
	// write "block only if this specific memo leaves via ai_prompt" instead
	// of only ever getting the blanket raise.
	Fingerprint string `json:"fingerprint,omitempty"`
	// MinSimilarity is the containment fraction (Matched/Total) the scan
	// must clear. Default internal/fingerprint.DefaultMinSimilarity.
	MinSimilarity float64 `json:"min_similarity,omitempty"`

	// SourceDomains matches where a file came from, read on the endpoint
	// from the mark the browser left on the download: Windows'
	// Zone.Identifier stream (HostUrl, ReferrerUrl) and macOS'
	// com.apple.metadata:kMDItemWhereFroms. Same pattern syntax as
	// destination.domains ("*.example.com"). A file with no recorded origin
	// -- every file on Linux, which has no such mark -- never matches.
	SourceDomains []string `json:"source_domains,omitempty"`
}

type Subject struct {
	Users       []string `json:"users,omitempty"`
	Groups      []string `json:"groups,omitempty"`
	Departments []string `json:"departments,omitempty"`
}

type DeviceSel struct {
	IDs  []string `json:"ids,omitempty"`
	Tags []string `json:"tags,omitempty"`
	OS   []string `json:"os,omitempty"`
	// Groups names device groups by id. Like destination groups, it is a
	// server-side reference: the bundle compiler and the simulator expand it
	// into the group's current members' IDs (ExpandDeviceGroups), so the
	// endpoint evaluates the ordinary ids selector. A reference that was
	// never expanded matches nothing (fail open).
	Groups []string `json:"groups,omitempty"`
}

type DestinationSel struct {
	// Kinds is the vocabulary in DestinationKinds. The comment here used to say
	// "removable, printer, domain, share", which named a kind that does not
	// exist and omitted three that do.
	//
	// Kinds and Domains do not widen each other. A selector that names no
	// host patterns matches on its kind alone, the way "block removable
	// media" does. A selector that names host patterns matches those hosts;
	// a kind tag beside them *narrow*s the match to hosts of that kind
	// rather than widening it to every destination of that kind -- which is
	// what a named group, expanded into domains plus its kind tag, must mean.
	// A "GenAI services" group is its hosts, not "every external site".
	// See DestinationSel.matches for the rule.
	Kinds   []string `json:"kinds,omitempty"`
	Domains []string `json:"domains,omitempty"` // supports "*.example.com"
	// Groups names the tenant's destination groups by slug. The group is a
	// maintained list an administrator edits in one place and many policies
	// reference, and it is expanded into Kinds and Domains when the bundle is
	// compiled (ExpandDestinationGroups), so the endpoint runs the ordinary
	// domain and kind matchers and knows nothing about groups. A policy stored
	// with a group reference stays correct when the list changes: the next
	// publish recompiles it. A stored document that names no existing group
	// expands to nothing, the same fail-open stance a deleted dataset takes.
	Groups  []string `json:"groups,omitempty"`
	USBVIDs []string `json:"usb_vids,omitempty"`
	USBPIDs []string `json:"usb_pids,omitempty"`
	Serials []string `json:"serials,omitempty"`

	// Account narrows the destination to the kind of account signed in to
	// the site: AccountPersonal or AccountCorporate, decided against the
	// tenant's corporate domains (Bundle.CorporateDomains). Unlike the
	// fields above it qualifies rather than adds: alongside domains it means
	// "this site, and signed in with this kind of account". An account the
	// endpoint cannot identify is unknown and matches neither.
	Account string `json:"account,omitempty"`

	// Encrypted narrows the destination to a volume the endpoint found to be
	// encrypted (true) or found not to be (false): BitLocker To Go on
	// Windows, dm-crypt/LUKS on Linux, an encrypted APFS volume on macOS.
	// Like Account it qualifies the other fields rather than adding to them.
	// A volume whose encryption the endpoint could not establish is unknown
	// and matches neither value, so "allow writes only to encrypted drives"
	// is written as not{encrypted: true}: unknown is then refused, not let
	// through. See devicecontrol.go.
	Encrypted *bool `json:"encrypted,omitempty"`
}

// DestinationGroupSpec is one destination group's compiled content: the host
// patterns and kind tag it carries, and whose account its destinations are.
//
// Kind is one of DestinationKinds, or "" when the group matches on its host
// patterns only; expansion inlines it beside the selector's own kinds.
//
// AccountKind keys the group, not the event. The endpoint does not report
// which account a browser is signed in with -- personal Gmail and corporate
// Workspace both arrive as a hostname, and the browser extension cannot tell
// which without inspecting the session, which it does not do. So a group says
// "these destinations are personal ones" (account_kind "personal") and a
// policy that wants personal webmail names that group; the kind is the
// group's own metadata, shown in the console and carried in the bundle, not
// a per-event comparison. "mixed" says the group does not key on the account.
type DestinationGroupSpec struct {
	Slug        string   `json:"slug"`
	Domains     []string `json:"domains,omitempty"`
	Kind        string   `json:"kind,omitempty"`
	AccountKind string   `json:"account_kind"`
}

// DestinationKinds is the closed vocabulary a destination's Kind is drawn from.
// The risk model weights every one of them (server/risk/score.go); a kind
// outside this set scores zero and matches no selector.
var DestinationKinds = []string{
	"removable", "external", "personal", "printer", "share", "internal",
}

// KindCarriesHost reports whether a destination of this kind is identified by a
// hostname, as opposed to by a device, a queue or a path.
//
// "external" is a sanctioned cloud service and "personal" is somebody's own
// mailbox or drive. The rest are not network peers: "share" is an SMB path,
// "removable" is a stick, "printer" is a queue, "internal" is another folder.
//
// It exists because two readers need the same answer and were about to each
// guess at it -- the SIEM feed, deciding whether a value belongs in CEF's dhost,
// and the simulator, deciding whether a stored destination detail is a domain or
// a serial. Both were, until this, working from a single untyped text column,
// and a serial can look like a hostname.
//
// An unknown kind is not host-bearing. A vocabulary added later must not start
// silently populating a network field.
func KindCarriesHost(kind string) bool {
	return kind == "external" || kind == "personal"
}

type ApplicationSel struct {
	Processes  []string `json:"processes,omitempty"`
	Publishers []string `json:"publishers,omitempty"`
	Signed     *bool    `json:"signed,omitempty"`
	// Agent, when true, matches only a process the bundle lists as an MCP
	// server. When false, it matches only a process that is not on that list.
	// The tool-call arguments are not read.
	Agent *bool `json:"agent,omitempty"`
}

// Bundle is the compiled, signed policy set distributed to a device group.
type Bundle struct {
	TenantID      string    `json:"tenant_id"`
	DeviceGroupID string    `json:"device_group_id"`
	Version       int64     `json:"version"` // monotonic; agents reject rollbacks
	CompiledAt    time.Time `json:"compiled_at"`
	Policies      []Policy  `json:"policies"`
	// DefaultVerdict applies when no policy matches.
	DefaultVerdict Verdict `json:"default_verdict"`
	// FailOpen controls shim behaviour when user mode does not answer in time.
	// Default true, deliberately; see docs/adr/0004-agent-safety.md.
	FailOpen bool `json:"fail_open"`
	// AITranscript allows the agent to attach the prompt or response text
	// it inspected. Off unless the workspace has asked for it.
	AITranscript bool `json:"ai_transcript,omitempty"`
	// MCPProcesses are process file names the workspace listed. The agent
	// uses them for an application.agent condition. Tool-call arguments
	// are not in the bundle.
	MCPProcesses []string `json:"mcp_processes,omitempty"`

	// Datasets are the exact-match indexes the policies reference. Carried in
	// the bundle rather than fetched separately so that a device holding a
	// signed bundle holds everything needed to evaluate it -- an index that
	// arrives on its own timeline would mean a policy that silently matches
	// nothing until it turns up.
	//
	// Only datasets some policy names are included; compilation prunes the
	// rest, because the bundle is capped at 5 MB and an unused index is the
	// most expensive thing in it.
	Datasets []edm.Index `json:"datasets,omitempty"`

	// Fingerprints are the tenant's document fingerprints -- internal/fingerprint's
	// own Bloom filter over a reference document's shingles, not a customer
	// record. Unlike Datasets, v1 has no policy condition that names one, so
	// compilation does not prune this list: it always carries every
	// fingerprint the tenant has configured. A match raises a file's label
	// unconditionally, the same way EDM's own match does -- see
	// internal/agent/decision/fingerprints.go.
	Fingerprints []fingerprint.Index `json:"fingerprints,omitempty"`

	// Content is the vendor-signed detector content pack, carried verbatim as
	// its signed token rather than as parsed data.
	//
	// Verbatim on purpose. The control plane has already verified it, and could
	// simply hand over the contents -- but then the endpoint's detector set
	// would be whatever the control plane said it was. Carrying the signature
	// lets the agent check the vendor's key itself, so a control plane that has
	// been taken over can withhold a content update but cannot forge one, and
	// in particular cannot ship a pack that quietly stops a fleet looking for
	// Aadhaar numbers.
	//
	// Empty means the built-in detector set, which is a complete and working
	// detector set; content packs add to it rather than constituting it.
	Content string `json:"content,omitempty"`

	// CustomDetectors are the tenant's own detectors -- keyword lists and
	// patterns its administrators defined (ids prefixed "custom_"). Signed
	// with the bundle, like the policies that name them, rather than by the
	// vendor: they are the tenant's data. They can only add detection --
	// detection.Extend refuses to redefine a built-in, and with no validator
	// a tenant detector cannot claim more than structural confidence -- so a
	// control plane cannot use them to blind the fleet.
	CustomDetectors []detection.PatternSpec `json:"custom_detectors,omitempty"`

	// DisabledDetectors are the built-in detectors the tenant switched off
	// (Data types in the console), by id. The endpoint leaves them out of
	// its detector set (detection.Registry.Without), so they neither match
	// nor corroborate; a custom detector's id here is ignored.
	//
	// Tenant-authored and signed with the bundle like the policies, not by
	// the vendor. That is a weaker guarantee than the content pack's, and on
	// purpose a visible one: each id is an entry in the bundle manifest (so
	// a publish lists it as a change and a reviewer sees it), the switch is
	// admin-only, step-up gated while a policy that is on uses the
	// detector, and audited. A blinded detector is the thing the content
	// pack's own signature exists to prevent being done silently; this list
	// can only do it loudly. omitempty so a bundle with nothing switched off
	// is byte-identical to one cut before this field existed.
	DisabledDetectors []string `json:"disabled_detectors,omitempty"`

	// Labels are the tenant's own custom classification levels, beyond the
	// four built-in ones detection.Label ships with -- the hierarchy that
	// struct's own doc comment has always promised a tenant could define
	// without code changes. Carried the same unconditional way Fingerprints
	// is: no policy condition selects a label by name the way Datasets'
	// own compilation prunes against, so a bundle simply carries all of a
	// tenant's configured labels.
	//
	// Scope: the operator-applied label floor only
	// (detection.ParseLabelNameIn/LabelFloorIn) -- not automatic
	// content-based classification, which still only ever produces a
	// built-in label. See docs/features/01-detection-classification.md.
	Labels []detection.Label `json:"labels,omitempty"`

	// VendorLabels maps sensitivity labels another product stamps into a
	// file (Microsoft Purview's label ids) to built-in labels: a file
	// carrying a mapped label is raised to it, like a label floor (R8).
	// From the tenant's label_vendor_map; omitempty so a tenant with none
	// gets a byte-identical bundle.
	VendorLabels []detection.VendorLabel `json:"vendor_labels,omitempty"`

	// DiscoveryExclusions are directory names and path prefixes the data-at-rest
	// scan does not enter. Empty means only the agent's built-in skips apply.
	// A pattern that would skip a whole disk is refused before it is stored.
	DiscoveryExclusions []string `json:"discovery_exclusions,omitempty"`

	// DestinationGroups are the tenant's named destination groups referenced
	// from its policies, keyed by slug, and the compiled form of each: the
	// host patterns and kinds the group carries today. They travel in the
	// bundle for the same reason Datasets and Labels do -- a device holding a
	// verified bundle holds everything its rules need -- and ExpandDestination
	// Groups substitutes them into the policies at compile time, so the
	// endpoint evaluates the ordinary destination selector and a rule that
	// names a group stays correct when the group is maintained: the next
	// publish carries the new list. A policy that names a group absent from
	// this map expands to nothing from that group, the same fail-open stance
	// a deleted dataset takes; the group's own hash in the manifest is what a
	// reviewer reads to see the group changed.
	//
	// omitempty so a bundle compiled before groups existed is byte-identical
	// to the one it replaced and every signature in the fleet keeps verifying.
	DestinationGroups map[string]DestinationGroupSpec `json:"destination_groups,omitempty"`

	// Features is the device's effective feature set, per product -- the
	// commercial entitlements the group this bundle was compiled for has
	// resolved to on. Keyed product string ("dlp", "patcher") -> feature
	// string -> on. Carried inside the bundle for the same reason Datasets
	// and Labels are: a device holding a verified bundle holds its
	// entitlements too, so there is no second distribution channel and no
	// second signature -- this map marshals into the exact byte slice
	// SignedBundle.Signature already covers (see bundle.go Verify).
	//
	// omitempty so an un-upgraded compile path and the existing fixtures and
	// signatures are unaffected: a bundle that carries no feature map is
	// byte-identical to one cut before this field existed. The policy
	// package imports no billing package -- this is plain map data, and
	// internal/server/bundle does the billing resolution that fills it.
	Features map[string]map[string]bool `json:"features,omitempty"`

	// Overrides are time-boxed tightenings of individual policies (watchlist
	// and stricter-on-repeat); see override.go. omitempty for the same
	// byte-identity reason as Features.
	Overrides []Override `json:"overrides,omitempty"`
	// CorporateDomains are the tenant's own email domains (company.com),
	// what destination.account compares a site's signed-in account against.
	// A tenant setting rather than a policy, carried in the bundle so the
	// endpoint decides without asking anyone.
	CorporateDomains []string `json:"corporate_domains,omitempty"`

	// IdentityDomains maps a Windows NetBIOS domain to the verified email
	// domain whose people sign in under it (CORP -> corp.example), so a
	// subject naming jdoe@corp.example matches CORP\jdoe and nothing else
	// that merely shares the login (IdentityMatches). Only domains the
	// workspace verified and an administrator mapped (store.IdentityDomains).
	// omitempty so a bundle with no mapping is byte-identical to one cut
	// before this field existed. An older agent ignores it and keeps the
	// matching it shipped with.
	IdentityDomains IdentityDomains `json:"identity_domains,omitempty"`

	// Grants are the exceptions approved for this one device, which the agent
	// lays over the verified bundle it evaluates (grant.go). Never part of the
	// signed bundle: a bundle is compiled for a whole group and may only
	// carry what applies to all of it, while a grant names one device and
	// reaches it in its own signed document. json:"-" so that no bundle, from
	// any server, can carry one.
	Grants []Grant `json:"-"`
	// Coaching is the tenant's coaching-note settings: whether a block or
	// warn message links to a short note at all, and the tenant's own
	// wording for any note (internal/coaching). Nil means the defaults --
	// coaching on, the shipped wording -- so a tenant that never touched it
	// gets a bundle byte-identical to before this existed.
	Coaching *CoachingSettings `json:"coaching,omitempty"`
	// NoticeURL is the tenant's published employee notice, "What DSS ONE
	// records on this device" (<console origin>/notice/<workspace slug>),
	// which a block or warn message links to. Empty until an administrator
	// publishes the notice, so a tenant that never did gets a bundle
	// byte-identical to before this existed. The agent passes on only an
	// https URL (or http to the local machine, for development).
	NoticeURL string `json:"notice_url,omitempty"`
	// MonitoringExclusions is what the workspace told its agents not to
	// watch at all -- folders, sites, weekly windows (PRD 38; see
	// MonitoringScope). Today's, whatever the policy content: a publish or
	// a restore must not wind back a privacy promise. Nil (omitted) when
	// the workspace excludes nothing, so such a bundle is byte-identical to
	// one cut before this field existed.
	MonitoringExclusions *MonitoringScope `json:"monitoring_exclusions,omitempty"`

	// --- Context and classification (PRD 3.2, 1.4); see context.go and
	// classify.go. All omitempty, so a workspace that configures none of them
	// gets a bundle byte-identical to before they existed. ---

	// BusinessHours is the workspace's working week, read on each device in
	// its own time zone by a time.business_hours condition.
	BusinessHours *BusinessHours `json:"business_hours,omitempty"`
	// CorporateNetwork is how a device recognises the corporate network for
	// a network or location condition.
	CorporateNetwork *CorporateNetwork `json:"corporate_network,omitempty"`
	// ClassificationRules label a file by who or what wrote it, in addition
	// to its content.
	ClassificationRules []ClassificationRule `json:"classification_rules,omitempty"`
	// LabelInheritance makes a copy of a labelled file keep the higher of its
	// own label and its source's, where the endpoint can see the source.
	LabelInheritance bool `json:"label_inheritance,omitempty"`
	// Branding is the workspace's own product name and colour (PRD 15),
	// shown on the prompts its people see on their devices instead of
	// "DSS ONE". Nil (omitted) when the workspace set none, so such a
	// bundle is byte-identical to one cut before this field existed; an
	// older agent ignores it.
	Branding *Branding `json:"branding,omitempty"`
}

// Branding is Bundle.Branding. Both fields are checked by the server when
// saved (store.PutBranding) and again by whatever renders them: a product
// name is plain text, a colour is #rrggbb or ignored.
type Branding struct {
	ProductName string `json:"product_name,omitempty"`
	Color       string `json:"color,omitempty"`
}

// CoachingSettings is Bundle.Coaching.
type CoachingSettings struct {
	// Off switches coaching links off for the tenant.
	Off bool `json:"off,omitempty"`
	// Overrides are keyed by coaching topic id.
	Overrides map[string]coaching.Override `json:"overrides,omitempty"`
}

// Blocks reports whether a verdict stops the operation.
//
// Lives beside the verdict list rather than in each consumer. It was a
// one-line predicate in the enforcement shim that read `v == Block`, which
// quietly meant a policy set to Quarantine permitted the operation: the file
// was not blocked, was not moved, and the console reported it as enforced. An
// admin reading the policy editor had every reason to think otherwise.
//
// Encrypt stops the operation, and the agent then encrypts the file where it
// is with the workspace key (internal/filecrypt), so only the workspace's
// managed devices can open it. Where there is no local file to encrypt
// (browser upload, email, clipboard, print) the operation is simply stopped:
// the data never leaves in the clear.
func (v Verdict) Blocks() bool {
	switch v {
	case Block, Quarantine, Encrypt, Pending:
		return true
	default:
		return false
	}
}

// NeedsUser reports whether a verdict cannot be resolved without asking the
// person at the keyboard.
//
// Warn tells them something and proceeds. Justify will not proceed until they
// have written down why. Both are the difference between a control people work
// around and one they work with, and both are useless if the endpoint treats
// them as synonyms for Log -- which is what it did until this existed.
func (v Verdict) NeedsUser() bool {
	switch v {
	case Warn, Justify:
		return true
	default:
		return false
	}
}

// RequiresJustification is the subset of NeedsUser that blocks until answered.
func (v Verdict) RequiresJustification() bool { return v == Justify }

// RequiresApproval reports whether a verdict blocks until a remote approver
// decides, rather than the person at the keyboard -- which is why it is not
// part of NeedsUser: nothing here is a question for the person who triggered
// it.
func (v Verdict) RequiresApproval() bool { return v == Approve }

// OpensIncidentByDefault reports whether a match under this verdict opens an
// incident when nothing more specific says otherwise: everything stronger
// than log. It is the default for Action.CreateIncident on a new policy, and
// the rule the server falls back to when it cannot read a policy's own
// choice (internal/server/ingest). Migration 0124 set every stored policy's
// create_incident to this, so turning the flag on changed no policy's
// behaviour.
func (v Verdict) OpensIncidentByDefault() bool {
	switch v {
	case Warn, Justify, Approve, Block, Quarantine, Encrypt:
		return true
	default:
		return false
	}
}

// Account kinds destination.account matches. See ClassifyAccount.
const (
	AccountPersonal  = "personal"
	AccountCorporate = "corporate"
)
