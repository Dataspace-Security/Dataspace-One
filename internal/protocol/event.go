// Package protocol holds the wire types shared by the agent and the control
// plane. See docs/AGENT_PROTOCOL.md.
//
// Compatibility rules, enforced by review:
//   - Unknown fields are ignored in both directions.
//   - New fields are additive only. Removing or retyping a field requires a
//     Schema bump, because fleets do not upgrade atomically.
package protocol

import "time"

// Schema is the current event envelope version.
//
// 2 added the common envelope fields of PRD 50: CorrelationID, Severity,
// SourceComponent, OS, OSVersion and Provenance. They are additive, so by the
// compatibility rules above a bump was not strictly required; it is made so
// the server can tell "an old agent that could not have sent these" (schema 0
// or 1, which the server fills in) from "a new agent that chose not to" and
// record which envelope each stored event arrived in.
const Schema = 2

// Provenance says how an event's facts were obtained (PRD data-quality rule):
// seen happening, worked out from other facts, or typed in by an
// administrator. An agent only ever reports the first two; ProvenanceAdmin is
// for records a person enters in the console, and the server refuses to take
// it from an endpoint (see ingest).
const (
	ProvenanceObserved = "observed"
	ProvenanceInferred = "inferred"
	ProvenanceAdmin    = "admin_entered"
)

// Severities are the four event and incident severities, lowest first. The
// same vocabulary as incidents.severity, so an event's severity and the
// severity of the incident it opens are comparable without a mapping.
var Severities = []string{"low", "medium", "high", "critical"}

// SeverityRank is a severity's position in Severities, or -1 when it is not
// one of them.
func SeverityRank(s string) int {
	for i, v := range Severities {
		if v == s {
			return i
		}
	}
	return -1
}

// Event is what the agent reports. It carries metadata and detection results —
// never file contents. Redacted evidence travels in Evidence, and only when the
// tenant has enabled it for the policy that fired.
type Event struct {
	Schema     int       `json:"schema"`
	EventID    string    `json:"event_id"` // client-generated UUIDv7; the server dedupes on it
	DeviceID   string    `json:"device_id"`
	OccurredAt time.Time `json:"occurred_at"`
	SentAt     time.Time `json:"sent_at"`

	Channel   string `json:"channel"`
	Operation string `json:"operation"`

	// The rest of the common envelope (PRD 50, schema 2). All optional on the
	// wire: an agent older than schema 2 sends none of them and the server
	// fills in what it can (see ingest.Service.validate).
	//
	// CorrelationID ties together the events of one user action -- the forty
	// files of one folder copy to a USB stick, the three files of one browser
	// upload, the pages of one print job -- so an analyst sees one action and
	// not forty unrelated rows. Chosen by the agent (a UUID), never
	// interpreted by the server beyond being an opaque string it indexes.
	CorrelationID string `json:"correlation_id,omitempty"`
	// Severity is low, medium, high or critical when the endpoint has a view;
	// empty lets the server derive it from the verdict, label and risk.
	Severity string `json:"severity,omitempty"`
	// SourceComponent names the agent part that produced the event: the
	// collector ("filewatch", "clipboard", "print"), or the synchronous
	// channel that answered it ("shim", "browser", "ai_proxy").
	SourceComponent string `json:"source_component,omitempty"`
	// OS and OSVersion are the endpoint's operating system as the agent sees
	// it. The server falls back to the device record for either when absent.
	OS        string `json:"os,omitempty"`
	OSVersion string `json:"os_version,omitempty"`
	// Provenance is ProvenanceObserved or ProvenanceInferred. Empty means
	// observed, which is what every event before schema 2 was.
	Provenance string `json:"provenance,omitempty"`

	Actor          Actor          `json:"actor"`
	Object         Object         `json:"object"`
	Destination    Destination    `json:"destination,omitempty"`
	Classification Classification `json:"classification"`
	Matches        []MatchSummary `json:"matches,omitempty"`
	// Datasets are exact-match hits: not "this looks like customer data" but
	// "these are our customers". Carried to the server because it is the
	// strongest statement the endpoint can make about a file and everything
	// downstream needs it -- risk scoring, the console, and the SIEM feed.
	// Counts only; the matched values never leave the endpoint.
	Datasets []DatasetHit `json:"datasets,omitempty"`
	// Fingerprints are document-fingerprint hits: not "this looks like the
	// shape of an identifier" but "this is one of our own known-sensitive
	// documents, or an excerpt of one". Same discipline as Datasets: counts
	// and a similarity fraction only, the document itself never leaves the
	// endpoint. See internal/fingerprint's own package comment.
	Fingerprints []FingerprintHit `json:"fingerprints,omitempty"`
	Verdict      VerdictSummary   `json:"verdict"`
	Agent        AgentInfo        `json:"agent"`

	// Evidence is redacted match evidence, present only when the policy that
	// fired asked for it. It is a JSON array of {detector, redacted, count} --
	// masked values like "XXXXXXXX1234", never the identifier itself and never
	// file content.
	//
	// Not encrypted. Doing that properly means a tenant key the console can
	// decrypt with and the server cannot, which is a key-distribution feature
	// that does not exist; claiming it in a comment while shipping plaintext
	// would be worse than saying so. What protects it instead is that it is
	// redacted before it leaves the endpoint, that reading it requires a grant
	// beyond tenancy (users.may_view_evidence), and that every read is audited.
	Evidence []byte `json:"evidence,omitempty"`
	// Transcript is the prompt or response text the agent inspected. It is
	// set only when the signed bundle allows it, only for the AI prompt and
	// response channels, and only when the text is at most 4096 bytes.
	// It is not match evidence and it is not kept on the event row.
	Transcript string `json:"transcript,omitempty"`

	// PrintStamped is true only when a Windows print-path plugin ACKed that
	// the MarkPrint line was drawn on the page. False (or omitted) means the
	// page was not stamped — job observation alone never sets this.
	PrintStamped bool `json:"print_stamped,omitempty"`

	// Context is the policy context the verdict was decided in (PRD 3.2):
	// see EventContext.
	Context *EventContext `json:"context,omitempty"`
	// PrintPages is a print job's pages times copies, as the print gate
	// counted them; 0 when it could not. PrintVirtual is a queue that
	// writes a file instead of paper (print to PDF or XPS).
	PrintPages   int  `json:"print_pages,omitempty"`
	PrintVirtual bool `json:"print_virtual,omitempty"`
}

type Actor struct {
	User    string `json:"user"`
	SID     string `json:"sid,omitempty"`
	Process string `json:"process,omitempty"`
	// UnverifiedMailbox is a sending mailbox the reporter was told but could
	// not verify -- the Outlook add-in's, which any holder of the tenant's
	// add-in token can set to any address. It is recorded beside the event
	// and shown as unverified; it is never the event's user, so it never
	// names who an incident is about. Empty for every agent event.
	UnverifiedMailbox string `json:"unverified_mailbox,omitempty"`
}

type Object struct {
	Path         string `json:"path"`
	Size         int64  `json:"size"`
	SHA256       string `json:"sha256,omitempty"`
	Fuzzy        string `json:"fuzzy,omitempty"`
	DetectedType string `json:"detected_type,omitempty"`
	// TrueType is what the file's bytes show it to be (extract.TrueTypes),
	// whatever it is called; empty when the endpoint could not tell or did
	// not look. Disguised is true when the name claims a different type
	// (PRD 37). Both are facts about the file, never its content.
	TrueType  string `json:"true_type,omitempty"`
	Disguised bool   `json:"disguised,omitempty"`
}

// Destination is where the data was going. Which fields are set depends on
// Kind: a removable drive has VID, PID, Serial and Volume, a cloud upload has
// Domain, a copy to another folder has Path.
type Destination struct {
	Kind string `json:"kind"`
	// VID and PID are the USB vendor and product ids, four lowercase hex digits
	// with no "0x". The shape is part of the wire contract rather than a
	// courtesy of the sender: see NormaliseUSBID.
	VID string `json:"vid,omitempty"`
	PID string `json:"pid,omitempty"`
	// Serial is the device's own hardware serial. Empty is normal -- the USB
	// specification makes the serial string descriptor optional.
	Serial string `json:"serial,omitempty"`
	Volume string `json:"volume,omitempty"`
	Domain string `json:"domain,omitempty"`
	Path   string `json:"path,omitempty"`
	// Account is "personal" or "corporate" when the endpoint classified the
	// account the destination was signed in with against the tenant's
	// corporate domains (policy.ClassifyAccount), and empty when it could
	// not tell. Context for the console; the server never re-decides it.
	Account string `json:"account,omitempty"`
}

// NormaliseUSBID returns a four-digit hex id in lowercase, or empty.
//
// Here, with the field it describes, because both ends need the same rule and
// for different reasons. The agent normalises because Windows writes these
// uppercase while every datasheet and every USB id database writes them
// lowercase, and a fleet where half the events say "0781" and half say "0781"
// in capitals is a fleet nobody can group by vendor.
//
// The server normalises because ingest is a boundary and an agent is a program
// on somebody's laptop. A well-behaved agent sends what this function would
// return; the server calls it anyway rather than trusting that, which is also
// what stops an oversized or non-hex value from reaching a column that readers
// will treat as an identifier.
//
// Two implementations of one rule would drift, and the drift would look like
// working code on both sides.
func NormaliseUSBID(s string) string {
	if len(s) != 4 {
		return ""
	}
	out := []byte(s)
	for i, c := range out {
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f':
		case c >= 'A' && c <= 'F':
			out[i] = c + ('a' - 'A')
		default:
			return ""
		}
	}
	return string(out)
}

type Classification struct {
	Label      string  `json:"label"`
	Confidence float64 `json:"confidence"`
	// UserApplied reports whether Label came from a user-applied
	// classification floor (a .dlplabel sidecar; see
	// detection.LabelFloor) raising what detection alone would have
	// produced, the same way a nonzero Matches/Datasets count explains an
	// ordinary detection-derived label. Without it, a floor-raised label
	// with no matches and no dataset hits would look unexplained on the
	// wire -- omitted (false) on every event detection and EDM already
	// account for on their own.
	UserApplied bool `json:"user_applied,omitempty"`

	// --- Label lifecycle (PRD 1.4) ---

	// Source says what set Label: LabelSourceContent (detection, exact data,
	// fingerprints), LabelSourceFloor (a .dlplabel sidecar or a vendor
	// label), LabelSourceRule (a classification rule on who or what wrote
	// the file; RuleID names it) or LabelSourceInherited (the label of the
	// file this one is a copy of; InheritedFrom is that file's path). Empty
	// on events from an older agent.
	Source        string `json:"source,omitempty"`
	RuleID        string `json:"rule_id,omitempty"`
	InheritedFrom string `json:"inherited_from,omitempty"`
}

// MatchSummary is the aggregate form of detection results. Individual match
// offsets stay on the endpoint; the server only needs to know what was found and
// how much of it.
type MatchSummary struct {
	Detector   string  `json:"detector"`
	Count      int     `json:"count"`
	Confidence float64 `json:"confidence"`
}

type VerdictSummary struct {
	Action        string `json:"action"`
	PolicyID      string `json:"policy_id,omitempty"`
	PolicyVersion int    `json:"policy_version,omitempty"`
	// Justification is what the user wrote when a policy demanded a business
	// reason before letting the operation through. Declared with the protocol
	// and filled in by nothing until the endpoint learned to ask.
	//
	// It is the whole product of a justify policy. Blocking outright earns a
	// helpdesk ticket and, in time, a request to switch DLP off; asking for a
	// reason lets legitimate work continue and leaves a record an investigator
	// can read.
	Justification string `json:"justification,omitempty"`
	// Declined records that the user was asked for a reason and refused. The
	// operation did not proceed, and that they were asked is itself the finding.
	Declined bool `json:"declined,omitempty"`
	// Approved records that a remote approver granted this exact content on an
	// earlier attempt, distinct from Justification: nobody at this keyboard
	// argued for it, someone else with the authority to decide signed off.
	Approved bool `json:"approved,omitempty"`
	Enforced bool `json:"enforced"` // false in monitor mode
	// Redacted and Sanitized say what actually left the endpoint when a
	// policy's redact_content or sanitize_attachment action fired, distinct
	// from Action naming which verdict matched: a policy pairs either with
	// block, and the event still records that, so without these a reviewer
	// cannot tell whether the content that moved was rewritten first or
	// passed through unchanged. Set from the same gate the decision loop
	// already used to decide whether to rewrite anything -- never from
	// Action alone, which is true even when there was nothing to redact or
	// no macro part to strip.
	Redacted  bool `json:"redacted,omitempty"`
	Sanitized bool `json:"sanitized,omitempty"`
	// AnsweredByTimeout is true when the enforcement channel let the operation
	// go under its decision budget before the verdict was ready, so the
	// decision is recorded as what policy *would* have done rather than what
	// stopped the operation. In that case Enforced is cleared to false: the
	// kernel answered allow, so the operation actually went through. A
	// reviewer must be able to tell "policy blocked it" from "policy would
	// have, but the endpoint let it slide on a timeout" -- the second is a
	// protection gap, not a stop.
	AnsweredByTimeout bool `json:"answered_by_timeout,omitempty"`
	// QuarantineID names the vault entry the file was moved to when the
	// verdict was quarantine and the agent quarantined it (quarantine.go);
	// empty otherwise. QuarantineError says why a quarantine verdict could
	// not move the file (it was still blocked).
	QuarantineID    string `json:"quarantine_id,omitempty"`
	QuarantineError string `json:"quarantine_error,omitempty"`
	// EncryptedAs is the path an encrypt verdict left the file at
	// ("<name>.dssenc"); EncryptError why it could not (it was still stopped).
	EncryptedAs  string `json:"encrypted_as,omitempty"`
	EncryptError string `json:"encrypt_error,omitempty"`
}

type AgentInfo struct {
	Version       string `json:"version"`
	BundleVersion int64  `json:"bundle_version"`
	Mode          string `json:"mode"` // "monitor" | "enforce"
}

// Heartbeat reports liveness and health. The counters are how staged rollouts
// decide whether to promote a release; see docs/adr/0004-agent-safety.md.
type Heartbeat struct {
	DeviceID      string    `json:"device_id"`
	SentAt        time.Time `json:"sent_at"`
	AgentVersion  string    `json:"agent_version"`
	BundleVersion int64     `json:"bundle_version"`
	Mode          string    `json:"mode"`
	Health        Health    `json:"health"`
	// Update is where this agent's self-update stands; absent on an agent
	// that has never been offered one, and on agents older than the field.
	Update *AgentUpdateStatus `json:"update,omitempty"`
	// Settings is the signed agent settings document this agent holds (see
	// agentsettings.go). Nil from an agent too old to have any.
	Settings *SettingsState `json:"settings,omitempty"`
	// Facts are the machine facts the console's Device 360 shows (fleet.go).
	// Nil from an agent that predates them.
	Facts *DeviceFacts `json:"facts,omitempty"`
	// Departing is set on the last heartbeat before the agent goes quiet:
	// DepartSleep, DepartShutdown or DepartStopped. Empty on every ordinary
	// beat, which also clears a goodbye the server recorded.
	Departing string `json:"departing,omitempty"`
}

// UpdateRequired is the control plane telling an agent that its version is
// below the minimum supported one (the platform's or its tenant's, whichever
// is newer). The agent takes its ring's update even on a metered connection
// while this is set, and the console shows it as unsupported.
type UpdateRequired struct {
	MinimumVersion string `json:"minimum_version"`
	RunningVersion string `json:"running_version"`
}

// DropReport is what an endpoint's event spool lost since its last
// acknowledged report (PRD Rule 3: no silent loss). Counts and times only.
type DropReport struct {
	Count int `json:"count"`
	// ByReason counts by why the event was lost: "evicted" to make room at
	// the size cap, "refused" because the spool was full of events that must
	// not be discarded, "unreadable" when a queued entry could not be
	// decrypted, "write_failed" when it could not be stored at all.
	ByReason map[string]int `json:"by_reason,omitempty"`
	// ByPriority counts by importance: "low" (telemetry with nothing found),
	// "normal", "high" (warn and similar), "critical" (block, quarantine --
	// never evicted, so only ever refused or unreadable).
	ByPriority map[string]int `json:"by_priority,omitempty"`
	// OldestAt and NewestAt bound when the lost events happened, where the
	// agent could tell (event ids carry their time).
	OldestAt time.Time `json:"oldest_at,omitzero"`
	NewestAt time.Time `json:"newest_at,omitzero"`
	// Since is when the first of these losses was recorded.
	Since time.Time `json:"since,omitzero"`
}

type Health struct {
	UptimeSeconds int64   `json:"uptime_seconds"`
	CPUPercent    float64 `json:"cpu_percent"`
	RSSBytes      int64   `json:"rss_bytes"`
	SpoolDepth    int     `json:"spool_depth"`
	SpoolBytes    int64   `json:"spool_bytes"`
	// EventsDropped is how many events this endpoint discarded because its
	// spool was full, since the last acknowledged heartbeat. Additive: the
	// server accumulates it rather than storing the latest figure.
	//
	// This is the one health field that reports data the product has already
	// lost. Everything else here describes a risk; this describes an outcome.
	// Critical verdicts -- block and quarantine -- are never discarded, so a
	// non-zero value means telemetry went missing rather than enforcement
	// records, but a bank's "who copied what" history still has a hole in it
	// and nobody could see the hole before this.
	EventsDropped int `json:"events_dropped,omitempty"`
	// Drops describes the same loss: why, how important the lost events
	// were, and the span of time they covered. Sent with EventsDropped (whose
	// figure is Drops.Count) by agents that keep the persistent drop ledger;
	// the server stores one record per report (device_event_drops). Older
	// agents omit it.
	Drops *DropReport `json:"drops,omitempty"`
	// SpoolBlocked is true when the last event was refused because the spool
	// was full of events that must not be dropped. Older agents omit it.
	SpoolBlocked   bool  `json:"spool_blocked,omitempty"`
	VerdictTimeout int64 `json:"verdict_timeouts"` // shim gave up and failed open
	// VerdictOverload is how many times the shim's decision queue was full and
	// the answer was "available, allow" without a decision. Unlike a timeout
	// (one slow decision beat the clock), a storm of these is the whole
	// engine saturated -- a cache-miss wave of content -- and the fleet
	// answer is fail-open, which nobody can see without this field.
	VerdictOverload int64 `json:"verdict_overloads"`
	Crashes         int64 `json:"crashes"`
	ShimHealthy     bool  `json:"shim_healthy"`
	ExtensionOK     bool  `json:"extension_ok"` // browser extension present and reporting

	// ContentVersion is the detector content pack the endpoint is running; 0 is
	// the built-in set. ContentRejected says it was handed one and refused it,
	// which is a different and much more interesting fact than never having had
	// one -- see 0023_content_health.sql.
	ContentVersion  int  `json:"content_version"`
	ContentRejected bool `json:"content_rejected"`

	// CustomRejected names, per tenant-detector id, why this endpoint would
	// not run that one detector (a build that is too old for it, a regex this
	// engine cannot compile, ...). The agent always sends it, as {} when every
	// tenant detector runs, so a detector that is fixed stops being counted; a
	// beat without the field (an older agent) leaves the server's record as it
	// was. The server turns this into the console's "Rejected on N devices"
	// line; without it a device silently runs 19 of 20 detectors and the page
	// says all 20 are live.
	CustomRejected map[string]string `json:"custom_rejected"`

	// InsecureTransport is set when this endpoint is not verifying the control
	// plane's certificate.
	//
	// Reported because the setting is written at enrollment and never restated:
	// the person who typed -insecure during a pilot is not the person reading
	// the fleet three months later, and nothing else would have mentioned it.
	// An endpoint that does not verify who it is talking to sends its event
	// metadata to whoever answers, and can have its enforcement switched off by
	// them while the console shows it enforcing.
	//
	// Reported over a connection that is itself unverified, so a determined
	// attacker in that position can strip it. That is not a reason to leave it
	// out: the case this catches is a forgotten flag, not an adversary, and a
	// forgotten flag reports itself honestly.
	InsecureTransport bool `json:"insecure_transport,omitempty"`

	// UserMode is set when the agent was installed for one user without
	// administrator rights (`dssone-agent install -user`). It then runs only
	// while that user is signed in, sees only what they can read, and they can
	// stop it: a weaker guarantee than a system service, which the console
	// shows rather than presenting the device as equally protected.
	UserMode bool `json:"user_mode,omitempty"`

	// TamperDetected is set while the agent has evidence that something on the
	// machine altered it: config.json's protected fields or signature edited,
	// or the service's hardening removed. TamperReason says which, for a
	// person. Cleared once the agent has put things back and nothing new has
	// happened.
	TamperDetected bool   `json:"tamper_detected,omitempty"`
	TamperReason   string `json:"tamper_reason,omitempty"`
	// TamperKind is TamperConfigChanged or TamperServiceChanged.
	TamperKind string `json:"tamper_kind,omitempty"`
	// TamperProtected is whether service hardening is actually in effect here,
	// as opposed to switched on in the console: a per-user install, or macOS,
	// cannot be hardened the way a Windows service can.
	TamperProtected bool `json:"tamper_protected,omitempty"`

	// BrowserInstall is what the agent finds set up for the browser
	// extension: absent from agents that predate it, which says nothing
	// either way.
	BrowserInstall *BrowserInstall `json:"browser_install,omitempty"`

	// OCR is whether the agent can read text out of scanned images and
	// image-only PDFs: OCRAvailable when it found tesseract on the machine,
	// OCRUnavailable when it did not. Absent from agents that predate it,
	// which says nothing either way.
	OCR string `json:"ocr,omitempty"`

	// Losses the agent used to swallow, each cumulative since the agent
	// started and absent from agents that predate them. EvalErrors is
	// observations the decision loop could not evaluate (DLP-5);
	// SpoolWriteFailures is decided events that could not be written to the
	// spool (DLP-5); WatchOverflows is directory-watch buffers the kernel
	// overflowed, each followed by a rescan (DLP-2); VerdictFailOpen is every
	// operation the enforcement engine permitted without a decision --
	// overload, timeout, evaluation error, panic (DLP-4); BrowserMissed is
	// browser checks the extension allowed while it could not reach the
	// agent, reported once it could again (DLP-4).
	EvalErrors         int64 `json:"eval_errors,omitempty"`
	SpoolWriteFailures int64 `json:"spool_write_failures,omitempty"`
	WatchOverflows     int64 `json:"watch_overflows,omitempty"`
	VerdictFailOpen    int64 `json:"verdict_fail_open,omitempty"`
	BrowserMissed      int64 `json:"browser_missed,omitempty"`
	// IdentityCopied: this agent's identity (device id and certificate) was
	// enrolled on a different machine; the data directory was copied, as a
	// VM clone or a disk image made after enrolment does (PRD 32).
	IdentityCopied bool `json:"identity_copied,omitempty"`

	// HeartbeatSeconds is the interval this agent is beating at, so the
	// server can count missed check-ins against the agent's own schedule
	// rather than assume one. Zero from an agent that predates it.
	HeartbeatSeconds int `json:"heartbeat_seconds,omitempty"`
	// AnnouncesDeparture says this machine's silence means something: the
	// agent says goodbye before the machine sleeps or shuts down, or the
	// machine is one that does not sleep (no battery, not a Mac). For such a
	// device, three missed check-ins without a goodbye are reported within
	// minutes rather than after the tenant's silent threshold -- an agent
	// killed or blocked from the network, not a closed laptop.
	AnnouncesDeparture bool `json:"announces_departure,omitempty"`

	// DecisionP95Ms is the 95th-percentile time of the last DecisionSamples
	// synchronous decisions (the kernel shim and the browser, where someone
	// waits), in milliseconds. The PRD target is under 100. Zero samples
	// from an agent that has decided nothing since it started.
	DecisionP95Ms   int64 `json:"decision_p95_ms,omitempty"`
	DecisionSamples int   `json:"decision_samples,omitempty"`

	// SecurityProducts are the antivirus and EDR products the agent found
	// on the machine (Rule 22), with whether each excludes DSS One where the
	// agent can tell. Nil: not looked yet (or an agent that predates it),
	// which leaves the server's record as it was; empty: looked, found none.
	SecurityProducts []SecurityProduct `json:"security_products"`

	// ActivityCounts is, per UTC day and channel, what the decision loop
	// evaluated since the last acknowledged beat, and what became of it
	// (docs/design/ACTIVITY_LOG.md, Phase 0). A delta, committed only when
	// the server acknowledges the beat that carried it, the way Drops is.
	// Nil from an agent that predates it or saw nothing.
	ActivityCounts []ActivityCount `json:"activity_counts,omitempty"`
	// ActivityLog is the state of the device's local activity store, nil
	// when it is switched off or an agent predates it.
	ActivityLog *ActivityLogState `json:"activity_log,omitempty"`
}

// SecurityProduct is one antivirus or EDR product on the device. The agent
// only reads: it never changes another product's settings.
type SecurityProduct struct {
	// ID is the agent's short name for a product it knows (defender,
	// defender_endpoint, crowdstrike, sentinelone, sophos, trendmicro,
	// symantec), or "other" for one only Windows Security Center named.
	ID   string `json:"id"`
	Name string `json:"name"`
	// Running: its service or daemon is running (false when it is
	// installed but stopped, or the agent cannot tell).
	Running bool `json:"running,omitempty"`
	// Exclusions is ExclusionsOK, ExclusionsMissing or ExclusionsUnknown.
	Exclusions string `json:"exclusions"`
	// Missing names the DSS One folders the product does not exclude, when
	// Exclusions is ExclusionsMissing.
	Missing []string `json:"missing,omitempty"`
}

// Values of SecurityProduct.Exclusions.
const (
	ExclusionsOK      = "ok"
	ExclusionsMissing = "missing"
	// ExclusionsUnknown: the product's exclusions cannot be read from the
	// device (every product but Microsoft Defender on Windows today).
	ExclusionsUnknown = "unknown"
)

// Departure reasons a goodbye heartbeat carries (Heartbeat.Departing).
const (
	// DepartSleep: the machine is suspending.
	DepartSleep = "sleep"
	// DepartShutdown: the machine is shutting down or restarting.
	DepartShutdown = "shutdown"
	// DepartStopped: the agent is stopping while the machine stays up -- a
	// service stop, an uninstall, an update restart. Expected silence only if
	// it is short.
	DepartStopped = "stopped"
)

// Values of Health.OCR.
const (
	OCRAvailable   = "available"
	OCRUnavailable = "unavailable"
)

// BrowserInstall is which browsers on the device have been told to install
// the DSS ONE extension and can start its native host. Read from the machine
// on every heartbeat (internal/agent/browserinstall), whoever set it up.
type BrowserInstall struct {
	// Policy lists the browsers ("chrome", "edge", "chromium") with a
	// force-install entry for the extension.
	Policy []string `json:"policy,omitempty"`
	// NativeHost lists the browsers the native messaging host is registered
	// with, for this extension, with the host binary present.
	NativeHost []string `json:"native_host,omitempty"`
	// Managed is "yes" or "no" on Windows: whether the machine is joined to a
	// domain or Entra ID, enrolled in MDM or in Chrome Browser Cloud
	// Management. Chrome and Edge ignore a force-install from outside their
	// stores on a machine that is none of these. Empty where it does not apply
	// or could not be read.
	Managed string `json:"managed,omitempty"`
	// UserScope is set for a per-user install, which cannot write policy.
	UserScope bool `json:"user_scope,omitempty"`
}

// EnrollRequest is sent once, carrying a short-lived tenant enrollment token.
type EnrollRequest struct {
	EnrollmentToken string `json:"enrollment_token"`
	MachineID       string `json:"machine_id"` // stable, hardware-derived; dedupes reinstalls
	Hostname        string `json:"hostname"`
	OS              string `json:"os"`
	OSVersion       string `json:"os_version"`
	AgentVersion    string `json:"agent_version"`
	CSR             []byte `json:"csr"`
	// Instance says what the machine is, when it is not a machine of its own
	// (PRD 32): a VDI desktop in a pool, or a cloud instance. Nil from an
	// agent that predates it, or on an ordinary machine.
	Instance *Instance `json:"instance,omitempty"`
}

// Instance kinds.
const (
	InstanceVDI   = "vdi"
	InstanceCloud = "cloud"
)

// Instance describes a VDI desktop or a cloud instance.
type Instance struct {
	Kind string `json:"kind"`
	// Pool is the VDI pool; a desktop's identity is its pool and slot.
	Pool string `json:"pool,omitempty"`
	// NonPersistent: the desktop is reset each session.
	NonPersistent bool `json:"non_persistent,omitempty"`
}

type EnrollResponse struct {
	DeviceID    string `json:"device_id"`
	Certificate []byte `json:"certificate"`
	CAChain     []byte `json:"ca_chain"`
	// SigningPublicKey is the Ed25519 key the agent pins to verify policy
	// bundles. Delivered here, over a connection authenticated by an enrollment
	// token, so bundle trust does not depend on the transport afterwards.
	SigningPublicKey []byte `json:"signing_public_key,omitempty"`
	// PatchSigningKeys are the Ed25519 keys the agent pins to verify signed
	// patch tickets: the deployment's active patch signing key plus recently
	// retired ones. Separate from SigningPublicKey so patch trust and policy
	// trust never share a key.
	PatchSigningKeys [][]byte `json:"patch_signing_keys,omitempty"`
	// PatchKeySeq is the key-rotation sequence the delivered PatchSigningKeys
	// already reflect; the device asks only for later documents.
	PatchKeySeq   int64     `json:"patch_key_seq,omitempty"`
	ServerTime    time.Time `json:"server_time"`
	BundleVersion int64     `json:"policy_bundle_version"`
}

// EventBatch is the upload unit: 30 s, 100 events, or 1 MB, whichever comes first.
type EventBatch struct {
	Events []Event `json:"events"`
}

// BatchAck reports per-event outcomes so the agent knows exactly what to drop
// from its spool. Partial success is normal and must not cause a full resend.
type BatchAck struct {
	Accepted  []string          `json:"accepted"`
	Duplicate []string          `json:"duplicate"`
	Rejected  map[string]string `json:"rejected,omitempty"` // event_id → reason

	// Backpressure is true when the batch was accepted and stored in full but
	// the tenant has crossed the soft ingest threshold below its hard cap, so
	// the agent is being asked to slow its spool without dropping anything.
	// Deliberately not serialised (`json:"-"`): it is a signal from the ingest
	// service to the HTTP handler, which turns it into a Retry-After hint on
	// the 200 response, and keeping it off the wire leaves the acknowledgement
	// an agent sees byte-for-byte what it was before this field existed.
	Backpressure bool `json:"-"`

	// RetryAfter is the pause the server asked for with that Retry-After
	// header. Client-side only, like Backpressure: set by the agent's client
	// from the response headers, never on the wire.
	RetryAfter time.Duration `json:"-"`
}

// --- Discovery ------------------------------------------------------------

// Finding is sensitive data found at rest.
//
// Distinct from Event on purpose. An event is a fact about a moment and must
// survive; a finding is a statement about the present and is re-derived by the
// next scan. See the discovery package comment.
type Finding struct {
	// No device id. A batch comes from one device and the server takes that
	// from the certificate; a per-finding field would be a second place to
	// read it from and the wrong one, since retirement deletes rows and a
	// forged id would wipe another endpoint's inventory.
	Path string `json:"path"`
	Size int64  `json:"size"`
	// ModifiedAt is the file's own timestamp, so the console can say how long
	// a restricted file has been sitting there.
	ModifiedAt time.Time `json:"modified_at"`
	ScannedAt  time.Time `json:"scanned_at"`

	Label   string         `json:"label"`
	Matches []MatchSummary `json:"matches,omitempty"`
	// Datasets are exact-match hits: not "this looks like customer data" but
	// "these are our customers".
	Datasets []DatasetHit `json:"datasets,omitempty"`
	// Fingerprints are document-fingerprint hits, the at-rest counterpart of
	// Event.Fingerprints: a file already sitting on the device matched one of
	// the tenant's own known-sensitive documents. Counts and a similarity
	// fraction only, the file itself never leaves the endpoint.
	Fingerprints []FingerprintHit `json:"fingerprints,omitempty"`
	// Truncated is true when the file was larger than the inspection budget, so
	// the counts are a floor rather than a total.
	Truncated bool `json:"truncated,omitempty"`
	// UserApplied mirrors Classification.UserApplied: Label came from a
	// user-applied classification floor (a .dlplabel sidecar), not from
	// Matches or Datasets alone.
	UserApplied bool `json:"user_applied,omitempty"`
	// Owner is the file's owner as the operating system records it
	// (DOMAIN\name on Windows, the login name elsewhere), for the orphaned
	// data check (PRD Part H). Empty when the device cannot tell.
	Owner string `json:"owner,omitempty"`
	// SHA256 is the lower-case hex SHA-256 of the bytes the scanner read --
	// the whole file unless Truncated -- for duplicate detection. A digest
	// of the content, never the content; empty from older agents.
	SHA256 string `json:"sha256,omitempty"`
}

// DatasetHit is an exact-match result carried on a finding or an event.
type DatasetHit struct {
	Dataset string `json:"dataset"`
	Records int    `json:"records"`
	Fields  int    `json:"fields"`
}

// FingerprintHit is a document-fingerprint match carried on an event or a
// finding.
type FingerprintHit struct {
	Name string `json:"name"`
	// Matched and Total are the shingle counts internal/fingerprint.Result
	// reports; Similarity is Matched / Total, carried alongside rather than
	// recomputed so the wire value always matches what the endpoint actually
	// measured.
	Matched    int     `json:"matched"`
	Total      int     `json:"total"`
	Similarity float64 `json:"similarity"`
}

// FindingBatch is one upload from a scan.
type FindingBatch struct {
	DeviceID string `json:"device_id"`
	// Generation identifies the scan. The server retires findings from older
	// generations once Final arrives, which is how a deleted file leaves the
	// inventory without the agent remembering it was ever there.
	Generation string    `json:"generation"`
	Final      bool      `json:"final"`
	SentAt     time.Time `json:"sent_at"`
	Findings   []Finding `json:"findings"`
}

// FindingAck is the server's answer.
type FindingAck struct {
	Accepted int `json:"accepted"`
	// Retired is how many previously known findings this generation's
	// completion removed from the inventory.
	Retired int `json:"retired,omitempty"`
}

// Neighbor is one machine a network-observer agent's own operating system
// knows on its local network (the ARP / neighbour table), with its
// reverse-DNS name when one resolved. Reported, never probed.
type Neighbor struct {
	IP       string `json:"ip"`
	MAC      string `json:"mac"`
	Hostname string `json:"hostname,omitempty"`
}

// NeighborReport is a network observer's report (POST /api/agent/v1/neighbors).
type NeighborReport struct {
	Neighbors []Neighbor `json:"neighbors"`
}
