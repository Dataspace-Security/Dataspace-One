package policy

import (
	"sort"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/fingerprint"
)

// Input is everything the evaluator may consider. It is assembled on the
// endpoint; the evaluator itself performs no I/O and no content inspection, so
// it is cheap, deterministic, and replayable against stored events — which is
// what makes policy simulation possible.
type Input struct {
	At      time.Time
	Channel Channel
	// Operation is the literal collector.Op* value the observation carried
	// (create, modify, file_copy, rename, delete, read, ...) -- what a
	// Condition.Operation selector matches against. Filled by the decision
	// loop from collector.Observation.Operation, which every real
	// observation already sets.
	Operation  string
	Label      string
	LabelRank  int
	Counts     map[string]int
	Confidence map[string]float64
	User       string
	// Groups and Department are the author's directory attributes. Nothing
	// fills them: there is no directory integration, so a policy naming a group
	// evaluates against an empty list on every endpoint in the fleet. The API
	// refuses those selectors at publish time rather than storing a rule that
	// can never fire -- see server/api/policies.go.
	Groups     []string
	Department string

	DeviceID string
	// DeviceTags has the same problem as Groups: tags never reach the endpoint.
	DeviceTags []string
	// OS is the endpoint's operating system, lowercase, as runtime.GOOS spells
	// it. Filled by the decision loop, and by the simulator from the enrolled
	// device's record so that a replay agrees with the fleet.
	OS string

	Destination Destination
	Process     string
	// Publisher is the code-signing subject of the process. Nothing fills it --
	// reading it means Authenticode, which is not built -- and the API refuses
	// the selector.
	Publisher string
	// MCPProcesses are the process file names in the bundle. Empty means
	// an agent condition matches nothing.
	MCPProcesses []string
	// Signed is whether the process image carries a valid signature, and nil
	// means nobody checked.
	//
	// It was a plain bool, which made "nobody checked" indistinguishable from
	// "definitely unsigned" -- and since nothing ever set it, a policy written
	// as `application.signed: false` matched every operation on the endpoint,
	// including those by signed, trusted software. In enforce mode that rule
	// blocks Excel. A pointer is what makes the third state sayable; see
	// ApplicationSel.matches for what the evaluator does with it.
	Signed *bool

	// Datasets holds exact-data-matching results, keyed by dataset name. The
	// decision loop fills it from the indexes the bundle carries.
	Datasets map[string]DatasetHit

	// Fingerprints holds document-fingerprint scan results, keyed by
	// fingerprint name. The decision loop fills it from the bundle's own
	// fingerprint indexes, the same way it fills Datasets.
	Fingerprints map[string]FingerprintHit

	// SourceDomains are the hosts a file was downloaded from, read from the
	// operating system's own mark on it (see internal/agent/origin). Empty
	// when the file carries none, which is every file on Linux.
	SourceDomains []string

	// TrueType is the file's type as its bytes show it
	// (internal/extract.TrueType), "" when the endpoint could not tell.
	// Disguised is whether the file's name claims a different type; nil when
	// that could not be decided (no type, or an extension that makes no
	// claim is false, not nil -- see the decision loop).
	TrueType  string
	Disguised *bool

	// Print is the print job, on the print channel: the queue, whether it
	// writes a file, its pages and the person's pages today. Filled by the
	// decision loop from the print gate's observation; zero elsewhere.
	Print PrintFacts

	// identityDomains is the bundle's IdentityDomains, set by Evaluate so a
	// subject compares the reported user under the workspace's mapping
	// (IdentityMatches). Unexported: the bundle decides it, not the caller.
	identityDomains IdentityDomains

	// --- Context (PRD 3.2); see context.go ---

	// LocalZone is the device's time zone, for time conditions. The agent
	// sets time.Local; the simulator the offset the event reported. Nil
	// falls back to the business hours' own zone, then to unknown.
	LocalZone *time.Location
	// CorporateNetwork is whether the device is on the corporate network;
	// nil when it cannot tell.
	CorporateNetwork *bool
	// Site and Country are where the device is, "" when unknown.
	Site    string
	Country string
	// UserRisk is the acting user's risk band, "" when unknown.
	UserRisk string
	// Compliance has a flag for each check the server has a fact for.
	Compliance map[string]bool
	// FileOwner is the file's owner as the OS records it, "" when unknown.
	FileOwner string
	// businessHours is the bundle's, set by Evaluate.
	businessHours *BusinessHours
}

// PrintFacts is a print job as PrintSel reads it. Pages and PagesToday are
// 0 when the endpoint could not count them.
type PrintFacts struct {
	Printer    string
	Virtual    bool
	Pages      int
	PagesToday int
}

// DatasetHit is what an exact-match scan found for one dataset.
type DatasetHit struct {
	Records int
	Fields  int
}

// FingerprintHit is what a document-fingerprint scan found for one
// reference document -- Input.Fingerprints' own value type, and also what
// carries the decision loop's scan result to the wire event as match
// evidence.
type FingerprintHit struct {
	Matched    int
	Total      int
	Similarity float64
}

type Destination struct {
	Kind   string
	Domain string
	USBVID string
	USBPID string
	Serial string
	// Account is AccountPersonal, AccountCorporate, or empty for unknown:
	// the kind of account signed in to the destination site, as
	// ClassifyAccount decided it.
	Account string
	// Encrypted is whether the destination volume is encrypted, as the
	// endpoint detected it; nil when it could not tell.
	Encrypted *bool
	// Recipients are the domains an email is addressed to, never the
	// addresses (ClassifyRecipients). A destination.domains pattern matches
	// when it matches any of them, as it does Domain.
	Recipients []string
}

// Decision is the evaluator's output. It always carries enough information to
// answer "why was I blocked?" in one click.
type Decision struct {
	Verdict       Verdict
	PolicyID      string
	PolicyVersion int
	Severity      string
	Message       string
	Evidence      EvidenceMode
	Incident      bool
	NotifyUser    bool
	// RedactContent mirrors Action.RedactContent on the policy that matched.
	RedactContent bool
	// Watermark is set when any matching policy asks for a watermark
	// (Action.Watermark), whichever policy decided the verdict: marking a
	// page does not compete with blocking it.
	Watermark bool
	// SanitizeAttachment mirrors Action.SanitizeAttachment on the policy that matched.
	SanitizeAttachment bool
	// Reasons mirrors Action.Reasons: the choices a Justify prompt offers.
	Reasons []string
	// Matched is empty when no policy matched and the bundle default applied.
	Matched bool
	// ExceptionTicket is set when a policy matched but an exception suppressed it.
	ExceptionTicket string
	// GrantsUsed are the approved exceptions (Grant.ID) that actually
	// loosened this decision: each waived a matching policy whose verdict is
	// stricter than the one the decision ended with. Set whether or not
	// another policy also matched, and one entry per grant when several
	// waived policies. A grant whose waived policy was no stricter than the
	// outcome (another policy blocked anyway) is not listed: it permitted
	// nothing. This is what a single-use grant is spent for.
	GrantsUsed []string

	// PolicyName, Instead and ApprovedAITool are what the person at the
	// keyboard is shown about the deciding policy: its name, the
	// administrator's "do this instead" line, and the sanctioned AI tool.
	PolicyName     string
	Instead        string
	ApprovedAITool string
	// Translations and PolicyLink are the deciding policy's message in other
	// languages and its data-handling policy link (Action.Translations,
	// Action.PolicyLink).
	Translations map[string]string
	PolicyLink   string
	// Detectors are the detector ids the deciding policy names anywhere in
	// its condition, so a prompt can say which data type it was about
	// rather than listing everything the scan happened to find.
	Detectors []string
}

// Evaluate applies the most restrictive verdict among every enabled policy
// that matches.
//
// It used to be first match by order, chosen as easier to explain. In
// practice a lenient rule placed early silently overrode a strict one --
// found end to end, where a Block on patient health IDs never ran because an
// older Justify rule matched first -- and an admin adding a strict rule had
// no way to know it was dead. Strictest-wins is what enterprise DLPs do and
// what an admin assumes: adding a rule can only tighten. Order now breaks
// ties and nothing else.
//
// An allow rule therefore cannot override a stricter one; a deliberate
// carve-out is an Exception on the strict policy, which is scoped, ticketed
// and expires. An exception removes its own policy from the running and
// nothing else. If any matching rule asks for an incident, one is opened, at
// the highest severity among the matches; the rest of the decision -- message,
// evidence, redaction, sanitising -- is the deciding policy's.
func Evaluate(b *Bundle, in Input) Decision {
	in.identityDomains = b.IdentityDomains
	in.businessHours = b.BusinessHours
	ordered := make([]Policy, 0, len(b.Policies))
	for _, p := range b.Policies {
		// A scheduled policy outside its window is not in force (PRD 3.1).
		if p.Enabled && p.ActiveAt(in.At) {
			ordered = append(ordered, p)
		}
	}
	sort.SliceStable(ordered, func(i, j int) bool {
		if ordered[i].Order != ordered[j].Order {
			return ordered[i].Order < ordered[j].Order
		}
		return ordered[i].ID < ordered[j].ID
	})
	// Time-boxed overrides only ever raise a policy's verdict (override.go).
	ordered = withOverrides(b, ordered, in)

	var (
		winner     *Policy
		incident   bool
		watermark  bool
		severity   string
		suppressed *Policy
		ticket     string
		// waivedBy is each grant that removed a policy from the running,
		// with that policy's verdict, to decide GrantsUsed once the
		// outcome is known.
		waivedBy []grantWaiver
	)
	for i := range ordered {
		p := &ordered[i]
		if !p.Match.eval(in) {
			continue
		}
		if ex, ok := suppressedBy(*p, in); ok {
			// Remembered so a decision that ends at the default still says
			// which exception waived what: an exception that fires is exactly
			// what an auditor asks to see.
			if suppressed == nil {
				suppressed, ticket = p, ex.Ticket
			}
			continue
		}
		// An approved exception the device holds for this policy (grant.go)
		// waives it the same way, ahead of any override: an override is the
		// system tightening on its own, a grant is a person deciding.
		if g, ok := b.grantFor(*p, in); ok {
			if suppressed == nil {
				suppressed, ticket = p, g.ID
			}
			waivedBy = append(waivedBy, grantWaiver{id: g.ID, verdict: p.Action.Verdict})
			continue
		}
		if p.Action.CreateIncident {
			incident = true
		}
		if p.Action.Watermark {
			watermark = true
		}
		if severityRank(p.Severity) > severityRank(severity) {
			severity = p.Severity
		}
		// Strictly greater: an equally strict later policy does not displace
		// an earlier one, so order breaks the tie.
		if winner == nil || verdictRank(p.Action.Verdict) > verdictRank(winner.Action.Verdict) {
			winner = p
		}
	}

	if winner == nil {
		if suppressed != nil {
			v := defaultVerdict(b)
			return Decision{
				Verdict:         v,
				PolicyID:        suppressed.ID,
				PolicyVersion:   suppressed.Version,
				Matched:         false,
				ExceptionTicket: ticket,
				GrantsUsed:      grantsUsed(waivedBy, v),
			}
		}
		return Decision{Verdict: defaultVerdict(b)}
	}
	return Decision{
		GrantsUsed:         grantsUsed(waivedBy, winner.Action.Verdict),
		Verdict:            winner.Action.Verdict,
		PolicyID:           winner.ID,
		PolicyVersion:      winner.Version,
		Severity:           severity,
		Message:            winner.Action.Message,
		Evidence:           winner.Action.CaptureEvidence,
		Incident:           incident,
		NotifyUser:         winner.Action.NotifyUser,
		RedactContent:      winner.Action.RedactContent,
		Watermark:          watermark,
		SanitizeAttachment: winner.Action.SanitizeAttachment,
		Reasons:            winner.Action.Reasons,
		Matched:            true,
		PolicyName:         winner.Name,
		Instead:            winner.Action.Instead,
		ApprovedAITool:     winner.Action.ApprovedAITool,
		Translations:       winner.Action.Translations,
		PolicyLink:         winner.Action.PolicyLink,
		Detectors:          winner.Match.Detectors(),
	}
}

// grantWaiver is one grant that removed one policy from the running.
type grantWaiver struct {
	id      string
	verdict Verdict
}

// grantsUsed lists, once each, the grants whose waived policy was stricter
// than the verdict the decision ended with: the ones that permitted
// something. A grant waiving a policy no stricter than the outcome changed
// nothing and is not spent.
func grantsUsed(waived []grantWaiver, final Verdict) []string {
	var out []string
	for _, w := range waived {
		if verdictRank(w.verdict) <= verdictRank(final) {
			continue
		}
		dup := false
		for _, id := range out {
			if id == w.id {
				dup = true
				break
			}
		}
		if !dup {
			out = append(out, w.id)
		}
	}
	return out
}

// verdictRank orders verdicts from least to most restrictive.
func verdictRank(v Verdict) int {
	switch v {
	case Allow:
		return 0
	case Log:
		return 1
	case Warn:
		return 2
	case Justify:
		return 3
	case Approve, Pending:
		return 4
	case Encrypt:
		return 5
	case Quarantine:
		return 6
	case Block:
		return 7
	default:
		return 1 // unknown: no stronger than log, never able to win by typo
	}
}

// severityRank orders incident severities; empty ranks lowest.
func severityRank(s string) int {
	switch s {
	case "low":
		return 1
	case "medium":
		return 2
	case "high":
		return 3
	case "critical":
		return 4
	default:
		return 0
	}
}

func defaultVerdict(b *Bundle) Verdict {
	if b.DefaultVerdict == "" {
		return Log
	}
	return b.DefaultVerdict
}

func suppressedBy(p Policy, in Input) (Exception, bool) {
	for _, ex := range p.Exceptions {
		if !ex.active(in.At) {
			continue
		}
		if !ex.Subject.empty() && !ex.Subject.matches(in) {
			continue
		}
		if !ex.Device.empty() && !ex.Device.matches(in) {
			continue
		}
		if ex.Subject.empty() && ex.Device.empty() {
			continue // an exception scoped to nothing suppresses nothing
		}
		return ex, true
	}
	return Exception{}, false
}

// --- Condition evaluation -------------------------------------------------

func (c Condition) eval(in Input) bool {
	switch {
	case len(c.All) > 0:
		for _, sub := range c.All {
			if !sub.eval(in) {
				return false
			}
		}
		return true
	case len(c.Any) > 0:
		for _, sub := range c.Any {
			if sub.eval(in) {
				return true
			}
		}
		return false
	case c.Not != nil:
		return !c.Not.eval(in)
	case len(c.Channel) > 0:
		for _, ch := range c.Channel {
			if ch == in.Channel {
				return true
			}
		}
		return false
	case len(c.Operation) > 0:
		return containsFold(c.Operation, in.Operation)
	case c.Data != nil:
		return c.Data.matches(in)
	case c.Subject != nil:
		return c.Subject.matches(in)
	case c.Device != nil:
		return c.Device.matches(in)
	case c.Destination != nil:
		return c.Destination.matchesEncrypted(in)
	case c.Application != nil:
		return c.Application.matches(in)
	case c.Before != nil:
		// An input with no time cannot be said to be before anything.
		return !in.At.IsZero() && in.At.Before(*c.Before)
	case c.File != nil:
		return c.File.matches(in)
	case c.Print != nil:
		return c.Print.matches(in)
	case c.hasContext():
		return c.evalContext(in)
	}
	// An empty condition matches nothing. The alternative — matching
	// everything — turns a malformed policy into a fleet-wide block.
	return false
}

// Deadlines lists, oldest first, every instant at which one of these
// policies can decide differently with nothing changed but the time: each
// "before" in a match and each exception's expiry. A verdict cache that
// leaves Input.At out of its key keys on how many of them have passed.
func Deadlines(policies []Policy) []time.Time {
	var out []time.Time
	var walk func(c Condition)
	walk = func(c Condition) {
		if c.Before != nil {
			out = append(out, *c.Before)
		}
		for _, sub := range c.All {
			walk(sub)
		}
		for _, sub := range c.Any {
			walk(sub)
		}
		if c.Not != nil {
			walk(*c.Not)
		}
	}
	for _, p := range policies {
		walk(p.Match)
		out = append(out, p.scheduleDeadlines()...)
		for _, ex := range p.Exceptions {
			if ex.Expires != nil {
				out = append(out, *ex.Expires)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Before(out[j]) })
	return out
}

func (d DataCondition) matches(in Input) bool {
	if d.Label != "" && !strings.EqualFold(d.Label, in.Label) {
		return false
	}
	if d.Detector != "" {
		min := d.MinCount
		if min == 0 {
			min = 1
		}
		if in.Counts[d.Detector] < min {
			return false
		}
		if d.MinConfidence > 0 && in.Confidence[d.Detector] < d.MinConfidence {
			return false
		}
	}
	if d.Dataset != "" {
		// Absent from the map means the bundle carries no index by that name --
		// a policy naming a dataset that was deleted, or one that has not
		// reached this device yet. It does not match, which is the same
		// fail-open stance the rest of the evaluator takes.
		hit := in.Datasets[d.Dataset]
		min := d.MinRecords
		if min == 0 {
			min = 1
		}
		if hit.Records < min {
			return false
		}
	}
	if len(d.SourceDomains) > 0 && !anyDomainMatch(d.SourceDomains, in.SourceDomains) {
		// No recorded origin is not a match: an unknown source cannot be
		// said to be any particular one.
		return false
	}
	if d.Fingerprint != "" {
		// Same fail-open stance as Dataset above: absent from the map means
		// no scan hit for that name, which includes a fingerprint that was
		// deleted or has not reached this device yet.
		hit := in.Fingerprints[d.Fingerprint]
		min := d.MinSimilarity
		if min == 0 {
			min = fingerprint.DefaultMinSimilarity
		}
		if hit.Similarity < min {
			return false
		}
	}
	return d.Label != "" || d.Detector != "" || d.Dataset != "" || d.Fingerprint != "" ||
		len(d.SourceDomains) > 0
}

// matches reports whether the file's detected type, and whether its name
// disguises it, are what the selector asks for. Unknown never matches.
func (f FileSel) matches(in Input) bool {
	if len(f.TrueTypes) == 0 && f.Disguised == nil {
		return false
	}
	if len(f.TrueTypes) > 0 && !containsFold(f.TrueTypes, in.TrueType) {
		return false
	}
	if f.Disguised != nil {
		if in.Disguised == nil || *in.Disguised != *f.Disguised {
			return false
		}
	}
	return true
}

func (s *Subject) empty() bool {
	return s == nil || (len(s.Users) == 0 && len(s.Groups) == 0 && len(s.Departments) == 0)
}

func (s Subject) matches(in Input) bool {
	// The forms an endpoint reports (DOMAIN\name, a bare login,
	// name@domain) against addresses, under the workspace's mapping, failing
	// closed: see IdentityMatches.
	if usersMatch(s.Users, in.User, in.identityDomains) {
		return true
	}
	for _, g := range in.Groups {
		if containsFold(s.Groups, g) {
			return true
		}
	}
	return containsFold(s.Departments, in.Department)
}

func (d *DeviceSel) empty() bool {
	return d == nil || (len(d.IDs) == 0 && len(d.Tags) == 0 && len(d.OS) == 0)
}

func (d DeviceSel) matches(in Input) bool {
	if containsFold(d.IDs, in.DeviceID) {
		return true
	}
	for _, t := range in.DeviceTags {
		if containsFold(d.Tags, t) {
			return true
		}
	}
	return containsFold(d.OS, in.OS)
}

func (d DestinationSel) matches(in Input) bool {
	// Device targets match on their ids or serial, independent of any host
	// pattern the selector may also carry: a stick is not a site.
	if containsFold(d.USBVIDs, in.Destination.USBVID) ||
		containsFold(d.USBPIDs, in.Destination.USBPID) ||
		containsFold(d.Serials, in.Destination.Serial) {
		return true
	}

	// The host term: one of the selector's patterns against the destination's
	// host, or (for an email) against any of its recipients.
	hostHit := anyDomainMatch(d.Domains, []string{in.Destination.Domain}) ||
		anyDomainMatch(d.Domains, in.Destination.Recipients)

	kindHit := containsFold(d.Kinds, in.Destination.Kind)
	if len(d.Domains) == 0 {
		// No host patterns: a kind-only selector, matched on kind exactly as
		// before ("block removable media" names no host at all).
		return kindHit
	}
	// The selector names hosts, so it matches a host. A kind tag beside the
	// host list is a *narrowing* tag -- "these hosts, of this kind" -- not an
	// OR that widens the rule to every destination of that kind. This is what
	// a named group must mean when its domains and kind are inlined: the
	// "GenAI services" list matches its own hosts, not every external site an
	// administrator never named.
	return hostHit && (len(d.Kinds) == 0 || kindHit)
}

// matches reports whether the process behind an operation is one this selector
// names.
//
// The signature test refuses to decide when nobody checked. Before, Input.Signed
// was a plain bool that nothing ever set, so every observation arrived claiming
// to be unsigned: `signed: false` matched Excel, Outlook and Explorer alike, and
// `signed: true` matched nothing. The first of those is the dangerous one --
// a rule an administrator would reasonably write as "block unsigned
// applications" was a fleet-wide block wearing a narrow name.
//
// Unknown now fails the test rather than passing it. That is the same direction
// the rest of the evaluator leans (a dataset the bundle does not carry does not
// match) and the safe one for a selector that mostly appears in blocking rules:
// an unverifiable claim stops the rule, it does not widen it.
func processFile(name string) string {
	name = strings.TrimSpace(name)
	if i := strings.LastIndexAny(name, `/\`); i >= 0 {
		name = name[i+1:]
	}
	return name
}

func (a ApplicationSel) matches(in Input) bool {
	if a.Signed != nil {
		if in.Signed == nil || *a.Signed != *in.Signed {
			return false
		}
	}
	if a.Agent != nil {
		// An empty MCP list cannot prove anything. Treating "not listed" as
		// true would make agent:false match every process (N9).
		if len(in.MCPProcesses) == 0 {
			return false
		}
		listed := containsFold(in.MCPProcesses, processFile(in.Process))
		if *a.Agent != listed {
			return false
		}
	}
	if len(a.Processes) == 0 && len(a.Publishers) == 0 {
		return a.Signed != nil || a.Agent != nil
	}
	return containsFold(a.Processes, in.Process) || containsFold(a.Publishers, in.Publisher)
}

// DomainMatches is the endpoint's host-pattern matcher, exported for the
// server: the URL tester answers "does this group cover this URL" with the
// exact rule the evaluator applies, and a tester that used a looser rule
// would tell an administrator a group catches a destination the endpoint
// would let through.
//
// A single leading "*." wildcard is supported. "*.example.com" matches
// sub.example.com and example.com itself, which is what admins expect;
// "*.example.com" does not match e.example.com, the way a host pattern never
// does. An empty pattern or host matches nothing.
func DomainMatches(pattern, host string) bool {
	return domainMatch(pattern, host)
}

// domainMatch supports a single leading "*." wildcard. "*.example.com" matches
// sub.example.com and example.com itself, which is what admins expect.
func domainMatch(pattern, host string) bool {
	if pattern == "" || host == "" {
		return false
	}
	pattern, host = strings.ToLower(pattern), strings.ToLower(host)
	if suffix, ok := strings.CutPrefix(pattern, "*."); ok {
		return host == suffix || strings.HasSuffix(host, "."+suffix)
	}
	return pattern == host
}

func containsFold(list []string, v string) bool {
	if v == "" {
		return false
	}
	for _, s := range list {
		if strings.EqualFold(s, v) {
			return true
		}
	}
	return false
}
