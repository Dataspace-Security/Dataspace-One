package policy

import (
	"sort"
	"strings"
	"time"

	"github.com/dataspace-security/dlp/internal/fingerprint"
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
	// SanitizeAttachment mirrors Action.SanitizeAttachment on the policy that matched.
	SanitizeAttachment bool
	// Matched is empty when no policy matched and the bundle default applied.
	Matched bool
	// ExceptionTicket is set when a policy matched but an exception suppressed it.
	ExceptionTicket string
}

// Evaluate applies first-match-wins over the bundle's policies.
//
// First match rather than most-severe: it is easier to explain to a customer
// staring at a blocked file, and it makes exceptions behave the way admins
// expect. The cost is that order matters, which the console must make visible.
func Evaluate(b *Bundle, in Input) Decision {
	ordered := make([]Policy, 0, len(b.Policies))
	for _, p := range b.Policies {
		if p.Enabled {
			ordered = append(ordered, p)
		}
	}
	sort.SliceStable(ordered, func(i, j int) bool {
		if ordered[i].Order != ordered[j].Order {
			return ordered[i].Order < ordered[j].Order
		}
		return ordered[i].ID < ordered[j].ID
	})

	for _, p := range ordered {
		if !p.Match.eval(in) {
			continue
		}
		if ex, ok := suppressedBy(p, in); ok {
			// Record the suppression rather than silently continuing: an
			// exception that fires is exactly what an auditor asks to see.
			return Decision{
				Verdict:         defaultVerdict(b),
				PolicyID:        p.ID,
				PolicyVersion:   p.Version,
				Matched:         false,
				ExceptionTicket: ex.Ticket,
			}
		}
		return Decision{
			Verdict:            p.Action.Verdict,
			PolicyID:           p.ID,
			PolicyVersion:      p.Version,
			Severity:           p.Severity,
			Message:            p.Action.Message,
			Evidence:           p.Action.CaptureEvidence,
			Incident:           p.Action.CreateIncident,
			NotifyUser:         p.Action.NotifyUser,
			RedactContent:      p.Action.RedactContent,
			SanitizeAttachment: p.Action.SanitizeAttachment,
			Matched:            true,
		}
	}

	return Decision{Verdict: defaultVerdict(b)}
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
		return c.Destination.matches(in)
	case c.Application != nil:
		return c.Application.matches(in)
	}
	// An empty condition matches nothing. The alternative — matching
	// everything — turns a malformed policy into a fleet-wide block.
	return false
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
	return d.Label != "" || d.Detector != "" || d.Dataset != "" || d.Fingerprint != ""
}

func (s *Subject) empty() bool {
	return s == nil || (len(s.Users) == 0 && len(s.Groups) == 0 && len(s.Departments) == 0)
}

func (s Subject) matches(in Input) bool {
	if containsFold(s.Users, in.User) {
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
	if containsFold(d.Kinds, in.Destination.Kind) {
		return true
	}
	for _, pat := range d.Domains {
		if domainMatch(pat, in.Destination.Domain) {
			return true
		}
	}
	return containsFold(d.USBVIDs, in.Destination.USBVID) ||
		containsFold(d.USBPIDs, in.Destination.USBPID) ||
		containsFold(d.Serials, in.Destination.Serial)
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
func (a ApplicationSel) matches(in Input) bool {
	if a.Signed != nil {
		if in.Signed == nil || *a.Signed != *in.Signed {
			return false
		}
	}
	if len(a.Processes) == 0 && len(a.Publishers) == 0 {
		return a.Signed != nil
	}
	return containsFold(a.Processes, in.Process) || containsFold(a.Publishers, in.Publisher)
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
