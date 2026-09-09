package policy

import (
	"sort"
	"strings"
	"time"
)

// Input is everything the evaluator may consider. It is assembled on the
// endpoint; the evaluator itself performs no I/O and no content inspection, so
// it is cheap, deterministic, and replayable against stored events — which is
// what makes policy simulation possible.
type Input struct {
	At          time.Time
	Channel     Channel
	Label       string
	LabelRank   int
	Counts      map[string]int
	Confidence  map[string]float64
	User        string
	Groups      []string
	Department  string
	DeviceID    string
	DeviceTags  []string
	OS          string
	Destination Destination
	Process     string
	Publisher   string
	Signed      bool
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
			Verdict:       p.Action.Verdict,
			PolicyID:      p.ID,
			PolicyVersion: p.Version,
			Severity:      p.Severity,
			Message:       p.Action.Message,
			Evidence:      p.Action.CaptureEvidence,
			Incident:      p.Action.CreateIncident,
			NotifyUser:    p.Action.NotifyUser,
			Matched:       true,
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
	return d.Label != "" || d.Detector != ""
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

func (a ApplicationSel) matches(in Input) bool {
	if a.Signed != nil && *a.Signed != in.Signed {
		return false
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
