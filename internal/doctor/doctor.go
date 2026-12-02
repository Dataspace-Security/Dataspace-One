// Package doctor is the one check for the small faults that stop an agent
// or a download: a clock that disagrees with the network, a device
// certificate that is not valid yet, an agent service that was disabled,
// and a download site that does not answer.
//
// It repairs two of those. A disabled or stopped agent service is enabled
// and started. Automatic time is turned on when no time service is
// running. It does not set the clock by hand, and it does not issue
// certificates: a certificate that is genuinely not valid yet has to be
// reissued by the control plane.
package doctor

import (
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"time"
)

const (
	StateOK        = "ok"
	StateAttention = "attention"
	StateFailed    = "failed"
	StateFixed     = "fixed"

	RepairService = "service"
	RepairTime    = "time"

	// clockSlack is how far the machine may sit from a reference before
	// the difference is worth saying. A minute covers ordinary NTP jitter.
	clockSlack = time.Minute
)

// Finding is one line of the report.
type Finding struct {
	Name   string `json:"name"`
	State  string `json:"state"`
	Detail string `json:"detail"`
	Repair string `json:"repair,omitempty"`
}

// Facts is everything the checks need. The command gathers it; Assess
// only decides. A nil Service or Time means that check is not on this
// machine (an operator workstation with no agent installed).
type Facts struct {
	Now           time.Time
	Reference     time.Time
	ReferenceName string
	Leaf          *x509.Certificate
	HasIdentity   bool
	Service       *ServiceFact
	Time          *TimeFact
	Sites         []SiteFact
	// Repairs records a repair this run already attempted. A nil error
	// means the command succeeded.
	Repairs map[string]error
}

// ServiceFact is the agent service as the operating system reports it.
type ServiceFact struct {
	Installed bool
	Enabled   bool
	Active    bool
	Detail    string
}

// TimeFact says whether the machine is keeping time from the network.
// Masked means systemd-timesyncd was masked and nothing else is keeping time.
type TimeFact struct {
	Active bool
	Masked bool
}

// SiteFact is one download host, already probed.
type SiteFact struct {
	Host   string
	DNS    error
	TLS    error
	Status int
	Err    error
}

// Assess decides each finding. It does not touch the machine.
func Assess(f Facts) []Finding {
	var out []Finding
	if !f.Reference.IsZero() {
		out = append(out, clockFinding(f))
	}
	if f.HasIdentity || (f.Service != nil && f.Service.Installed) {
		out = append(out, certificateFinding(f))
	}
	if f.Service != nil && f.Service.Installed {
		out = append(out, serviceFinding(f))
	}
	if f.Time != nil {
		out = append(out, timeFinding(f))
	}
	for _, s := range f.Sites {
		out = append(out, siteFinding(s))
	}
	return out
}

func clockFinding(f Facts) Finding {
	off := f.Now.Sub(f.Reference)
	if off < 0 {
		off = -off
	}
	name := f.ReferenceName
	if name == "" {
		name = "the reference clock"
	}
	if off <= clockSlack {
		return Finding{Name: "clock", State: StateOK, Detail: "within a minute of " + name}
	}
	return Finding{
		Name:   "clock",
		State:  StateAttention,
		Detail: "this machine is about " + humanOffset(f.Now.Sub(f.Reference)) + " " + name + ". Turn on automatic time and let it catch up.",
		Repair: RepairTime,
	}
}

func certificateFinding(f Facts) Finding {
	if f.Leaf == nil {
		return Finding{Name: "certificate", State: StateAttention, Detail: "this machine has no device certificate. Enrol the agent."}
	}
	now := f.Now
	leaf := f.Leaf
	ref := f.Reference
	switch {
	case now.Before(leaf.NotBefore):
		if !ref.IsZero() && !ref.Before(leaf.NotBefore) && ref.Before(leaf.NotAfter) {
			return Finding{
				Name: "certificate", State: StateAttention, Repair: RepairTime,
				Detail: "the device certificate is not valid until " + leaf.NotBefore.UTC().Format(time.RFC3339) +
					" because this machine's clock is behind. Turn on automatic time.",
			}
		}
		return Finding{
			Name: "certificate", State: StateAttention,
			Detail: "the device certificate is not valid until " + leaf.NotBefore.UTC().Format(time.RFC3339) +
				". The control plane has to reissue it. This command does not sign certificates.",
		}
	case now.After(leaf.NotAfter):
		if !ref.IsZero() && !ref.Before(leaf.NotBefore) && ref.Before(leaf.NotAfter) {
			return Finding{
				Name: "certificate", State: StateAttention, Repair: RepairTime,
				Detail: "the device certificate looks expired because this machine's clock is ahead. Turn on automatic time.",
			}
		}
		return Finding{
			Name: "certificate", State: StateAttention,
			Detail: "the device certificate expired at " + leaf.NotAfter.UTC().Format(time.RFC3339) +
				". The agent asks the control plane for a new one on its next run.",
		}
	default:
		return Finding{
			Name: "certificate", State: StateOK,
			Detail: "valid until " + leaf.NotAfter.UTC().Format(time.RFC3339),
		}
	}
}

func serviceFinding(f Facts) Finding {
	s := f.Service
	base := Finding{Name: "service", Detail: s.Detail}
	if err, tried := f.Repairs[RepairService]; tried && err != nil {
		base.State = StateFailed
		base.Detail = "could not enable " + s.Detail + ": " + err.Error()
		return base
	}
	if s.Enabled && s.Active {
		state := StateOK
		if _, tried := f.Repairs[RepairService]; tried {
			state = StateFixed
		}
		base.State = state
		if base.Detail == "" {
			base.Detail = "running"
		}
		return base
	}
	if _, tried := f.Repairs[RepairService]; tried {
		base.State = StateAttention
		base.Detail = "enable was accepted, and the service is still not running"
		return base
	}
	base.State = StateAttention
	base.Repair = RepairService
	if !s.Enabled {
		base.Detail = "the agent service is disabled. Enable it and start it."
	} else {
		base.Detail = "the agent service is stopped. Start it."
	}
	return base
}

func timeFinding(f Facts) Finding {
	t := f.Time
	if err, tried := f.Repairs[RepairTime]; tried && err != nil {
		return Finding{Name: "time", State: StateFailed, Detail: "could not turn on automatic time: " + err.Error()}
	}
	if t.Active {
		state := StateOK
		detail := "automatic time is on"
		if _, tried := f.Repairs[RepairTime]; tried {
			state = StateFixed
			detail = "automatic time is on"
		}
		return Finding{Name: "time", State: state, Detail: detail}
	}
	if _, tried := f.Repairs[RepairTime]; tried {
		return Finding{
			Name: "time", State: StateAttention,
			Detail: "automatic time was turned on and the clock has not caught up yet",
		}
	}
	detail := "automatic time is off"
	if t.Masked {
		detail = "the time service is masked and nothing else is keeping time"
	}
	return Finding{Name: "time", State: StateAttention, Detail: detail, Repair: RepairTime}
}

func siteFinding(s SiteFact) Finding {
	name := "site " + s.Host
	var dns *net.DNSError
	if errors.As(s.DNS, &dns) || (s.Err != nil && errors.As(s.Err, &dns)) {
		return Finding{Name: name, State: StateFailed, Detail: "the name does not resolve"}
	}
	var ua x509Unknown
	if errors.As(s.TLS, &ua) || (s.Err != nil && errors.As(s.Err, &ua)) {
		return Finding{Name: name, State: StateAttention, Detail: "the TLS certificate is not trusted. A proxy may be inspecting this connection."}
	}
	if s.TLS != nil {
		return Finding{Name: name, State: StateFailed, Detail: "TLS failed: " + s.TLS.Error()}
	}
	if s.Status == 429 {
		return Finding{Name: name, State: StateAttention, Detail: "the site asked us to slow down (HTTP 429)"}
	}
	if s.Status >= 500 {
		return Finding{Name: name, State: StateFailed, Detail: fmt.Sprintf("the site failed the request (HTTP %d)", s.Status)}
	}
	if s.Status > 0 {
		return Finding{Name: name, State: StateOK, Detail: fmt.Sprintf("answered HTTP %d", s.Status)}
	}
	if s.Err != nil {
		return Finding{Name: name, State: StateFailed, Detail: s.Err.Error()}
	}
	return Finding{Name: name, State: StateFailed, Detail: "no answer"}
}

// x509Unknown is implemented by x509.UnknownAuthorityError. Declaring the
// method here keeps Assess from importing crypto/x509 for one errors.As.
type x509Unknown interface {
	error
	UnknownAuthority()
}

// UnknownAuthority marks a TLS error whose certificate was signed by an
// authority this process does not trust. Probe code wraps those errors
// with UnknownAuthorityError.
type UnknownAuthorityError struct{ Err error }

func (e UnknownAuthorityError) Error() string {
	if e.Err == nil {
		return "certificate signed by unknown authority"
	}
	return e.Err.Error()
}

func (e UnknownAuthorityError) Unwrap() error { return e.Err }

func (UnknownAuthorityError) UnknownAuthority() {}

func humanOffset(off time.Duration) string {
	dir := "ahead of"
	if off < 0 {
		dir = "behind"
		off = -off
	}
	off = off.Round(time.Minute)
	if off < time.Minute {
		off = time.Minute
	}
	h := int(off / time.Hour)
	m := int((off % time.Hour) / time.Minute)
	how := fmt.Sprintf("%d min", m)
	if h > 0 && m > 0 {
		how = fmt.Sprintf("%d h %d min", h, m)
	} else if h > 0 {
		how = fmt.Sprintf("%d h", h)
	}
	return how + " " + dir
}

// Bad reports whether the report should fail a command: anything still
// needing a person, or a repair that did not work.
func Bad(findings []Finding) bool {
	for _, f := range findings {
		if f.State == StateAttention || f.State == StateFailed {
			return true
		}
	}
	return false
}
