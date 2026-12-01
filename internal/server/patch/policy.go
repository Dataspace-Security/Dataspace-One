package patch

import (
	"fmt"
	"strings"
	"time"
)

// DefaultDeadlines maps package severity to the default SLA window from vendor
// release to required install (7 / 30 / 60 / 90 days; G-17).
var DefaultDeadlines = map[string]time.Duration{
	"critical":  7 * 24 * time.Hour,
	"high":      30 * 24 * time.Hour,
	"important": 30 * 24 * time.Hour,
	"medium":    60 * 24 * time.Hour,
	"moderate":  60 * 24 * time.Hour,
	"low":       90 * 24 * time.Hour,
}

// DeadlineFor returns the configured severity deadline or the default SLA.
func (p Policy) DeadlineFor(severity string) time.Duration {
	sev := strings.ToLower(strings.TrimSpace(severity))
	if d, ok := p.Deadlines[sev]; ok && d > 0 {
		return d
	}
	return DefaultDeadlines[sev]
}

// ApprovalPolicy is the tenant's package-approval configuration loaded from
// patch_settings. A nil Deadline means no deadline for that severity.
type ApprovalPolicy struct {
	MinApprovers       int
	SeparationOfDuties bool
	DeadlineLow        *time.Duration
	DeadlineMedium     *time.Duration
	DeadlineHigh       *time.Duration
	DeadlineCritical   *time.Duration
}

// DefaultApprovalPolicy is what an unconfigured tenant reads: one approver at
// every severity, no separation of duties, no overrides (defaults 7/30/60/90d apply).
func DefaultApprovalPolicy() ApprovalPolicy {
	return ApprovalPolicy{MinApprovers: 1}
}

// Validate rejects impossible values.
func (a ApprovalPolicy) Validate() error {
	if a.MinApprovers < 1 || a.MinApprovers > 10 {
		return fmt.Errorf("min_approvers must be 1-10")
	}
	for _, d := range []*time.Duration{a.DeadlineLow, a.DeadlineMedium, a.DeadlineHigh, a.DeadlineCritical} {
		if d != nil && *d <= 0 {
			return fmt.Errorf("severity deadlines must be positive")
		}
	}
	return nil
}

// Wire returns the policy as it travels on the wire (hours for deadlines).
func (a ApprovalPolicy) Wire() ApprovalPolicyWire {
	w := ApprovalPolicyWire{MinApprovers: a.MinApprovers, SeparationOfDuties: a.SeparationOfDuties}
	if a.DeadlineLow != nil {
		d := int(a.DeadlineLow.Hours())
		w.DeadlineLow = &d
	}
	if a.DeadlineMedium != nil {
		d := int(a.DeadlineMedium.Hours())
		w.DeadlineMedium = &d
	}
	if a.DeadlineHigh != nil {
		d := int(a.DeadlineHigh.Hours())
		w.DeadlineHigh = &d
	}
	if a.DeadlineCritical != nil {
		d := int(a.DeadlineCritical.Hours())
		w.DeadlineCritical = &d
	}
	return w
}

// ToPolicy converts the wire payload (hours) to an ApprovalPolicy.
func (w ApprovalPolicyWire) ToPolicy() ApprovalPolicy {
	p := ApprovalPolicy{
		MinApprovers:       w.MinApprovers,
		SeparationOfDuties: w.SeparationOfDuties,
	}
	if p.MinApprovers == 0 {
		p.MinApprovers = 1
	}
	if w.DeadlineLow != nil {
		d := time.Duration(*w.DeadlineLow) * time.Hour
		p.DeadlineLow = &d
	}
	if w.DeadlineMedium != nil {
		d := time.Duration(*w.DeadlineMedium) * time.Hour
		p.DeadlineMedium = &d
	}
	if w.DeadlineHigh != nil {
		d := time.Duration(*w.DeadlineHigh) * time.Hour
		p.DeadlineHigh = &d
	}
	if w.DeadlineCritical != nil {
		d := time.Duration(*w.DeadlineCritical) * time.Hour
		p.DeadlineCritical = &d
	}
	return p
}

// ApprovalPolicyWire is what the approval policy travels as on every patch
// sync, so agents can surface the right "waiting for N approvals" UI.
type ApprovalPolicyWire struct {
	MinApprovers       int     `json:"min_approvers"`
	SeparationOfDuties bool    `json:"separation_of_duties"`
	DeadlineLow        *int    `json:"deadline_low_hours,omitempty"`
	DeadlineMedium     *int    `json:"deadline_medium_hours,omitempty"`
	DeadlineHigh       *int    `json:"deadline_high_hours,omitempty"`
	DeadlineCritical   *int    `json:"deadline_critical_hours,omitempty"`
}
