// Package compliance answers "are we meeting this control" from the system's
// own data.
//
// # Why this is not a checklist
//
// Every DLP product ships a compliance page and most of them are a table of
// controls with a checkbox beside each one. Somebody ticks the boxes during
// onboarding, the boxes stay ticked, and eighteen months later the page asserts
// a control that stopped holding the week after it was ticked. That page is
// worse than no page: it is a document an auditor will be shown, and it is
// wrong in the direction that flatters us.
//
// So nothing here is a claim anyone can type. A control's status is the result
// of a probe -- a named query against the tenant's live data -- and it is
// recomputed, not remembered. If the audit chain breaks on Tuesday, the control
// that rests on it is amber on Tuesday.
//
// # The honesty rule
//
// A DLP product cannot attest to most of a security framework. It knows nothing
// about who has keys to the data centre, whether the board reviewed the incident
// policy, or how quickly HR revokes a leaver's access. Those controls are
// StatusManual, and StatusManual is never counted as satisfied anywhere in this
// package.
//
// That distinction is the whole value. A page saying "we can evidence 31 of 94
// controls, here is which 31 and here is the query behind each" is something a
// bank's compliance officer can actually use. A page saying "94/94 green" gets
// them fired.
package compliance

import (
	"context"
	"time"

	"github.com/google/uuid"
)

// Status is what a probe concluded.
type Status string

const (
	// StatusSatisfied means the probe ran against real data and the control
	// holds right now.
	StatusSatisfied Status = "satisfied"

	// StatusGap means the probe ran and the control does not hold. This is the
	// useful outcome: it names something a customer can go and fix.
	StatusGap Status = "gap"

	// StatusManual means the product cannot see whether this control holds and
	// is not going to pretend otherwise. Physical security, staff training,
	// board oversight. Never counted as satisfied.
	StatusManual Status = "manual"

	// StatusUnknown means the probe itself failed -- a query errored, a
	// dependency was unavailable. Deliberately distinct from a gap: "we checked
	// and it is broken" and "we could not check" are different sentences, and
	// collapsing them would let an outage read as a compliance failure or, far
	// worse, the reverse.
	StatusUnknown Status = "unknown"
)

// Severity of a gap, for ordering the remediation list.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
)

// Finding is one probe's answer.
type Finding struct {
	ProbeID string `json:"probe_id"`
	Status  Status `json:"status"`
	// Summary is a sentence a compliance officer can paste into a report. It
	// states the measurement, not the verdict: "3 of 40 devices have not
	// reported in 14 days", not "device coverage is inadequate".
	Summary string `json:"summary"`
	// Detail carries the numbers behind Summary so the console can show the
	// working and an export can be re-derived rather than trusted.
	Detail     map[string]any `json:"detail,omitempty"`
	MeasuredAt time.Time      `json:"measured_at"`
}

// Probe is one evaluable claim about a tenant.
//
// Deliberately narrow: it reads and returns a finding. A probe that could
// change anything would be a compliance page that fixes its own score.
type Probe interface {
	// ID is stable and referenced by the control catalogue. Renaming one
	// orphans every mapping that names it, which TestEveryMappingNamesARealProbe
	// catches at build time rather than as a blank column in production.
	ID() string
	// Question is what this probe answers, phrased as the auditor would ask it.
	Question() string
	// Run measures. An error means StatusUnknown, never StatusGap.
	Run(ctx context.Context, tenantID uuid.UUID) (Finding, error)
}

// Registry holds the probes a deployment can run.
type Registry struct {
	probes map[string]Probe
	order  []string
}

func NewRegistry(probes ...Probe) *Registry {
	r := &Registry{probes: make(map[string]Probe, len(probes))}
	for _, p := range probes {
		if _, dup := r.probes[p.ID()]; dup {
			// Two probes under one id would make a control's status depend on
			// registration order, which is not a thing anybody should have to
			// reason about.
			panic("compliance: duplicate probe id " + p.ID())
		}
		r.probes[p.ID()] = p
		r.order = append(r.order, p.ID())
	}
	return r
}

func (r *Registry) Get(id string) (Probe, bool) {
	p, ok := r.probes[id]
	return p, ok
}

// IDs returns every registered probe id, in registration order.
func (r *Registry) IDs() []string {
	out := make([]string, len(r.order))
	copy(out, r.order)
	return out
}

// worstOf reduces a control's probe findings to one status.
//
// The ordering is deliberately pessimistic, and StatusManual outranks
// StatusSatisfied rather than being averaged away with it: a control that is
// half-evidenced and half-unverifiable is not satisfied, it is partly
// unverifiable, and a compliance officer needs to know which half.
func worstOf(statuses []Status) Status {
	rank := map[Status]int{
		StatusSatisfied: 0,
		StatusManual:    1,
		StatusUnknown:   2,
		StatusGap:       3,
	}
	worst := StatusSatisfied
	for _, s := range statuses {
		if rank[s] > rank[worst] {
			worst = s
		}
	}
	return worst
}
