package compliance

import (
	"context"
	"fmt"
	"log/slog"
	"sort"
	"time"

	"github.com/google/uuid"
)

// Service evaluates the catalogue against a tenant.
type Service struct {
	registry *Registry
	log      *slog.Logger
}

func New(registry *Registry, log *slog.Logger) *Service {
	if log == nil {
		log = slog.Default()
	}
	return &Service{registry: registry, log: log}
}

// ControlStatus is one control and what the evidence says about it.
type ControlStatus struct {
	Ref         string   `json:"ref"`
	Title       string   `json:"title"`
	Requirement string   `json:"requirement"`
	Severity    Severity `json:"severity"`
	Note        string   `json:"note,omitempty"`

	Status Status `json:"status"`
	// Findings is the evidence, one per mapped probe. Always returned, including
	// for a satisfied control: "why do you believe this" is the question the
	// page exists to answer, and answering it only for failures would make the
	// green rows the untrustworthy ones.
	Findings []Finding `json:"findings"`
}

// FrameworkStatus is a framework and its controls.
type FrameworkStatus struct {
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Authority string          `json:"authority"`
	Controls  []ControlStatus `json:"controls"`
	Summary   Summary         `json:"summary"`
}

// Summary counts controls by outcome.
//
// Evidenced is deliberately not called "score". A percentage invites somebody
// to put it on a slide, and the only honest headline here is a fraction with
// its denominator visible: 14 of 24 evidenced, 6 manual, 4 gaps.
type Summary struct {
	Total     int `json:"total"`
	Satisfied int `json:"satisfied"`
	Gaps      int `json:"gaps"`
	Manual    int `json:"manual"`
	Unknown   int `json:"unknown"`
}

// Evaluate runs every probe the catalogue references and assembles the result.
//
// Probes are run once each and shared across the controls that cite them, which
// matters because several controls map to audit_chain_intact and re-verifying a
// hash chain per citation would turn a page load into a table scan per row.
func (s *Service) Evaluate(ctx context.Context, tenantID uuid.UUID) ([]FrameworkStatus, error) {
	results := s.runProbes(ctx, tenantID, neededProbes())

	out := make([]FrameworkStatus, 0, len(catalogue))
	for _, fw := range catalogue {
		status := FrameworkStatus{ID: fw.ID, Name: fw.Name, Authority: fw.Authority}

		for _, c := range fw.Controls {
			// Findings starts as an empty slice, not nil. A nil slice marshals
			// to JSON null, and a manual control has no findings by definition --
			// so every consumer would have to guard a field that is null only on
			// the rows that are already the hardest to reason about. The console
			// did not guard it, and the whole page went blank on the first DPDP
			// control nobody can evidence.
			cs := ControlStatus{
				Ref: c.Ref, Title: c.Title, Requirement: c.Requirement,
				Severity: c.Severity, Note: c.Note,
				Findings: []Finding{},
			}

			if len(c.Probes) == 0 {
				// Nothing maps to it, so the product cannot see it. Saying so
				// is the whole point; leaving it blank would read as passing.
				cs.Status = StatusManual
				status.Controls = append(status.Controls, cs)
				status.Summary.Total++
				status.Summary.Manual++
				continue
			}

			statuses := make([]Status, 0, len(c.Probes))
			for _, id := range c.Probes {
				f, ok := results[id]
				if !ok {
					// A control naming a probe that does not exist. Caught at
					// build time by TestEveryMappingNamesARealProbe, so reaching
					// here means the registry was assembled without it -- which
					// must not read as satisfied.
					f = Finding{ProbeID: id, Status: StatusUnknown,
						Summary:    "no probe is registered under this name",
						MeasuredAt: time.Now().UTC()}
				}
				cs.Findings = append(cs.Findings, f)
				statuses = append(statuses, f.Status)
			}
			cs.Status = worstOf(statuses)

			status.Controls = append(status.Controls, cs)
			status.Summary.Total++
			switch cs.Status {
			case StatusSatisfied:
				status.Summary.Satisfied++
			case StatusGap:
				status.Summary.Gaps++
			case StatusManual:
				status.Summary.Manual++
			default:
				status.Summary.Unknown++
			}
		}

		out = append(out, status)
	}
	return out, nil
}

// Gaps returns every failing control across all frameworks, worst first.
//
// The remediation list. A compliance officer opens the dashboard to see the
// score and works from this, so it is ordered by how much the gap costs rather
// than by which framework happened to be listed first -- and one product
// weakness usually shows up under several frameworks at once, which is worth
// seeing together.
func (s *Service) Gaps(ctx context.Context, tenantID uuid.UUID) ([]Gap, error) {
	frameworks, err := s.Evaluate(ctx, tenantID)
	if err != nil {
		return nil, err
	}

	rank := map[Severity]int{
		SeverityCritical: 0, SeverityHigh: 1, SeverityMedium: 2, SeverityLow: 3,
	}

	// Grouped by probe, not listed per control. One weakness -- no SIEM
	// destination, say -- fails controls under DPDP, RBI, ISO and PCI at once,
	// and a list that repeated it four times would read as four problems and
	// hide that fixing one thing clears all of them. The unit of work is the
	// probe; the controls are what it costs.
	byProbe := map[string]*Gap{}
	var order []string

	for _, fw := range frameworks {
		for _, c := range fw.Controls {
			if c.Status != StatusGap {
				continue
			}
			for _, f := range c.Findings {
				if f.Status != StatusGap {
					continue
				}
				g, seen := byProbe[f.ProbeID]
				if !seen {
					g = &Gap{ProbeID: f.ProbeID, Summary: f.Summary, Severity: c.Severity}
					byProbe[f.ProbeID] = g
					order = append(order, f.ProbeID)
				}
				// The worst severity any affected control assigns it. A finding
				// that is medium under ISO and critical under RBI is a critical
				// piece of work.
				if rank[c.Severity] < rank[g.Severity] {
					g.Severity = c.Severity
				}
				g.Controls = append(g.Controls, GapControl{
					Framework: fw.Name, Ref: c.Ref, Title: c.Title,
				})
			}
		}
	}

	gaps := make([]Gap, 0, len(order))
	for _, id := range order {
		gaps = append(gaps, *byProbe[id])
	}
	sort.SliceStable(gaps, func(i, j int) bool {
		if rank[gaps[i].Severity] != rank[gaps[j].Severity] {
			return rank[gaps[i].Severity] < rank[gaps[j].Severity]
		}
		// Then by how much it buys: the finding blocking six controls is worth
		// more of somebody's afternoon than the one blocking one.
		return len(gaps[i].Controls) > len(gaps[j].Controls)
	})
	return gaps, nil
}

// Gap is one failing check and every control it costs.
type Gap struct {
	ProbeID string `json:"probe_id"`
	Summary string `json:"summary"`
	// Severity is the worst any affected control assigns it.
	Severity Severity     `json:"severity"`
	Controls []GapControl `json:"controls"`
}

// GapControl is one control a gap is failing.
type GapControl struct {
	Framework string `json:"framework"`
	Ref       string `json:"ref"`
	Title     string `json:"title"`
}

// runProbes evaluates each probe once.
//
// A probe that errors becomes StatusUnknown rather than failing the whole
// evaluation: one broken query must not blank a page that has twenty other
// honest answers on it.
func (s *Service) runProbes(ctx context.Context, tenantID uuid.UUID, ids []string) map[string]Finding {
	out := make(map[string]Finding, len(ids))
	for _, id := range ids {
		probe, ok := s.registry.Get(id)
		if !ok {
			continue
		}
		f, err := probe.Run(ctx, tenantID)
		if err != nil {
			s.log.Warn("compliance probe failed", "probe", id, "err", err)
			f = Finding{
				ProbeID: id, Status: StatusUnknown,
				Summary:    fmt.Sprintf("this check could not be run: %v", err),
				MeasuredAt: time.Now().UTC(),
			}
		}
		out[id] = f
	}
	return out
}

// neededProbes is every probe id the catalogue references, deduplicated.
func neededProbes() []string {
	seen := map[string]bool{}
	var out []string
	for _, fw := range catalogue {
		for _, c := range fw.Controls {
			for _, id := range c.Probes {
				if !seen[id] {
					seen[id] = true
					out = append(out, id)
				}
			}
		}
	}
	sort.Strings(out)
	return out
}
