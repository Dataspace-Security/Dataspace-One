package discovery

import (
	"sort"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// Counts are the PRD 33 headline numbers for a slice of the estate.
type Counts struct {
	// Known is every machine: enrolled, or discovered without an agent.
	Known int `json:"known"`
	// Protected: enrolled and with no coverage gap that needs action.
	Protected int `json:"protected"`
	// Unhealthy: enrolled, with at least one such gap.
	Unhealthy int `json:"unhealthy"`
	// NoAgent: discovered, matching no enrolled device, not dismissed.
	NoAgent int `json:"no_agent"`
	// DeployRequested is the part of NoAgent someone is installing on.
	DeployRequested int `json:"deploy_requested"`
	// CoveragePercent is enrolled / known; ProtectedPercent protected / known.
	// Both 100 for an empty estate, which has nothing uncovered.
	CoveragePercent  float64 `json:"coverage_percent"`
	ProtectedPercent float64 `json:"protected_percent"`
}

// Slice is one group's counts: an OS family, a department or a location.
type Slice struct {
	Name string `json:"name"`
	Counts
}

// Summary is the estate's coverage and its breakdowns.
type Summary struct {
	Total        Counts  `json:"total"`
	ByOS         []Slice `json:"by_os"`
	ByDepartment []Slice `json:"by_department"`
	ByLocation   []Slice `json:"by_location"`
}

// Summarize counts the estate. unhealthy names the enrolled devices that have
// an actionable coverage gap (coverage.Derive).
func Summarize(estate []store.EstateDevice, unhealthy map[uuid.UUID]bool) Summary {
	var s Summary
	byOS, byDept, byLoc := map[string]*Counts{}, map[string]*Counts{}, map[string]*Counts{}
	add := func(c *Counts, e store.EstateDevice) {
		c.Known++
		switch {
		case e.Enrolled && e.DeviceID != nil && unhealthy[*e.DeviceID]:
			c.Unhealthy++
		case e.Enrolled:
			c.Protected++
		default:
			c.NoAgent++
			if e.State == store.AssetDeployRequested {
				c.DeployRequested++
			}
		}
	}
	group := func(m map[string]*Counts, name string) *Counts {
		if name == "" {
			name = "Unassigned"
		}
		c, ok := m[name]
		if !ok {
			c = &Counts{}
			m[name] = c
		}
		return c
	}
	for _, e := range estate {
		add(&s.Total, e)
		add(group(byOS, OSFamily(e.OS)), e)
		add(group(byDept, e.Department), e)
		add(group(byLoc, e.Location), e)
	}
	finish(&s.Total)
	s.ByOS, s.ByDepartment, s.ByLocation = slices(byOS), slices(byDept), slices(byLoc)
	return s
}

func finish(c *Counts) {
	if c.Known == 0 {
		c.CoveragePercent, c.ProtectedPercent = 100, 100
		return
	}
	round := func(f float64) float64 { return float64(int(f*10+0.5)) / 10 }
	c.CoveragePercent = round(100 * float64(c.Protected+c.Unhealthy) / float64(c.Known))
	c.ProtectedPercent = round(100 * float64(c.Protected) / float64(c.Known))
}

// slices orders groups worst coverage first, then by size: the list is read
// as "where are we least covered".
func slices(m map[string]*Counts) []Slice {
	out := make([]Slice, 0, len(m))
	for name, c := range m {
		finish(c)
		out = append(out, Slice{Name: name, Counts: *c})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CoveragePercent != out[j].CoveragePercent {
			return out[i].CoveragePercent < out[j].CoveragePercent
		}
		if out[i].Known != out[j].Known {
			return out[i].Known > out[j].Known
		}
		return out[i].Name < out[j].Name
	})
	return out
}
