// Package detection finds and classifies sensitive data.
//
// This package is compiled into the endpoint agent, the server-side discovery
// scanner, and the policy simulator. There is exactly one implementation so that
// a rule behaves identically wherever it runs; see docs/adr/0001-language-and-stack.md.
package detection

import "fmt"

// Label is a classification level. Only Rank is meaningful to the policy
// evaluator, so tenants can define their own hierarchies without code changes.
type Label struct {
	Name string
	Rank int
}

var (
	Public           = Label{Name: "PUBLIC", Rank: 0}
	Internal         = Label{Name: "INTERNAL", Rank: 1}
	Confidential     = Label{Name: "CONFIDENTIAL", Rank: 2}
	Restricted       = Label{Name: "RESTRICTED", Rank: 3}
	HighlyRestricted = Label{Name: "HIGHLY_RESTRICTED", Rank: 4}
)

// Match is one detected instance of sensitive data.
//
// Value is never populated with the raw match. Redacted holds a masked form
// (e.g. "XXXX-XXXX-1234") and is only attached to an outbound event when the
// tenant has enabled evidence capture for the policy that fired.
type Match struct {
	Detector   string  `json:"detector"`
	Offset     int     `json:"offset"`
	Length     int     `json:"length"`
	Confidence float64 `json:"confidence"`
	Redacted   string  `json:"redacted,omitempty"`

	// Scratch fields the engine uses between scoring and overlap resolution.
	// Unexported so they cannot leak into an event: what the engine thought
	// while deciding is not evidence, and the wire format is a compatibility
	// surface we should not widen for bookkeeping.
	hasContext       bool
	hasCorroboration bool
	strength         float64
}

// Result is the outcome of scanning one piece of content.
type Result struct {
	Label      Label              `json:"label"`
	Matches    []Match            `json:"matches"`
	Counts     map[string]int     `json:"counts"`
	Confidence map[string]float64 `json:"confidence"`
	Truncated  bool               `json:"truncated"`
}

// Count returns how many matches of a detector were found.
func (r Result) Count(detector string) int { return r.Counts[detector] }

// Detector finds candidate matches of one data type in text.
//
// text is content, not necessarily prose: every shipped detector today is a
// *pattern matching a real text span, but nothing requires that -- a
// detector may instead judge the whole input as one unit (see macroDetector
// in macro.go, the first to do this) and report it as a single match with
// Offset 0, Length 0. The engine's context scoring and overlap resolution
// (engine.go's scoreContext and resolveOverlaps) both treat that as "the
// whole document," degrading harmlessly rather than requiring special-casing:
// a zero-length span never overlaps another match, and the context window
// and line it computes are simply a prefix of the input. Any future
// structural detector should use the same convention rather than inventing
// another one.
//
// Implementations must be safe for concurrent use and must not retain the input.
type Detector interface {
	// ID is the stable identifier referenced by policies. Never change one.
	ID() string
	// Find returns matches with base confidence set; the engine applies
	// context scoring afterwards.
	Find(text string) []Match
}

// Confidence constants matching docs/DETECTION.md §3. Base confidence is set by
// how strong the validator is, not by how much we like the detector.
const (
	ConfChecksum   = 0.75 // checksum- or cryptographically validated
	ConfStructural = 0.50 // structural validation only
	ConfKeyword    = 0.30 // keyword match only
)

// Registry holds the enabled detector set for a scan.
type Registry struct {
	byID map[string]Detector
	all  []Detector
}

func NewRegistry(detectors ...Detector) (*Registry, error) {
	r := &Registry{byID: make(map[string]Detector, len(detectors))}
	for _, d := range detectors {
		if _, dup := r.byID[d.ID()]; dup {
			return nil, fmt.Errorf("detection: duplicate detector id %q", d.ID())
		}
		r.byID[d.ID()] = d
		r.all = append(r.all, d)
	}
	return r, nil
}

// Default returns the built-in detector set.
func Default() *Registry {
	r, err := NewRegistry(builtinsWith(defaultTables())...)
	if err != nil {
		// Built-ins are compile-time constants; a duplicate is a programming error.
		panic(err)
	}
	return r
}

func (r *Registry) Get(id string) (Detector, bool) {
	d, ok := r.byID[id]
	return d, ok
}

func (r *Registry) IDs() []string {
	ids := make([]string, 0, len(r.all))
	for _, d := range r.all {
		ids = append(ids, d.ID())
	}
	return ids
}
