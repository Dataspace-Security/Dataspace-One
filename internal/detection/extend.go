package detection

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Extending the built-in detector set with data.
//
// # The problem this solves
//
// The private edition is installed inside a bank, frequently on a network with
// no route out, and then it stays there. Meanwhile the things it detects keep
// moving: a new payments provider launches and its UPI handles are simply not
// recognised, a bank's remittance advices start spelling "beneficiary a/c"
// where the term list says "account", a cloud vendor changes the prefix on its
// API tokens. Every one of those is a data change, and until now the only way
// to deliver one was a new binary -- which in a bank is a change-management
// process measured in months. Detection quietly degrades in the meantime, and
// the deployment cannot tell that it has.
//
// # What may be data, and what may not
//
// The split is not arbitrary. A detector in this package is a candidate regex,
// a validator, and a set of context terms. The regex and the terms are data.
// The validator is not: Verhoeff, Luhn, the GSTIN check digit and the IFSC rules
// are algorithms, and an algorithm delivered as data is a plugin system, which
// is a different and much larger decision than this one.
//
// So a content pack may add context terms, add entries to a lookup table, tune
// the confidence knobs, and define new detectors that validate *structurally* --
// by shape alone. It may not define a new checksum. A detector needing one still
// needs a release, and saying so is better than pretending otherwise.
//
// # Why a data-defined regex is safe here and would not be elsewhere
//
// Go's regexp is RE2: no backtracking, linear time in the length of the input,
// by construction. The usual objection to letting a regex arrive as data -- that
// a pattern like (a+)+$ turns one document into a hung endpoint -- does not
// apply. That is load-bearing, because these patterns run on every file on
// every laptop in the fleet. On a PCRE-style engine this whole mechanism would
// need a complexity budget and a timeout; here it needs a length cap and a
// compile check.

// Extension is the data-only part of a detector set: everything a signed content
// pack is allowed to carry.
type Extension struct {
	// Terms adds context terms to an existing detector, by id. Context terms
	// raise confidence when they appear near a match; adding one never makes a
	// detector match text it would not have matched before.
	Terms map[string][]string `json:"terms,omitempty"`

	// Tables adds entries to a named lookup table a validator consults. See
	// TableUPIHandles.
	Tables map[string][]string `json:"tables,omitempty"`

	// Patterns defines new structural detectors.
	Patterns []PatternSpec `json:"patterns,omitempty"`
}

// Named lookup tables a content pack may add to. A closed set, because a table
// only exists if a validator reads it, and validators are code.
const (
	// TableUPIHandles is the set of live UPI payment-service-provider handles --
	// the part after the @ in a virtual payment address. New providers launch;
	// this is the canonical example of content that changes without any
	// algorithm changing.
	TableUPIHandles = "upi_handles"
)

// Limits on what a pack may contain. Not security boundaries -- the pack is
// signed, so its contents are ours -- but a mis-generated pack should fail at
// the vendor rather than on a fleet.
const (
	MaxPatterns     = 64
	MaxRegexLength  = 512
	MaxTermsPerList = 256
	MaxTableEntries = 4096

	// CustomPrefix starts every tenant-defined detector id, so it can never
	// collide with a built-in or a pack's.
	CustomPrefix = "custom_"
	// MaxCustomDetectors bounds a tenant's own detectors (With), on top of
	// a pack's MaxPatterns.
	MaxCustomDetectors = 100
	// MaxKeywords and MaxKeywordLength bound one keyword detector.
	MaxKeywords      = 500
	MaxKeywordLength = 120
)

// With returns a copy of the extension with a tenant's own detectors added:
// a vendor pack and an organisation's detectors are one set on the endpoint.
func (e Extension) With(custom []PatternSpec) Extension {
	out := e
	out.Patterns = append(append([]PatternSpec{}, e.Patterns...), custom...)
	return out
}

// PatternSpec is a detector defined entirely by data: a shape, some terms, and
// the confidence knobs. No validator, which is exactly what limits it to
// structural confidence.
type PatternSpec struct {
	ID    string `json:"id"`
	Regex string `json:"regex,omitempty"`

	// Keywords is the alternative to Regex for a detector that is a list of
	// words or phrases -- project code names, deal names, a document
	// marking. Matched as whole words, case-insensitively. Exactly one of
	// Regex and Keywords is set.
	Keywords []string `json:"keywords,omitempty"`

	// Label raises the content's classification when this detector matches:
	// "CONFIDENTIAL" or "RESTRICTED", or empty for none. How a tenant says
	// "anything mentioning Project Falcon is restricted".
	Label string `json:"label,omitempty"`

	// Base confidence. Capped at ConfStructural: without a validator there is
	// nothing to justify a checksum-grade score, and letting a pack claim one
	// would let a content update silently promote guesses into blocked
	// transfers.
	Base float64 `json:"base,omitempty"`

	Context []string `json:"context,omitempty"`

	// RequireEvidence drops a match that has nothing going for it but its shape.
	// Strongly recommended for anything structural; see the PAN and IFSC
	// detectors for why.
	RequireEvidence bool `json:"require_evidence,omitempty"`

	MinCluster int `json:"min_cluster,omitempty"`

	// CorroboratedBy names existing detectors whose presence nearby is evidence
	// for this one.
	CorroboratedBy []string `json:"corroborated_by,omitempty"`

	// Redact names the masking strategy for stored evidence, from a fixed set.
	// Required: a detector that does not say how to mask its matches would
	// otherwise default to retaining them in full, which for this product is the
	// one unacceptable default.
	Redact string `json:"redact"`
}

// Redaction strategies a pack may name.
const (
	RedactAll        = "mask_all"
	RedactAllButLast = "mask_all_but_last_" // suffixed with a digit count
)

// tables are the lookup sets the built-in validators consult. Passed in rather
// than read from package state, so that extending them produces a new detector
// set instead of mutating the one other scans are using.
type tables struct {
	upiHandles map[string]bool
}

func defaultTables() tables {
	t := tables{upiHandles: make(map[string]bool, len(defaultUPIHandles))}
	for h := range defaultUPIHandles {
		t.upiHandles[h] = true
	}
	return t
}

// Extend builds a registry from the built-ins plus an extension.
//
// It returns a new registry and never mutates an existing one: a scan in flight
// keeps the detector set it started with, and swapping content is a pointer
// swap rather than a lock.
//
// Every reference a pack makes is checked. An extension naming a detector that
// does not exist is an error, not a no-op -- a typo that silently adds terms to
// nothing is precisely how a deployment ends up believing it has content it does
// not have.
func Extend(e Extension) (*Registry, error) {
	if err := e.Validate(); err != nil {
		return nil, err
	}

	t := defaultTables()
	for name, entries := range e.Tables {
		switch name {
		case TableUPIHandles:
			for _, entry := range entries {
				t.upiHandles[strings.ToLower(strings.TrimSpace(entry))] = true
			}
		default:
			return nil, fmt.Errorf("detection: unknown lookup table %q", name)
		}
	}

	detectors := builtinsWith(t)
	byID := make(map[string]*pattern, len(detectors))
	for _, d := range detectors {
		if p, ok := d.(*pattern); ok {
			byID[p.id] = p
		}
	}

	for id, terms := range e.Terms {
		p, ok := byID[id]
		if !ok {
			return nil, fmt.Errorf("detection: extension adds terms to unknown detector %q", id)
		}
		for _, term := range terms {
			term = strings.ToLower(strings.TrimSpace(term))
			if term == "" || slices.Contains(p.context, term) {
				continue
			}
			p.context = append(p.context, term)
		}
	}

	for _, spec := range e.Patterns {
		if _, exists := byID[spec.ID]; exists {
			// Redefining a built-in from data would put the two sources of truth
			// for one detector id in different places, and make "why does this
			// behave differently here" unanswerable from the code alone.
			return nil, fmt.Errorf("detection: extension redefines built-in detector %q", spec.ID)
		}
		p, err := spec.build()
		if err != nil {
			return nil, err
		}
		byID[spec.ID] = p
		detectors = append(detectors, p)
	}

	return NewRegistry(detectors...)
}

// Validate checks an extension is coherent, without building anything. Used at
// signing time so a broken pack fails on the vendor's machine.
func (e Extension) Validate() error {
	// A pack's own patterns and a tenant's (With, ids prefixed "custom_")
	// are limited separately.
	var packN, customN int
	for _, p := range e.Patterns {
		if strings.HasPrefix(p.ID, CustomPrefix) {
			customN++
		} else {
			packN++
		}
	}
	if packN > MaxPatterns {
		return fmt.Errorf("detection: %d patterns, limit is %d", packN, MaxPatterns)
	}
	if customN > MaxCustomDetectors {
		return fmt.Errorf("detection: %d custom detectors, limit is %d", customN, MaxCustomDetectors)
	}
	for id, terms := range e.Terms {
		if len(terms) > MaxTermsPerList {
			return fmt.Errorf("detection: %d terms for %q, limit is %d", len(terms), id, MaxTermsPerList)
		}
	}
	for name, entries := range e.Tables {
		if name != TableUPIHandles {
			return fmt.Errorf("detection: unknown lookup table %q", name)
		}
		if len(entries) > MaxTableEntries {
			return fmt.Errorf("detection: %d entries for table %q, limit is %d",
				len(entries), name, MaxTableEntries)
		}
	}
	seen := map[string]bool{}
	for _, spec := range e.Patterns {
		if seen[spec.ID] {
			return fmt.Errorf("detection: extension defines %q twice", spec.ID)
		}
		seen[spec.ID] = true
		if _, err := spec.build(); err != nil {
			return err
		}
	}
	return nil
}

// IsEmpty reports whether the extension would change anything.
func (e Extension) IsEmpty() bool {
	return len(e.Terms) == 0 && len(e.Tables) == 0 && len(e.Patterns) == 0
}

func (s PatternSpec) build() (*pattern, error) {
	if !validDetectorID(s.ID) {
		return nil, fmt.Errorf("detection: %q is not a usable detector id "+
			"(lowercase letters, digits and underscores)", s.ID)
	}
	source := s.Regex
	switch {
	case s.Regex != "" && len(s.Keywords) > 0:
		return nil, fmt.Errorf("detection: %s: give a regex or keywords, not both", s.ID)
	case len(s.Keywords) > 0:
		kw, err := keywordRegex(s.Keywords)
		if err != nil {
			return nil, fmt.Errorf("detection: %s: %w", s.ID, err)
		}
		source = kw
	case s.Regex == "":
		return nil, fmt.Errorf("detection: %s: give a regex or a list of keywords", s.ID)
	case len(s.Regex) > MaxRegexLength:
		return nil, fmt.Errorf("detection: %s: regex is %d bytes, limit is %d",
			s.ID, len(s.Regex), MaxRegexLength)
	}
	label, err := labelFor(s.Label)
	if err != nil {
		return nil, fmt.Errorf("detection: %s: %w", s.ID, err)
	}
	re, err := regexp.Compile(source)
	if err != nil {
		return nil, fmt.Errorf("detection: %s: %w", s.ID, err)
	}
	// A pattern that matches the empty string matches everywhere, which on a
	// fleet means every file producing matches without bound.
	if re.MatchString("") {
		return nil, fmt.Errorf("detection: %s: regex matches the empty string", s.ID)
	}

	base := s.Base
	if base == 0 {
		base = ConfStructural
	}
	if base > ConfStructural {
		return nil, fmt.Errorf("detection: %s: base confidence %.2f exceeds %.2f; "+
			"a detector with no validator cannot claim checksum-grade confidence",
			s.ID, base, ConfStructural)
	}
	if base < 0 {
		return nil, fmt.Errorf("detection: %s: negative base confidence", s.ID)
	}

	redact, err := redactorFor(s.Redact)
	if err != nil {
		return nil, fmt.Errorf("detection: %s: %w", s.ID, err)
	}

	terms := make([]string, 0, len(s.Context))
	for _, term := range s.Context {
		if term = strings.ToLower(strings.TrimSpace(term)); term != "" {
			terms = append(terms, term)
		}
	}

	return &pattern{
		id:        s.ID,
		candidate: re,
		// No validator, deliberately. This is the whole boundary between what a
		// content pack can express and what needs a release.
		validate:        nil,
		base:            base,
		context:         terms,
		requireEvidence: s.RequireEvidence,
		corroboratedBy:  slices.Clone(s.CorroboratedBy),
		minCluster:      s.MinCluster,
		redact:          redact,
		label:           label,
	}, nil
}

// keywordRegex compiles a keyword list into one case-insensitive pattern of
// whole words. A word boundary is only asserted at an end that is a word
// character: "c++" has none after its last "+", and a boundary there would never
// match.
func keywordRegex(keywords []string) (string, error) {
	if len(keywords) > MaxKeywords {
		return "", fmt.Errorf("%d keywords, limit is %d", len(keywords), MaxKeywords)
	}
	alts := make([]string, 0, len(keywords))
	for _, k := range keywords {
		k = strings.TrimSpace(k)
		if k == "" {
			return "", fmt.Errorf("an empty keyword matches everywhere")
		}
		if len(k) > MaxKeywordLength {
			return "", fmt.Errorf("keyword %q is longer than %d characters", k[:20]+"...", MaxKeywordLength)
		}
		q := regexp.QuoteMeta(k)
		// Any run of whitespace in a phrase matches any run in the text: a
		// line break inside "Project\nFalcon" is still the phrase.
		q = strings.Join(strings.Fields(q), `\s+`)
		if isWordByte(k[0]) {
			q = `\b` + q
		}
		if isWordByte(k[len(k)-1]) {
			q += `\b`
		}
		alts = append(alts, q)
	}
	return "(?i)(?:" + strings.Join(alts, "|") + ")", nil
}

// labelFor resolves a detector's label. Empty means the detector does not
// raise one. HIGHLY_RESTRICTED is only returned when the detector names it.
func labelFor(name string) (*Label, error) {
	switch strings.ToUpper(strings.TrimSpace(name)) {
	case "":
		return nil, nil
	case Confidential.Name:
		l := Confidential
		return &l, nil
	case Restricted.Name:
		l := Restricted
		return &l, nil
	case HighlyRestricted.Name:
		l := HighlyRestricted
		return &l, nil
	}
	return nil, fmt.Errorf("label %q is not CONFIDENTIAL, RESTRICTED, or HIGHLY_RESTRICTED", name)
}

// redactorFor resolves a named masking strategy. A fixed set rather than a
// format string: the one thing a detector must never be able to express is
// "keep the match as it is".
func redactorFor(name string) (func(string) string, error) {
	switch {
	case name == RedactAll:
		return maskAll, nil
	case strings.HasPrefix(name, RedactAllButLast):
		n := strings.TrimPrefix(name, RedactAllButLast)
		switch n {
		case "2":
			return maskAllButLast(2), nil
		case "4":
			return maskAllButLast(4), nil
		case "6":
			return maskAllButLast(6), nil
		}
		return nil, fmt.Errorf("redaction %q keeps an unsupported number of characters", name)
	case name == "":
		return nil, fmt.Errorf("no redaction strategy named; every detector must say how its " +
			"matches are masked")
	}
	return nil, fmt.Errorf("unknown redaction strategy %q", name)
}

func validDetectorID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for _, r := range id {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_') {
			return false
		}
	}
	return true
}
