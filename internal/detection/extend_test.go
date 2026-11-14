package detection_test

import (
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/detection"
)

// Extending the detector set with data.
//
// The tests that matter here are not "does an extension apply" but the two
// boundaries: what a pack is allowed to express, and what it must be refused
// for. A content pack runs on every endpoint in the fleet, so the interesting
// question is always what it cannot do.

func scan(t *testing.T, r *detection.Registry, text string) detection.Result {
	t.Helper()
	opt := detection.DefaultOptions()
	opt.MinConfidence = 0
	return r.Scan(text, opt)
}

// The concrete case the whole feature exists for: a payments provider launches,
// and until this its handles were simply not recognised.
func TestANewUPIHandleIsRecognisedWithoutARelease(t *testing.T) {
	const vpa = "ramesh.kumar@newpsp"

	if got := scan(t, detection.Default(), "pay to "+vpa).Count("upi_vpa"); got != 0 {
		t.Fatalf("precondition: the built-in set already knows @newpsp (%d matches)", got)
	}

	r, err := detection.Extend(detection.Extension{
		Tables: map[string][]string{detection.TableUPIHandles: {"newpsp"}},
	})
	if err != nil {
		t.Fatalf("extend: %v", err)
	}
	if got := scan(t, r, "pay to "+vpa).Count("upi_vpa"); got != 1 {
		t.Fatalf("after the content update: %d matches, want 1", got)
	}
}

// Extending must not mutate the set anything else is using. Scans run
// concurrently and a content swap is a pointer swap, not a lock.
func TestExtendingDoesNotDisturbTheDefaultSet(t *testing.T) {
	base := detection.Default()

	if _, err := detection.Extend(detection.Extension{
		Tables: map[string][]string{detection.TableUPIHandles: {"newpsp"}},
		Terms:  map[string][]string{"pan": {"permanent account number card"}},
	}); err != nil {
		t.Fatalf("extend: %v", err)
	}

	if got := scan(t, base, "pay to ramesh@newpsp").Count("upi_vpa"); got != 0 {
		t.Fatalf("the default set was mutated by an extension (%d matches)", got)
	}
	// And a second Default is still clean.
	if got := scan(t, detection.Default(), "pay to ramesh@newpsp").Count("upi_vpa"); got != 0 {
		t.Fatalf("Default() is contaminated (%d matches)", got)
	}
}

// Terms raise confidence; they never make a detector match text it would
// otherwise have ignored. Worth pinning, because "add a term" is the change an
// operator will make most often and the one they will assume is safe.
func TestAddingATermRaisesConfidenceWithoutWideningTheMatch(t *testing.T) {
	const text = "beneficiary particulars: ABCPE1234F"

	before := scan(t, detection.Default(), text)
	r, err := detection.Extend(detection.Extension{
		Terms: map[string][]string{"pan": {"beneficiary"}},
	})
	if err != nil {
		t.Fatalf("extend: %v", err)
	}
	after := scan(t, r, text)

	if after.Count("pan") < before.Count("pan") {
		t.Fatalf("adding a term lost matches: %d then %d", before.Count("pan"), after.Count("pan"))
	}
	if after.Count("pan") == 0 {
		t.Fatal("the new term did not bring the match in")
	}
}

func TestANewStructuralDetectorFinds(t *testing.T) {
	r, err := detection.Extend(detection.Extension{
		Patterns: []detection.PatternSpec{{
			ID:      "acme_api_token",
			Regex:   `\bacme_[a-z]{2}_[A-Za-z0-9]{24}\b`,
			Context: []string{"token", "secret", "acme"},
			Redact:  detection.RedactAll,
		}},
	})
	if err != nil {
		t.Fatalf("extend: %v", err)
	}

	res := scan(t, r, "acme token: acme_pr_AbCdEfGhIjKlMnOpQrStUvWx")
	if res.Count("acme_api_token") != 1 {
		t.Fatalf("%d matches, want 1", res.Count("acme_api_token"))
	}
	// And the evidence is masked, which is the whole point of requiring a
	// strategy rather than defaulting to one.
	for _, m := range res.Matches {
		if strings.Contains(m.Redacted, "AbCdEfGh") {
			t.Fatalf("the match is retained in the clear: %q", m.Redacted)
		}
	}
}

// A detector with no validator cannot claim checksum-grade confidence. Letting
// it would mean a content update silently promoting guesses into blocked
// transfers on a fleet running in enforce mode.
func TestAPatternCannotClaimChecksumConfidence(t *testing.T) {
	_, err := detection.Extend(detection.Extension{
		Patterns: []detection.PatternSpec{{
			ID: "overclaimer", Regex: `\bXX[0-9]{6}\b`,
			Base: detection.ConfChecksum, Redact: detection.RedactAll,
		}},
	})
	if err == nil {
		t.Fatal("a validator-less pattern was allowed checksum confidence")
	}
	if !strings.Contains(err.Error(), "validator") {
		t.Fatalf("the error does not explain why: %v", err)
	}
}

// Every detector must say how its matches are masked. This product retains
// evidence of what it found; a detector that did not name a strategy would keep
// the match in full, which is the one default that is never acceptable here.
func TestAPatternMustNameARedactionStrategy(t *testing.T) {
	_, err := detection.Extend(detection.Extension{
		Patterns: []detection.PatternSpec{{ID: "unmasked", Regex: `\bZZ[0-9]{6}\b`}},
	})
	if err == nil {
		t.Fatal("a detector with no redaction strategy was accepted")
	}
	if _, err := detection.Extend(detection.Extension{
		Patterns: []detection.PatternSpec{{
			ID: "bad_strategy", Regex: `\bZZ[0-9]{6}\b`, Redact: "keep_everything",
		}},
	}); err == nil {
		t.Fatal("an unknown redaction strategy was accepted")
	}
}

// A typo must be an error, not a no-op. A pack that silently adds terms to
// nothing is how a deployment ends up believing it has content it does not have
// -- the exact failure this whole mechanism exists to prevent.
func TestReferencesToThingsThatDoNotExistAreRefused(t *testing.T) {
	for name, e := range map[string]detection.Extension{
		"unknown detector": {Terms: map[string][]string{"aadhar_typo": {"x"}}},
		"unknown table":    {Tables: map[string][]string{"bank_codes": {"x"}}},
	} {
		if _, err := detection.Extend(e); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Redefining a built-in from data would put two sources of truth for one
// detector id in different places.
//
// The registry's own duplicate-id check is the backstop and catches this on its
// own -- mutation testing established that by removing the explicit guard and
// watching the pack still be refused. What the guard adds is the sentence an
// operator reads: "extension redefines built-in detector aadhaar" says what to
// do about it, where "duplicate detector id" leaves them looking for a second
// pack. So that is what this test pins.
func TestAPackCannotRedefineABuiltIn(t *testing.T) {
	_, err := detection.Extend(detection.Extension{
		Patterns: []detection.PatternSpec{{
			ID: "aadhaar", Regex: `\b\d{12}\b`, Redact: detection.RedactAll,
		}},
	})
	if err == nil {
		t.Fatal("a pack redefined the aadhaar detector")
	}
	if !strings.Contains(err.Error(), "redefines built-in") {
		t.Fatalf("the error does not tell the author what they did: %v", err)
	}
}

// RE2 means a data-defined regex cannot hang an endpoint by backtracking, which
// is why this mechanism is safe at all. What it can still do is match
// everywhere.
func TestAPatternMatchingTheEmptyStringIsRefused(t *testing.T) {
	for _, re := range []string{`a*`, `(?:)`, `\b*`, `x?`} {
		_, err := detection.Extend(detection.Extension{
			Patterns: []detection.PatternSpec{{
				ID: "everywhere", Regex: re, Redact: detection.RedactAll,
			}},
		})
		if err == nil {
			t.Errorf("regex %q was accepted and matches everywhere", re)
		}
	}
}

// The classic catastrophic-backtracking pattern. It is accepted, because on RE2
// it is linear and harmless -- and this test exists to record that the reason it
// is accepted is the engine, not an oversight. On a PCRE-style engine this
// mechanism would need a complexity budget.
func TestABacktrackingPatternIsHarmlessOnRE2(t *testing.T) {
	r, err := detection.Extend(detection.Extension{
		Patterns: []detection.PatternSpec{{
			ID: "nested_quantifier", Regex: `(a+)+b`, Redact: detection.RedactAll,
		}},
	})
	if err != nil {
		t.Fatalf("extend: %v", err)
	}
	// The input that would take exponential time on a backtracking engine.
	scan(t, r, strings.Repeat("a", 40))
}

func TestMalformedPatternsAreRefused(t *testing.T) {
	for name, spec := range map[string]detection.PatternSpec{
		"bad regex":     {ID: "x", Regex: `[unclosed`, Redact: detection.RedactAll},
		"empty id":      {ID: "", Regex: `\bAA[0-9]{4}\b`, Redact: detection.RedactAll},
		"id with space": {ID: "two words", Regex: `\bAA[0-9]{4}\b`, Redact: detection.RedactAll},
		"id uppercase":  {ID: "Aadhaar2", Regex: `\bAA[0-9]{4}\b`, Redact: detection.RedactAll},
		"huge regex": {ID: "huge", Redact: detection.RedactAll,
			Regex: `\b` + strings.Repeat("a", detection.MaxRegexLength) + `\b`},
		"negative base": {ID: "neg", Regex: `\bAA[0-9]{4}\b`,
			Base: -1, Redact: detection.RedactAll},
	} {
		if _, err := detection.Extend(detection.Extension{
			Patterns: []detection.PatternSpec{spec},
		}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestDuplicatePatternIdsAreRefused(t *testing.T) {
	spec := detection.PatternSpec{ID: "dup", Regex: `\bQQ[0-9]{4}\b`, Redact: detection.RedactAll}
	if _, err := detection.Extend(detection.Extension{
		Patterns: []detection.PatternSpec{spec, spec},
	}); err == nil {
		t.Fatal("a pack defining the same detector twice was accepted")
	}
}

func TestLimitsAreEnforced(t *testing.T) {
	many := make([]detection.PatternSpec, detection.MaxPatterns+1)
	for i := range many {
		many[i] = detection.PatternSpec{
			ID:     "p" + strings.Repeat("x", i%8) + string(rune('a'+i%26)) + string(rune('a'+i/26)),
			Regex:  `\bWW[0-9]{4}\b`,
			Redact: detection.RedactAll,
		}
	}
	if err := (detection.Extension{Patterns: many}).Validate(); err == nil {
		t.Fatal("a pack over the pattern limit was accepted")
	}

	terms := make([]string, detection.MaxTermsPerList+1)
	for i := range terms {
		terms[i] = "term"
	}
	if err := (detection.Extension{Terms: map[string][]string{"pan": terms}}).Validate(); err == nil {
		t.Fatal("a pack over the term limit was accepted")
	}
}

// An empty extension is a pack that changes nothing, which is almost always a
// generation bug and never worth shipping to a fleet.
func TestAnEmptyExtensionIsReportedAsEmpty(t *testing.T) {
	if !(detection.Extension{}).IsEmpty() {
		t.Fatal("an empty extension does not report itself empty")
	}
	if (detection.Extension{Terms: map[string][]string{"pan": {"x"}}}).IsEmpty() {
		t.Fatal("a non-empty extension reports itself empty")
	}
}

// Adding a term that is already there must not duplicate it, or repeated packs
// grow the list without bound.
func TestAddingATermTwiceIsIdempotent(t *testing.T) {
	e := detection.Extension{Terms: map[string][]string{"pan": {"PAN", " pan ", "pan"}}}
	r, err := detection.Extend(e)
	if err != nil {
		t.Fatalf("extend: %v", err)
	}
	// Behaviourally identical to the default set for this text.
	text := "pan ABCPE1234F"
	if got, want := scan(t, r, text).Count("pan"), scan(t, detection.Default(), text).Count("pan"); got != want {
		t.Fatalf("re-adding an existing term changed behaviour: %d vs %d", got, want)
	}
}

// --- tenant-defined detectors ------------------------------------------------

// A keyword list is how most organisations describe their own secrets:
// project code names, deal names, "Board -- strictly confidential". It is
// matched on whole words, case-insensitively, and may carry a label.
func TestAKeywordDetectorMatchesWholeWordsAndRaisesTheLabel(t *testing.T) {
	reg, err := detection.Extend(detection.Extension{Patterns: []detection.PatternSpec{{
		ID:       "custom_project_falcon",
		Keywords: []string{"Project Falcon", "FALCON-DEAL", "c++ roadmap"},
		Redact:   detection.RedactAll,
		Label:    "RESTRICTED",
	}}})
	if err != nil {
		t.Fatal(err)
	}
	res := reg.Scan("Minutes: project falcon pricing, see FALCON-DEAL and the C++ roadmap.", detection.DefaultOptions())
	if got := res.Count("custom_project_falcon"); got != 3 {
		t.Errorf("count = %d, want 3 (all three keywords, any case)", got)
	}
	if res.Label.Name != detection.Restricted.Name {
		t.Errorf("label = %s, want RESTRICTED from the detector's own label", res.Label.Name)
	}
	if got := reg.Scan("The falconry club meets on Friday.", detection.DefaultOptions()).Count("custom_project_falcon"); got != 0 {
		t.Errorf("matched inside a longer word: count %d", got)
	}
}

func TestAPatternDetectorCanCarryALabel(t *testing.T) {
	reg, err := detection.Extend(detection.Extension{Patterns: []detection.PatternSpec{{
		ID: "custom_customer_id", Regex: `\bCUST-\d{8}\b`, Redact: "mask_all_but_last_4", Label: "CONFIDENTIAL",
	}}})
	if err != nil {
		t.Fatal(err)
	}
	if res := reg.Scan("Ticket for CUST-00412345", detection.DefaultOptions()); res.Label.Name != detection.Confidential.Name {
		t.Errorf("label = %s, want CONFIDENTIAL", res.Label.Name)
	}
}

func TestATenantDetectorIsValidated(t *testing.T) {
	for name, spec := range map[string]detection.PatternSpec{
		"both a regex and keywords": {ID: "custom_x", Regex: `x`, Keywords: []string{"x"}, Redact: detection.RedactAll},
		"neither":                   {ID: "custom_x", Redact: detection.RedactAll},
		"an unknown label":          {ID: "custom_x", Keywords: []string{"x"}, Redact: detection.RedactAll, Label: "TOP SECRET"},
		"an empty keyword":          {ID: "custom_x", Keywords: []string{"  "}, Redact: detection.RedactAll},
	} {
		if _, err := detection.Extend(detection.Extension{Patterns: []detection.PatternSpec{spec}}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A vendor pack and a tenant's own detectors are one detector set on the
// endpoint.
func TestWithAddsTenantDetectorsToAPack(t *testing.T) {
	pack := detection.Extension{Terms: map[string][]string{"pan": {"permanent account"}}}
	ext := pack.With([]detection.PatternSpec{{ID: "custom_falcon", Keywords: []string{"falcon"}, Redact: detection.RedactAll}})
	if len(pack.Patterns) != 0 {
		t.Error("With changed the pack it was given")
	}
	reg, err := detection.Extend(ext)
	if err != nil {
		t.Fatal(err)
	}
	if reg.Scan("falcon", detection.DefaultOptions()).Count("custom_falcon") != 1 {
		t.Error("the tenant detector is missing from the merged set")
	}
}
