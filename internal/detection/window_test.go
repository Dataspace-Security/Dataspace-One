package detection

import (
	"math/rand/v2"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Windowed matching must find exactly what searching the whole text finds,
// for every built-in detector, on texts mixing prose, numbers, identifiers,
// punctuation and non-ASCII near window edges.
func TestWindowedMatchingEqualsWholeText(t *testing.T) {
	pieces := []string{
		"The quarterly plan covers hiring, travel and the office move. ",
		"Aadhaar 2345 6789 0124 ", "PAN ABCDE1234F ", "card 4111 1111 1111 1111 ", "+91 98765 43210 ",
		"mail a.b@corp.example ", "upi ravi@okaxis ", "IBAN GB82 WEST 1234 5698 7654 32 ", "SSN 123-45-6789 ",
		"MRN: AB12345 ", "AKIAIOSFODNN7EXAMPLE ", "ghp_" + strings.Repeat("a", 36) + " ", "eyJabcdefghi.abcdefghij.abcdefghij ",
		"postgres://u:p@db.local/x ", "IFSC HDFC0001234 ", "ICD J45.909 ", "NPI 1234567893 ", "ünïcödé ✓ ",
		"x123456789y ", "12345678901234567890 ", "\n", "\t", "-", "_", "9", "A",
		"mRn :\n  AB-12345 ", "Patient ID: 9A/123-45 ", "UHID#ZX99887 ", "hoſpital no 12345 ", "\u212aOPD no 55555 ",
		"description operation create cr no AB1234 ", "ipd no X12345 ", "AIza" + strings.Repeat("b", 35) + " ",
		"xoxb-1234567890ab ", "-----BEGIN RSA PRIVATE KEY----- ", "AccountKey=" + strings.Repeat("A", 86) + "== ",
	}
	r := rand.New(rand.NewPCG(1, 2))
	for round := 0; round < 40; round++ {
		var b strings.Builder
		for b.Len() < 20000+round*500 {
			b.WriteString(pieces[r.IntN(len(pieces))])
			if r.IntN(5) == 0 {
				b.WriteString(strings.Repeat("filler words without any digits here ", 1+r.IntN(40)))
			}
		}
		text := b.String()
		for _, d := range Default().all {
			p, ok := d.(*pattern)
			if !ok {
				continue
			}
			w := windowOf(p.candidate)
			if !w.ok {
				continue
			}
			got := findWindowed(p.candidate, w, text)
			want := p.candidate.FindAllStringIndex(text, -1)
			if !slices.EqualFunc(got, want, func(a, b []int) bool { return a[0] == b[0] && a[1] == b[1] }) {
				t.Fatalf("round %d, %s: windowed %d matches, whole text %d", round, p.id, len(got), len(want))
			}
		}
	}
}

func TestWindowOfOnlyWhereSound(t *testing.T) {
	for re, want := range map[string]bool{
		`\b\d{3}-\d{2}-\d{4}\b`:    true,
		`\b\d+\b`:                  true,  // unbounded: searched by runs of digits
		`^\d{4}$`:                  false, // anchors
		`(?i)\bmrn\s*\d{5}`:        true,  // unbounded: runs of letters, spaces and digits
		`[^a]{3}`:                  false, // negated class reaches non-ASCII
		`.{3}`:                     false,
		`x?`:                       false, // may match empty
		`\b(?:[XYZ]\d{7}|\d{8})\b`: true,
	} {
		if got := windowOf(regexp.MustCompile(re)).ok; got != want {
			t.Errorf("%s: windowable %v, want %v", re, got, want)
		}
	}
}

func TestRunsWindowSplitsOnlyOnBytesNoMatchCanHold(t *testing.T) {
	w := windowOf(regexp.MustCompile(`\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b`))
	if !w.ok || !w.runs || !w.need['@'] || w.allow[' '] || !w.allow['@'] {
		t.Fatalf("email window = %+v", w.ok)
	}
}
