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
		`\b\d{3}-\d{2}-\d{4}\b`:     true,
		`\b\d+\b`:                   false, // unbounded
		`^\d{4}$`:                   false, // anchors
		`(?i)\bmrn\s*\d{5}`:         false, // \s* unbounded
		`[^a]{3}`:                   false, // negated class reaches non-ASCII
		`.{3}`:                      false,
		`x?`:                        false, // may match empty
		`\b(?:[XYZ]\d{7}|\d{8})\b`: true,
	} {
		if got := windowOf(regexp.MustCompile(re)).ok; got != want {
			t.Errorf("%s: windowable %v, want %v", re, got, want)
		}
	}
}
