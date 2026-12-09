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

// Text dense with the bytes a detector needs -- a column of identifiers, a
// block of numbers -- makes findWindowed and findRuns fall back to
// findChunked, which cuts the text into pieces. It must still find exactly
// what one search of the whole text finds, for every built-in, wherever the
// cuts land.
func TestChunkedMatchingEqualsWholeText(t *testing.T) {
	pieces := []string{
		"Aadhaar 2345 6789 0124 ", "PAN ABCDE1234F ", "card 4111 1111 1111 1111 ", "+91 98765 43210 ",
		"2345 6789 0124,", "4111-1111-1111-1111;", "98765 43210\t", "123-45-6789\n", "AB12345|",
		"IBAN GB82 WEST 1234 5698 7654 32 ", "IFSC HDFC0001234,", "NPI 1234567893\n", "x123456789y ",
		"12345678901234567890 ", "\n", "\t", ",", "-", "_", "9", "A", ".", "ünï ", "mail a.b@corp.example,",
		"upi ravi@okaxis\n", "AKIAIOSFODNN7EXAMPLE,", "ICD J45.909 ", "C000123,A Sharma,Pune,234567890124,1000.00\n",
	}
	r := rand.New(rand.NewPCG(3, 4))
	eq := func(a, b []int) bool { return a[0] == b[0] && a[1] == b[1] }
	chunked := 0
	for round := 0; round < 25; round++ {
		var b strings.Builder
		for b.Len() < 12000+round*997 {
			b.WriteString(pieces[r.IntN(len(pieces))])
		}
		text := b.String()
		for _, d := range Default().all {
			p, ok := d.(*pattern)
			if !ok {
				continue
			}
			w := windowOf(p.candidate)
			if !w.ok || !w.chunk {
				continue
			}
			chunked++
			want := p.candidate.FindAllStringIndex(text, -1)
			if got := findChunked(p.candidate, &w.split, text); !slices.EqualFunc(got, want, eq) {
				t.Fatalf("round %d, %s: chunked %d matches, whole text %d", round, p.id, len(got), len(want))
			}
			if got := findWindowed(p.candidate, w, text); !slices.EqualFunc(got, want, eq) {
				t.Fatalf("round %d, %s: windowed %d matches, whole text %d", round, p.id, len(got), len(want))
			}
		}
	}
	if chunked == 0 {
		t.Fatal("no built-in detector is chunkable; the test checked nothing")
	}
}

// A cut is only ever made after a byte that is neither a word byte nor one a
// match may contain.
func TestSplitBytesAreSafeCuts(t *testing.T) {
	w := windowOf(regexp.MustCompile(`\b\d{4}\s?\d{4}\s?\d{4}\b`))
	if !w.ok || !w.chunk {
		t.Fatalf("an Aadhaar-shaped pattern should be chunkable (ok %v)", w.ok)
	}
	for _, b := range []byte{' ', '\n', '\t', '0', '9', 'a', '_'} {
		if w.split[b] {
			t.Errorf("%q may be in a match or is a word byte, yet is a cut point", b)
		}
	}
	for _, b := range []byte{',', ';', '|', '.'} {
		if !w.split[b] {
			t.Errorf("%q cannot be in a match and is not a word byte; it should be a cut point", b)
		}
	}
}
