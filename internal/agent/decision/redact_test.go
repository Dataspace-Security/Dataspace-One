package decision

import (
	"testing"

	"github.com/dataspace-security/dssone/internal/detection"
)

func TestRedactContentMasksEverySpan(t *testing.T) {
	raw := "call 9876543210 or 9123456780 for help"
	matches := []detection.Match{
		{Detector: "in_mobile", Offset: 5, Length: 10, Redacted: "XXXXXX3210"},
		{Detector: "in_mobile", Offset: 19, Length: 10, Redacted: "XXXXXX6780"},
	}

	got := redactContent(raw, matches)
	want := "call XXXXXX3210 or XXXXXX6780 for help"
	if got != want {
		t.Errorf("redactContent() = %q, want %q", got, want)
	}
}

func TestRedactContentFallsBackToAPlaceholder(t *testing.T) {
	// A detector with no mask function -- keyword and EDM detectors have none
	// -- must still lose its text. Leaving it untouched would ship exactly
	// the value the policy matched on.
	raw := "the secret is swordfish, keep it safe"
	matches := []detection.Match{
		{Detector: "keyword", Offset: 14, Length: 9}, // "swordfish"
	}

	got := redactContent(raw, matches)
	want := "the secret is [redacted], keep it safe"
	if got != want {
		t.Errorf("redactContent() = %q, want %q", got, want)
	}
}

func TestRedactContentWithNoMatchesReturnsInputUnchanged(t *testing.T) {
	raw := "nothing sensitive here"
	if got := redactContent(raw, nil); got != raw {
		t.Errorf("redactContent() = %q, want unchanged input", got)
	}
}

func TestRedactContentSkipsOverlappingAndStaleSpans(t *testing.T) {
	raw := "one two three"
	matches := []detection.Match{
		{Detector: "a", Offset: 0, Length: 7, Redacted: "ONE-TWO"}, // "one two"
		// Overlaps the first match's replaced range: must not double-consume
		// or panic on an offset the first replacement has already passed.
		{Detector: "b", Offset: 4, Length: 3, Redacted: "TWO"},
		// Past the end of raw: a stale offset from a caller handing this a
		// different string than the one the match was found in.
		{Detector: "c", Offset: 100, Length: 5, Redacted: "NOPE"},
	}

	got := redactContent(raw, matches)
	want := "ONE-TWO three"
	if got != want {
		t.Errorf("redactContent() = %q, want %q", got, want)
	}
}

func TestRedactContentOrdersOutOfOrderMatches(t *testing.T) {
	raw := "AAAA and BBBB"
	// Deliberately out of offset order, as a detector registry's combined
	// results are not guaranteed to be sorted.
	matches := []detection.Match{
		{Detector: "b", Offset: 9, Length: 4, Redacted: "BBBB-MASKED"},
		{Detector: "a", Offset: 0, Length: 4, Redacted: "AAAA-MASKED"},
	}

	got := redactContent(raw, matches)
	want := "AAAA-MASKED and BBBB-MASKED"
	if got != want {
		t.Errorf("redactContent() = %q, want %q", got, want)
	}
}
