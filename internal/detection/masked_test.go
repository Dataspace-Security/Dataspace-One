package detection

import "testing"

func TestEnsureMaskedKeepsMaskedValuesAndMasksTheRest(t *testing.T) {
	kept := []string{
		"XXXXXXXX1234",        // maskAllButLast(4) on an Aadhaar
		"XXXXXXXXXXXX",        // maskAll
		"XXXX-XXXX-XXXX-1111", // a card, grouped
		"XXXXXX123456",        // maskAllButLast(6)
		"",
	}
	for _, v := range kept {
		if got := EnsureMasked(v); got != v {
			t.Errorf("EnsureMasked(%q) = %q; an already-masked value must be left alone", v, got)
		}
	}
	remasked := map[string]string{
		"234567890124":        "XXXXXXXX0124",
		"4111 1111 1111 1111": "XXXXXXXXXXXX1111",
		"ABCPE1234F":          "XXXXXX234F",
		"राहुल शर्मा 98765":   "XXXXXXXXXXX8765", // counted in characters (runes), not bytes
	}
	for in, want := range remasked {
		if got := EnsureMasked(in); got != want {
			t.Errorf("EnsureMasked(%q) = %q, want %q", in, got, want)
		}
	}
	// Every detector's own redaction is kept as it is.
	for _, d := range builtinsWith(defaultTables()) {
		p, ok := d.(*pattern)
		if !ok || p.redact == nil {
			continue
		}
		masked := p.redact("123456789012345")
		if got := EnsureMasked(masked); got != masked {
			t.Errorf("%s: its own redaction %q was masked again as %q", p.id, masked, got)
		}
	}
}
