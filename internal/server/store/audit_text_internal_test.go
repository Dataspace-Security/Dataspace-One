package store

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// gaps security C1: auditText is what keeps a client-chosen header from
// making an audit insert fail.
func TestAuditTextIsAlwaysStorable(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   string
		max  int
	}{
		{"invalid byte", "Mozilla/5.0 \xff", 512},
		{"NUL", "a\x00b", 0},
		{"cut inside a character", "a" + strings.Repeat("€", 200), 512},
		{"all invalid and long", strings.Repeat("\xfe", 700), 512},
		{"plain", "Mozilla/5.0", 512},
	} {
		got := auditText(tc.in, tc.max)
		if !utf8.ValidString(got) || strings.ContainsRune(got, 0) {
			t.Errorf("%s: %q is not storable text", tc.name, got)
		}
		if tc.max > 0 && len(got) > tc.max {
			t.Errorf("%s: %d bytes, over the bound of %d", tc.name, len(got), tc.max)
		}
	}
	if got := auditText("Mozilla/5.0", 512); got != "Mozilla/5.0" {
		t.Errorf("a plain value was changed: %q", got)
	}
	if got := auditText("a"+strings.Repeat("€", 200), 512); got != "a"+strings.Repeat("€", 170) {
		t.Errorf("cut at %d bytes, want 511 (the last whole character)", len(got))
	}
	raw, err := canonicalJSON([]byte(`{"name":"a\u0000b"}`))
	if err != nil || strings.Contains(string(raw), `\u0000`) {
		t.Errorf("canonical detail %s (err %v) still holds a NUL", raw, err)
	}
}
