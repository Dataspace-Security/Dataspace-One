package ingest

import (
	"strings"
	"testing"
)

// Only a well-formed vault id is stored: the console builds a URL from it.
func TestQuarantineIDKeepsOnlyVaultIDs(t *testing.T) {
	good := strings.Repeat("0a", 16)
	for in, want := range map[string]string{
		good: good, "": "", "../../x": "", strings.ToUpper(good): "", good + "00": "",
	} {
		if got := quarantineID(in); got != want {
			t.Errorf("quarantineID(%q) = %q", in, got)
		}
	}
}
