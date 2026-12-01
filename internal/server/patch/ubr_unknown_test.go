package patch

import "testing"

// A build newer than the checkpoint table must not be treated as already
// patched. kbUBR returns 0, and presentOn then requires the KB in inventory.
func TestUnknownUBRDoesNotCountAsPresent(t *testing.T) {
	p := Package{Kind: "msu", KB: "KB9999999", Title: "Cumulative Update"}
	os := OSFacts{Build: 26200, UBR: 9999}
	if got := kbUBR(p, os); got != 0 {
		t.Fatalf("kbUBR = %d, want 0 for a KB that is not in the table", got)
	}
	ok, why, _ := presentOn(nil, os, p, nil)
	if ok {
		t.Fatalf("presentOn = true (%s); an unknown UBR must stay missing", why)
	}
}
