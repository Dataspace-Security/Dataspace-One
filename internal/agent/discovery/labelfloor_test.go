package discovery_test

import (
	"context"
	"os"
	"testing"
)

func (tr *tree) writeSidecar(t *testing.T, path, label string) {
	t.Helper()
	if err := os.WriteFile(path+".dlplabel", []byte(label), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestUserAppliedFloorSurfacesAnOtherwiseOrdinaryFile is the point of the
// feature at rest: a strategy memo with no regulated identifier in it, sitting
// on disk, is invisible to detection and EDM alike. A person's sidecar is the
// only thing that can put it in the inventory -- and it must, not just change
// the label on a finding that would have existed anyway.
func TestUserAppliedFloorSurfacesAnOtherwiseOrdinaryFile(t *testing.T) {
	tr := newTree(t)
	path := tr.write(t, "Documents/strategy-memo.docx", "Draft: Q3 acquisition targets, do not distribute.\n")
	tr.writeSidecar(t, path, "Restricted")

	if err := tr.scanner(t).ScanOnce(context.Background()); err != nil {
		t.Fatal(err)
	}

	found := tr.rec.findings()
	if len(found) != 1 {
		t.Fatalf("got %d findings (%v), want the floored file to be reported", len(found), tr.rec.paths())
	}
	if found[0].Label != "RESTRICTED" {
		t.Errorf("label = %q, want RESTRICTED", found[0].Label)
	}
	if !found[0].UserApplied {
		t.Error("UserApplied = false, want true -- nothing in the content explains this label on its own")
	}
}

// TestDiscoveryFloorNeverLowersAFinding mirrors the decision-loop property:
// a floor raises, it never downgrades what detection already established.
func TestDiscoveryFloorNeverLowersAFinding(t *testing.T) {
	tr := newTree(t)
	path := tr.write(t, "Documents/customers.csv", "name,aadhaar\nA Sharma,"+synthAadhaar(t)+"\n")
	tr.writeSidecar(t, path, "Internal")

	if err := tr.scanner(t).ScanOnce(context.Background()); err != nil {
		t.Fatal(err)
	}

	found := tr.rec.findings()
	if len(found) != 1 {
		t.Fatalf("got %d findings, want 1", len(found))
	}
	if found[0].Label != "RESTRICTED" {
		t.Errorf("label = %q, want RESTRICTED -- a lower floor must not downgrade what detection found", found[0].Label)
	}
	if found[0].UserApplied {
		t.Error("UserApplied = true, but the floor did not raise anything -- detection already exceeded it")
	}
}

// TestDiscoveryIgnoresAnUnrecognisedSidecar: a typo or stray file must fail
// closed to "no floor", the same as no sidecar at all -- an ordinary file
// stays out of the inventory.
func TestDiscoveryIgnoresAnUnrecognisedSidecar(t *testing.T) {
	tr := newTree(t)
	path := tr.write(t, "Documents/notes.txt", "Remember to book the meeting room.\n")
	tr.writeSidecar(t, path, "TopSecret")

	if err := tr.scanner(t).ScanOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := tr.rec.findings(); len(got) != 0 {
		t.Errorf("got %d findings for an unrecognised sidecar name, want 0: %v", len(got), tr.rec.paths())
	}
}
