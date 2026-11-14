package discovery_test

import (
	"context"
	"crypto/rand"
	"testing"

	"github.com/dataspace-security/dssone/internal/agent/discovery"
	"github.com/dataspace-security/dssone/internal/fingerprint"
	"github.com/dataspace-security/dssone/internal/policy"
)

// referenceMemo is internal/agent/decision's own fixture, reused here so the
// two suites agree on what "a document" looks like.
const referenceMemo = `This confidential internal memorandum describes the proposed merger terms
between Acme Corporation and Globex Industries scheduled for the third
quarter of next year. The board of directors has approved a preliminary
valuation of four hundred million dollars subject to due diligence review by
outside counsel and the audit committee before any public announcement is
made to shareholders or regulatory authorities in either jurisdiction.`

func buildFingerprintIndex(t *testing.T, name string) fingerprint.Index {
	t.Helper()
	salt := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		t.Fatal(err)
	}
	b, err := fingerprint.NewBuilder(name, 200, salt)
	if err != nil {
		t.Fatal(err)
	}
	b.AddText(referenceMemo)
	if b.Shingles() == 0 {
		t.Fatal("fixture memo produced no shingles")
	}
	return b.Build()
}

// fakeBundle is the scanner's BundleSource, exactly as thin as the interface
// requires -- discovery evaluates no policy, so only Fingerprints/Datasets
// need to be real.
type fakeBundle struct {
	bundle *policy.Bundle
}

func (f fakeBundle) Bundle() *policy.Bundle { return f.bundle }

func withBundle(b *policy.Bundle) func(*discovery.Options) {
	return func(o *discovery.Options) { o.Bundles = fakeBundle{bundle: b} }
}

// TestAFingerprintMatchAtRestRaisesTheLabel is the property this feature
// exists for: a file already sitting on disk that is one of the tenant's own
// known-sensitive documents, or an excerpt of one, is restricted and
// reported -- not just a file written after the fingerprint was uploaded.
func TestAFingerprintMatchAtRestRaisesTheLabel(t *testing.T) {
	idx := buildFingerprintIndex(t, "merger-memo")
	bundle := &policy.Bundle{Version: 1, DefaultVerdict: policy.Log, FailOpen: true,
		Fingerprints: []fingerprint.Index{idx}}

	tr := newTree(t)
	tr.write(t, "Documents/forwarded.txt", referenceMemo)

	if err := tr.scanner(t, withBundle(bundle)).ScanOnce(context.Background()); err != nil {
		t.Fatal(err)
	}

	found := tr.rec.findings()
	if len(found) != 1 {
		t.Fatalf("got %d findings (%v), want the matched file reported", len(found), tr.rec.paths())
	}
	if found[0].Label != "RESTRICTED" {
		t.Errorf("label = %q, want RESTRICTED", found[0].Label)
	}
	if len(found[0].Fingerprints) != 1 {
		t.Fatalf("Fingerprints = %v, want exactly one hit", found[0].Fingerprints)
	}
	hit := found[0].Fingerprints[0]
	if hit.Name != "merger-memo" {
		t.Errorf("hit.Name = %q, want %q", hit.Name, "merger-memo")
	}
	if hit.Similarity != 1.0 {
		t.Errorf("hit.Similarity = %v, want 1.0 for the exact reference text", hit.Similarity)
	}
}

// TestUnrelatedContentAtRestDoesNotMatch: a bundle carrying a fingerprint
// does not flag everything it scans -- only content that actually contains
// the reference document's shingles.
func TestUnrelatedContentAtRestDoesNotMatch(t *testing.T) {
	idx := buildFingerprintIndex(t, "merger-memo")
	bundle := &policy.Bundle{Version: 1, DefaultVerdict: policy.Log, FailOpen: true,
		Fingerprints: []fingerprint.Index{idx}}

	tr := newTree(t)
	tr.write(t, "Documents/notes.txt", "Remember to book the meeting room.\n")

	if err := tr.scanner(t, withBundle(bundle)).ScanOnce(context.Background()); err != nil {
		t.Fatal(err)
	}

	if got := tr.rec.findings(); len(got) != 0 {
		t.Errorf("got %d findings for unrelated content, want 0: %v", len(got), tr.rec.paths())
	}
}

// TestNoBundleFingerprintsAreInert: the common case, a tenant that has not
// uploaded a fingerprint, costs nothing and changes nothing -- the same
// property matchDatasets already has, exercised here because nothing else
// in this package calls the scanner with a bundle at all.
func TestNoBundleFingerprintsAreInert(t *testing.T) {
	tr := newTree(t)
	tr.write(t, "Documents/notes.txt", "Remember to book the meeting room.\n")

	if err := tr.scanner(t).ScanOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := tr.rec.findings(); len(got) != 0 {
		t.Errorf("got %d findings with no bundle, want 0: %v", len(got), tr.rec.paths())
	}
}
