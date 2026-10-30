package agentapi_test

import (
	"crypto/tls"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

func finding(path, label string) protocol.Finding {
	return protocol.Finding{
		Path: path, Size: 4096, Label: label,
		ModifiedAt: time.Now().Add(-90 * 24 * time.Hour).UTC(),
		ScannedAt:  time.Now().UTC(),
		Matches:    []protocol.MatchSummary{{Detector: "aadhaar", Count: 412, Confidence: 0.95}},
	}
}

// sendFindings posts one batch as an enrolled device.
func (f *fixture) sendFindings(t *testing.T, cert tls.Certificate, batch protocol.FindingBatch) protocol.FindingAck {
	t.Helper()
	resp, body := f.post(t, f.client(cert), "/api/agent/v1/findings", batch)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("findings status = %d, body %s", resp.StatusCode, body)
	}
	var ack protocol.FindingAck
	if err := json.Unmarshal(body, &ack); err != nil {
		t.Fatalf("decode ack: %v", err)
	}
	return ack
}

func (f *fixture) inventoryPaths(t *testing.T) []string {
	t.Helper()
	found, err := f.env.DB.ListFindings(t.Context(), f.tenant.ID, store.FindingFilter{})
	if err != nil {
		t.Fatalf("list findings: %v", err)
	}
	out := make([]string, 0, len(found))
	for _, x := range found {
		out = append(out, x.Path)
	}
	return out
}

func TestAScanPopulatesTheInventory(t *testing.T) {
	f := newFixture(t)
	cert, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-1")

	ack := f.sendFindings(t, cert, protocol.FindingBatch{
		Generation: "gen-1", Final: true,
		Findings: []protocol.Finding{
			finding(`C:\Users\priya\customers.csv`, "RESTRICTED"),
			finding(`C:\Users\priya\contacts.xlsx`, "CONFIDENTIAL"),
		},
	})
	if ack.Accepted != 2 {
		t.Fatalf("accepted = %d, want 2", ack.Accepted)
	}

	got := f.inventoryPaths(t)
	if len(got) != 2 {
		t.Fatalf("inventory holds %d files: %v", len(got), got)
	}

	inv, err := f.env.DB.Inventory(t.Context(), f.tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(inv) != 2 {
		t.Fatalf("inventory rolls up to %d labels, want 2: %+v", len(inv), inv)
	}
}

// TestARescanRetiresFilesThatAreGone is the property the generation scheme
// exists for.
//
// The agent never says "this file was deleted" -- it could not, without
// remembering everything it has ever found. Completion of a newer generation is
// the signal, and without it the console would keep showing files that no
// longer exist, which is exactly the kind of wrong that makes an inventory
// worse than none.
func TestARescanRetiresFilesThatAreGone(t *testing.T) {
	f := newFixture(t)
	cert, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-1")

	f.sendFindings(t, cert, protocol.FindingBatch{
		Generation: "gen-1", Final: true,
		Findings: []protocol.Finding{
			finding(`C:\old.csv`, "RESTRICTED"),
			finding(`C:\stays.csv`, "RESTRICTED"),
		},
	})

	// The next scan finds only one of them: the other was deleted.
	ack := f.sendFindings(t, cert, protocol.FindingBatch{
		Generation: "gen-2", Final: true,
		Findings: []protocol.Finding{finding(`C:\stays.csv`, "RESTRICTED")},
	})
	if ack.Retired != 1 {
		t.Errorf("retired = %d, want 1", ack.Retired)
	}

	got := f.inventoryPaths(t)
	if len(got) != 1 || got[0] != `C:\stays.csv` {
		t.Errorf("inventory = %v, want only the file that still exists", got)
	}
}

// TestRetirementWaitsForTheFinalBatch. Retiring per batch would delete the rows
// a scan has not reached yet and then put them back, so the inventory would
// flicker for the hours a full scan takes -- and a console refreshed mid-scan
// would show a fraction of the truth.
func TestRetirementWaitsForTheFinalBatch(t *testing.T) {
	f := newFixture(t)
	cert, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-1")

	f.sendFindings(t, cert, protocol.FindingBatch{
		Generation: "gen-1", Final: true,
		Findings: []protocol.Finding{
			finding(`C:\a.csv`, "RESTRICTED"),
			finding(`C:\b.csv`, "RESTRICTED"),
			finding(`C:\c.csv`, "RESTRICTED"),
		},
	})

	// A new scan starts and its first batch carries only one file so far.
	ack := f.sendFindings(t, cert, protocol.FindingBatch{
		Generation: "gen-2", Final: false,
		Findings: []protocol.Finding{finding(`C:\a.csv`, "RESTRICTED")},
	})
	if ack.Retired != 0 {
		t.Errorf("retired = %d mid-scan, want 0", ack.Retired)
	}
	if got := f.inventoryPaths(t); len(got) != 3 {
		t.Errorf("inventory holds %d files mid-scan, want the previous 3: %v", len(got), got)
	}

	// The scan finishes, having found two of the three.
	f.sendFindings(t, cert, protocol.FindingBatch{
		Generation: "gen-2", Final: true,
		Findings: []protocol.Finding{finding(`C:\b.csv`, "RESTRICTED")},
	})
	if got := f.inventoryPaths(t); len(got) != 2 {
		t.Errorf("inventory = %v, want the two the completed scan saw", got)
	}
}

// TestRescanningKeepsFirstSeen. "This export has been sitting there since
// March" is the sentence an auditor cares about, and an append-only table or a
// delete-and-reinsert would lose it on the second scan.
func TestRescanningKeepsFirstSeen(t *testing.T) {
	f := newFixture(t)
	cert, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-1")

	f.sendFindings(t, cert, protocol.FindingBatch{
		Generation: "gen-1", Final: true,
		Findings: []protocol.Finding{finding(`C:\customers.csv`, "RESTRICTED")},
	})
	before, err := f.env.DB.ListFindings(t.Context(), f.tenant.ID, store.FindingFilter{})
	if err != nil || len(before) != 1 {
		t.Fatalf("list: %v (%d)", err, len(before))
	}

	time.Sleep(20 * time.Millisecond)
	f.sendFindings(t, cert, protocol.FindingBatch{
		Generation: "gen-2", Final: true,
		Findings: []protocol.Finding{finding(`C:\customers.csv`, "RESTRICTED")},
	})

	after, err := f.env.DB.ListFindings(t.Context(), f.tenant.ID, store.FindingFilter{})
	if err != nil || len(after) != 1 {
		t.Fatalf("list: %v (%d)", err, len(after))
	}
	if !after[0].FirstSeen.Equal(before[0].FirstSeen) {
		t.Errorf("first_seen moved from %s to %s on a rescan",
			before[0].FirstSeen, after[0].FirstSeen)
	}
	if !after[0].LastSeen.After(before[0].LastSeen) {
		t.Errorf("last_seen did not advance on a rescan")
	}
}

// TestTheDeviceComesFromTheCertificate. Retirement deletes rows, so a forged
// device id would be a way to wipe another endpoint's inventory rather than
// merely to pollute it.
func TestTheDeviceComesFromTheCertificate(t *testing.T) {
	f := newFixture(t)
	certA, enrolledA := f.enroll(t, f.newToken(t, 1), "MACHINE-A")
	_, enrolledB := f.enroll(t, f.newToken(t, 1), "MACHINE-B")

	// Device A claims, in the body, to be device B.
	f.sendFindings(t, certA, protocol.FindingBatch{
		DeviceID: enrolledB.DeviceID, Generation: "gen-1", Final: true,
		Findings: []protocol.Finding{finding(`C:\claimed.csv`, "RESTRICTED")},
	})

	deviceA := uuid.MustParse(enrolledA.DeviceID)
	onA, err := f.env.DB.ListFindings(t.Context(), f.tenant.ID,
		store.FindingFilter{DeviceID: &deviceA})
	if err != nil {
		t.Fatal(err)
	}
	if len(onA) != 1 {
		t.Errorf("the finding landed on %d rows for device A, want 1 — the body's "+
			"device id was trusted", len(onA))
	}

	deviceB := uuid.MustParse(enrolledB.DeviceID)
	onB, err := f.env.DB.ListFindings(t.Context(), f.tenant.ID,
		store.FindingFilter{DeviceID: &deviceB})
	if err != nil {
		t.Fatal(err)
	}
	if len(onB) != 0 {
		t.Errorf("device A wrote %d findings onto device B", len(onB))
	}
}

func TestFindingsRequireAClientCertificate(t *testing.T) {
	f := newFixture(t)

	resp, _ := f.post(t, f.client(), "/api/agent/v1/findings", protocol.FindingBatch{
		Generation: "gen-1", Findings: []protocol.Finding{finding(`C:\x.csv`, "RESTRICTED")},
	})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", resp.StatusCode)
	}
}

// TestABatchWithNoGenerationIsRejected. Without one, nothing can be retired and
// the inventory would grow forever.
func TestABatchWithNoGenerationIsRejected(t *testing.T) {
	f := newFixture(t)
	cert, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-1")

	resp, _ := f.post(t, f.client(cert), "/api/agent/v1/findings", protocol.FindingBatch{
		Final: true, Findings: []protocol.Finding{finding(`C:\x.csv`, "RESTRICTED")},
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", resp.StatusCode)
	}
}

// TestFindingsCarryCountsNotValues. Same rule as events: what was found and how
// much of it, never what it was.
func TestFindingsCarryCountsNotValues(t *testing.T) {
	f := newFixture(t)
	cert, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-1")

	f.sendFindings(t, cert, protocol.FindingBatch{
		Generation: "gen-1", Final: true,
		Findings: []protocol.Finding{finding(`C:\customers.csv`, "RESTRICTED")},
	})

	found, err := f.env.DB.ListFindings(t.Context(), f.tenant.ID, store.FindingFilter{})
	if err != nil || len(found) != 1 {
		t.Fatalf("list: %v", err)
	}

	var counts map[string]int
	if err := json.Unmarshal(found[0].Matches, &counts); err != nil {
		t.Fatalf("matches is not a detector-to-count map: %v (%s)", err, found[0].Matches)
	}
	if counts["aadhaar"] != 412 {
		t.Errorf("counts = %v, want aadhaar 412", counts)
	}
}

// TestFindingsCarryUserApplied -- docs/features/01-detection-classification.md's
// "User-applied classification" gap: protocol.Finding.UserApplied has to
// survive the trip from the wire into discovery_findings, or an analyst has
// no way to tell a Restricted finding driven by an operator's own sidecar
// label apart from one a detector actually matched.
func TestFindingsCarryUserApplied(t *testing.T) {
	f := newFixture(t)
	cert, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-1")

	floorLabelled := finding(`C:\Users\priya\floor-labelled.txt`, "RESTRICTED")
	floorLabelled.UserApplied = true
	detected := finding(`C:\Users\priya\customers.csv`, "RESTRICTED")

	f.sendFindings(t, cert, protocol.FindingBatch{
		Generation: "gen-1", Final: true,
		Findings: []protocol.Finding{floorLabelled, detected},
	})

	found, err := f.env.DB.ListFindings(t.Context(), f.tenant.ID, store.FindingFilter{})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	byPath := map[string]bool{}
	for _, x := range found {
		byPath[x.Path] = x.UserApplied
	}
	if !byPath[floorLabelled.Path] {
		t.Errorf("the floor-labelled finding did not persist user_applied = true")
	}
	if byPath[detected.Path] {
		t.Errorf("the detection-labelled finding persisted user_applied = true")
	}
}

// TestFindingsCarryFingerprints: docs/features/01-detection-classification.md's
// fingerprinting gap -- document fingerprinting was wired into the real-time
// decision loop only, not the discovery scanner. protocol.Finding.Fingerprints
// has to survive the trip from the wire into discovery_findings the same way
// Datasets already does.
func TestFindingsCarryFingerprints(t *testing.T) {
	f := newFixture(t)
	cert, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-1")

	matched := finding(`C:\Users\priya\forwarded.txt`, "RESTRICTED")
	matched.Fingerprints = []protocol.FingerprintHit{
		{Name: "merger-memo", Matched: 40, Total: 40, Similarity: 1},
	}
	unmatched := finding(`C:\Users\priya\unrelated.txt`, "CONFIDENTIAL")

	f.sendFindings(t, cert, protocol.FindingBatch{
		Generation: "gen-1", Final: true,
		Findings: []protocol.Finding{matched, unmatched},
	})

	found, err := f.env.DB.ListFindings(t.Context(), f.tenant.ID, store.FindingFilter{})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	byPath := map[string]string{}
	for _, x := range found {
		byPath[x.Path] = string(x.Fingerprints)
	}

	var hits []protocol.FingerprintHit
	if err := json.Unmarshal([]byte(byPath[matched.Path]), &hits); err != nil {
		t.Fatalf("decode fingerprints for the matched file: %v (%s)", err, byPath[matched.Path])
	}
	if len(hits) != 1 || hits[0].Name != "merger-memo" {
		t.Errorf("fingerprints for the matched file = %v, want one merger-memo hit", hits)
	}
	if byPath[unmatched.Path] != "[]" {
		t.Errorf("fingerprints for the unmatched file = %s, want []", byPath[unmatched.Path])
	}
}
