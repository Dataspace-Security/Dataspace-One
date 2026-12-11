package discovery

import (
	"os"
	"path/filepath"
	"testing"
)

func TestJournalReconciliationAndCoverage(t *testing.T) {
	if !NeedsReconciliation(JournalOverflowDetected) {
		t.Fatal("overflow must require reconciliation")
	}
	if !NeedsReconciliation(JournalEventsLost) {
		t.Fatal("events_lost must require reconciliation")
	}
	if NeedsReconciliation(JournalHealthy) {
		t.Fatal("healthy journal should not require reconciliation")
	}

	m := CoverageMetrics{
		ExpectedLocations:   4,
		DiscoveredLocations: 3,
		EligibleFiles:       100,
		FullyInspected:      80,
		Encrypted:           10,
		Failed:              10,
		RequiredUnits:       200,
		InspectedUnits:      150,
	}
	if m.DiscoveryPercent() != 75 {
		t.Fatalf("expected 75%% discovery, got %.1f", m.DiscoveryPercent())
	}
	if m.InspectionPercent() != 80 {
		t.Fatalf("expected 80%% inspection, got %.1f", m.InspectionPercent())
	}
	if m.ContentPercent() != 75 {
		t.Fatalf("expected 75%% content, got %.1f", m.ContentPercent())
	}

	if PolicyAwareIndexValid("v1", "v2") {
		t.Fatal("expected policy version mismatch to invalidate index")
	}
	if !PolicyAwareIndexValid("v2", "v2") {
		t.Fatal("expected matching policy version to stay valid")
	}
}

func TestDSPMMetadataAndQuarantineRoundtrip(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "aadhaar_scan.png")
	payload := []byte("sensitive-aadhaar-image-bytes")
	if err := os.WriteFile(src, payload, 0o644); err != nil {
		t.Fatal(err)
	}

	meta, err := CollectDSPMMetadata(src)
	if err != nil {
		t.Fatalf("CollectDSPMMetadata failed: %v", err)
	}
	if !meta.WorldReadable {
		t.Fatal("expected 0644 file to be flagged world_readable")
	}

	vault := &QuarantineVault{Root: filepath.Join(dir, "vault")}
	rec, err := vault.StageAndQuarantine(src, "v3", "restricted-pii")
	if err != nil {
		t.Fatalf("StageAndQuarantine failed: %v", err)
	}
	if _, err := os.Stat(src); !os.IsNotExist(err) {
		t.Fatal("expected original file to be removed after verified quarantine")
	}

	if err := vault.Restore(rec); err != nil {
		t.Fatalf("Restore failed: %v", err)
	}
	got, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(payload) {
		t.Fatalf("restored payload mismatch: got %q", got)
	}
}
