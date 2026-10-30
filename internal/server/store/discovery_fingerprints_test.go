package store_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// discovery_fingerprints: 0045_finding_fingerprints.sql's own gap -- document
// fingerprinting (docs/features/01-detection-classification.md) wired into
// the real-time decision loop only, never into the at-rest discovery
// scanner. These tests prove the store layer round-trips what the scanner
// now sends.

func TestUpsertFindingsPersistsFingerprints(t *testing.T) {
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "FINGERPRINT-FINDING-1")
	ctx := context.Background()

	path := "/data/fingerprinted-" + uuid.NewString() + ".txt"
	hits := json.RawMessage(`[{"name":"merger-memo","matched":40,"total":40,"similarity":1}]`)
	n, err := testDB.UpsertFindings(ctx, tenant.ID, "gen-1", []store.IncomingFinding{
		{
			DeviceID: device.ID, Path: path, SizeBytes: 10,
			Label: "RESTRICTED", Matches: json.RawMessage(`{}`), Datasets: json.RawMessage(`[]`),
			Fingerprints: hits,
		},
	})
	if err != nil {
		t.Fatalf("upsert: %v", err)
	}
	if n != 1 {
		t.Fatalf("upserted %d findings, want 1", n)
	}

	found, err := testDB.ListFindings(ctx, tenant.ID, store.FindingFilter{DeviceID: &device.ID})
	if err != nil {
		t.Fatalf("list findings: %v", err)
	}
	if len(found) != 1 {
		t.Fatalf("got %d findings, want 1", len(found))
	}
	// jsonb round-trips through Postgres with its own key order and spacing,
	// so compare decoded rather than the raw bytes.
	var got []struct {
		Name       string  `json:"name"`
		Matched    int     `json:"matched"`
		Total      int     `json:"total"`
		Similarity float64 `json:"similarity"`
	}
	if err := json.Unmarshal(found[0].Fingerprints, &got); err != nil {
		t.Fatalf("decode Fingerprints: %v", err)
	}
	if len(got) != 1 || got[0].Name != "merger-memo" || got[0].Matched != 40 ||
		got[0].Total != 40 || got[0].Similarity != 1 {
		t.Errorf("Fingerprints decoded to %+v, want one merger-memo hit at 40/40", got)
	}
}

// TestUpsertFindingsDefaultsFingerprintsWhenNil: a caller built before this
// field existed (an older agent, a test fixture) leaves Fingerprints nil --
// the column is `not null`, the same discipline datasets has had since 0011,
// so the store must fill it in rather than failing the insert.
func TestUpsertFindingsDefaultsFingerprintsWhenNil(t *testing.T) {
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "FINGERPRINT-FINDING-2")
	ctx := context.Background()

	path := "/data/no-fingerprints-" + uuid.NewString() + ".txt"
	n, err := testDB.UpsertFindings(ctx, tenant.ID, "gen-1", []store.IncomingFinding{
		{
			DeviceID: device.ID, Path: path, SizeBytes: 10,
			Label: "RESTRICTED", Matches: json.RawMessage(`{}`), Datasets: json.RawMessage(`[]`),
		},
	})
	if err != nil {
		t.Fatalf("upsert with nil Fingerprints: %v", err)
	}
	if n != 1 {
		t.Fatalf("upserted %d findings, want 1", n)
	}

	found, err := testDB.ListFindings(ctx, tenant.ID, store.FindingFilter{DeviceID: &device.ID})
	if err != nil {
		t.Fatalf("list findings: %v", err)
	}
	if len(found) != 1 {
		t.Fatalf("got %d findings, want 1", len(found))
	}
	if string(found[0].Fingerprints) != "[]" {
		t.Errorf("Fingerprints = %s, want []", found[0].Fingerprints)
	}
}
