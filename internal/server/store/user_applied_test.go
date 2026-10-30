package store_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// user_applied: docs/features/01-detection-classification.md's own gap --
// protocol.Classification.UserApplied and protocol.Finding.UserApplied have
// travelled on the wire since the label-floor feature shipped, but the
// server dropped both on arrival until 0040_user_applied_label.sql. These
// tests prove the store layer actually keeps what it is handed now, for
// both the event path (IngestEvent/ListEvents) and the at-rest path
// (UpsertFindings/ListFindings).

func TestIngestEventPersistsUserApplied(t *testing.T) {
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "USERAPPLIED-1")
	ctx := context.Background()

	floorLabelled := "user-applied-" + uuid.NewString()
	_, err := testDB.IngestEvent(ctx, tenant.ID, store.IncomingEvent{
		EventID: uuid.NewString(), DeviceID: device.ID,
		OccurredAt: time.Now().Truncate(time.Microsecond),
		Channel:    "usb", Operation: "file_copy",
		Verdict:     "block",
		DedupeKey:   floorLabelled,
		Label:       "RESTRICTED",
		UserApplied: true,
	}, nil)
	if err != nil {
		t.Fatalf("ingest floor-labelled event: %v", err)
	}

	detected := "detection-" + uuid.NewString()
	_, err = testDB.IngestEvent(ctx, tenant.ID, store.IncomingEvent{
		EventID: uuid.NewString(), DeviceID: device.ID,
		OccurredAt: time.Now().Truncate(time.Microsecond),
		Channel:    "usb", Operation: "file_copy",
		Verdict:     "block",
		DedupeKey:   detected,
		Label:       "RESTRICTED",
		UserApplied: false,
	}, nil)
	if err != nil {
		t.Fatalf("ingest detection-labelled event: %v", err)
	}

	events, err := testDB.ListEvents(ctx, tenant.ID, store.EventFilter{DeviceID: &device.ID, Limit: 50})
	if err != nil {
		t.Fatalf("list events: %v", err)
	}

	var sawFloor, sawDetected bool
	for _, e := range events {
		if e.EventID == "" {
			continue
		}
		switch {
		case e.UserApplied:
			sawFloor = true
		default:
			sawDetected = true
		}
	}
	if !sawFloor {
		t.Error("no event in the list came back with user_applied = true")
	}
	if !sawDetected {
		t.Error("no event in the list came back with user_applied = false")
	}
}

func TestUpsertFindingsPersistsUserApplied(t *testing.T) {
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "USERAPPLIED-2")
	ctx := context.Background()

	path := "/data/floor-labelled-" + uuid.NewString() + ".txt"
	n, err := testDB.UpsertFindings(ctx, tenant.ID, "gen-1", []store.IncomingFinding{
		{
			DeviceID: device.ID, Path: path, SizeBytes: 10,
			Label: "RESTRICTED", Matches: json.RawMessage(`{}`), Datasets: json.RawMessage(`[]`),
			UserApplied: true,
		},
	})
	if err != nil {
		t.Fatalf("upsert: %v", err)
	}
	if n != 1 {
		t.Fatalf("upserted %d findings, want 1", n)
	}

	findings, err := testDB.ListFindings(ctx, tenant.ID, store.FindingFilter{DeviceID: &device.ID})
	if err != nil {
		t.Fatalf("list findings: %v", err)
	}
	found := false
	for _, f := range findings {
		if f.Path != path {
			continue
		}
		found = true
		if !f.UserApplied {
			t.Error("finding came back with user_applied = false, want true")
		}
	}
	if !found {
		t.Fatal("seeded finding not found")
	}
}

// TestUpsertFindingsRescanCanClearUserApplied -- a rescan after a sidecar
// label is removed should no longer claim the label came from the floor;
// UpsertFindings' own ON CONFLICT clause must overwrite user_applied on a
// rescan the same way it already overwrites label itself, not leave a
// stale true behind.
func TestUpsertFindingsRescanCanClearUserApplied(t *testing.T) {
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "USERAPPLIED-3")
	ctx := context.Background()

	path := "/data/rescanned-" + uuid.NewString() + ".txt"
	if _, err := testDB.UpsertFindings(ctx, tenant.ID, "gen-1", []store.IncomingFinding{
		{
			DeviceID: device.ID, Path: path, SizeBytes: 10,
			Label: "RESTRICTED", Matches: json.RawMessage(`{}`), Datasets: json.RawMessage(`[]`),
			UserApplied: true,
		},
	}); err != nil {
		t.Fatalf("first upsert: %v", err)
	}

	if _, err := testDB.UpsertFindings(ctx, tenant.ID, "gen-2", []store.IncomingFinding{
		{
			DeviceID: device.ID, Path: path, SizeBytes: 10,
			Label: "RESTRICTED", Matches: json.RawMessage(`{}`), Datasets: json.RawMessage(`[]`),
			UserApplied: false,
		},
	}); err != nil {
		t.Fatalf("rescan upsert: %v", err)
	}

	findings, err := testDB.ListFindings(ctx, tenant.ID, store.FindingFilter{DeviceID: &device.ID})
	if err != nil {
		t.Fatalf("list findings: %v", err)
	}
	for _, f := range findings {
		if f.Path == path && f.UserApplied {
			t.Error("user_applied stayed true after a rescan that no longer reported a floor label")
		}
	}
}
