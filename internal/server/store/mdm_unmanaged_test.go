package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
)

// R1: the upsert in ReplaceMDMUnmanaged needs UPDATE on mdm_unmanaged. Two
// rows for one hostname in a single read take the "do update" path.
func TestReplaceMDMUnmanagedUpsert(t *testing.T) {
	ctx := context.Background()
	tn := newTenant(t, "mdm-upsert")
	at := time.Now().UTC().Truncate(time.Second)
	rows := []store.MDMUnmanaged{
		{Hostname: "LAPTOP-1", State: "compliant", OSVersion: "10"},
		{Hostname: "laptop-1", State: "noncompliant", OSVersion: "11"},
	}
	if err := testDB.ReplaceMDMUnmanaged(ctx, tn.ID, at, rows); err != nil {
		t.Fatalf("replace: %v", err)
	}
	got, err := testDB.ListMDMUnmanaged(ctx, tn.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].State != "noncompliant" || got[0].OSVersion != "11" {
		t.Fatalf("got %+v", got)
	}
}
