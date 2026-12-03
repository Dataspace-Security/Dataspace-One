package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
)

func TestVulnFindingsReplaceTheDevicesReport(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "VULN-1")
	at := time.Date(2026, 12, 3, 4, 0, 0, 0, time.UTC)
	payload := []byte(`{"source":"lab file"}`)
	sig := []byte("sig")
	if err := testDB.PutVulnCatalogue(ctx, tenant.ID, store.VulnCatalogueMeta{
		Source: "lab file", ImportedAt: at, RecordCount: 2,
	}, payload, sig); err != nil {
		t.Fatal(err)
	}
	meta, gotPayload, gotSig, err := testDB.VulnCatalogue(ctx, tenant.ID)
	if err != nil || meta.RecordCount != 2 || meta.Source != "lab file" || string(gotPayload) != string(payload) || string(gotSig) != "sig" {
		t.Fatalf("catalogue = %+v %q %q %v", meta, gotPayload, gotSig, err)
	}
	if err := testDB.ReplaceVulnFindings(ctx, tenant.ID, device.ID, at, []store.IncomingVulnFinding{
		{Product: "openssl", Version: "3.0.2", CVE: "CVE-2024-0001", Title: "openssl"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := testDB.ReplaceVulnFindings(ctx, tenant.ID, device.ID, at.Add(time.Hour), nil); err != nil {
		t.Fatal(err)
	}
	list, err := testDB.VulnFindings(ctx, tenant.ID, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 0 {
		t.Fatalf("findings after a clear = %+v", list)
	}
}
