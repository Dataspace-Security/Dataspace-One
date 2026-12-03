package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/jackc/pgx/v5"
)

func TestAFindingOnTheKEVListIsMarkedAndOneThatIsNotIsNot(t *testing.T) {
	tenant := newTenant(t, "kev")
	device := enrollTestDevice(t, tenant, "KEV-FINDING-1")
	ctx := context.Background()
	at := time.Now().UTC()
	if err := testDB.ReplaceVulnFindings(ctx, tenant.ID, device.ID, at, []store.IncomingVulnFinding{
		{Product: "OpenSSL", Version: "1.1.1", CVE: "cve-2024-12345", Title: "on the list"},
		{Product: "curl", Version: "8.0", CVE: "CVE-2024-99999", Title: "not on the list"},
	}); err != nil {
		t.Fatal(err)
	}
	before, err := testDB.KEVImported(ctx, tenant.ID)
	if err != nil || before {
		t.Fatalf("imported before a list = %v %v", before, err)
	}
	err = testDB.InTenant(ctx, tenant.ID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into patch_kev (tenant_id, cve_id) values ($1, 'CVE-2024-12345')`, tenant.ID)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `
			insert into patch_kev_imports (id, tenant_id, entries, sha256, imported_by)
			values ($1, $2, 1, 'abc', 'test')`, store.NewID(), tenant.ID)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	imported, err := testDB.KEVImported(ctx, tenant.ID)
	if err != nil || !imported {
		t.Fatalf("imported = %v %v", imported, err)
	}
	list, err := testDB.VulnFindings(ctx, tenant.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || !list[0].KnownExploited || list[0].CVE != "cve-2024-12345" {
		t.Fatalf("first finding = %+v", list)
	}
	if list[1].KnownExploited {
		t.Fatalf("a CVE absent from the list was marked exploited: %+v", list[1])
	}
}
