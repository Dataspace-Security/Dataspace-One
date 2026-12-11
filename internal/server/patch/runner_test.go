package patch

import (
	"context"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/jackc/pgx/v5"
)

// The server-side acquisition runner cannot download, scan or sign anything,
// so an approved request must be failed with that reason and no bundle,
// evidence or transfer receipt may be recorded on its behalf.
func TestAcquisitionPassRecordsNoFabricatedEvidence(t *testing.T) {
	env := storetest.Start(t)
	s := newService(t, env.DB)
	tenant := env.NewTenant(t, "acq-runner")
	ctx := context.Background()

	req, err := s.SubmitAcquisitionRequest(ctx, tenant.ID, "user:ada@acme", "",
		[]AcqApp{{WingetID: "Mozilla.Firefox", Version: "1.0"}},
		[]AcqKB{{KB: "KB5000001", Arch: "x64"}}, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ApproveAcquisitionRequest(ctx, tenant.ID, "user:bob@acme", req.RequestID); err != nil {
		t.Fatal(err)
	}

	t.Setenv("DLP_PATCH_ACQUIRE", "1")
	if err := s.RunAcquisitionPass(ctx); err != nil {
		t.Fatalf("pass: %v", err)
	}

	got, err := s.ListAcquisitionRequests(ctx, tenant.ID, "")
	if err != nil || len(got) != 1 {
		t.Fatalf("requests = %+v, %v", got, err)
	}
	if got[0].State != AcqRequestCancelled || got[0].CancelReason != AcqRunnerNotImplemented {
		t.Fatalf("request = %s %q, want cancelled with the not-implemented reason", got[0].State, got[0].CancelReason)
	}
	for _, table := range []string{"patch_bundles", "patch_evidence", "patch_transfer_receipts"} {
		var n int
		if err := s.db.InTenant(ctx, tenant.ID, func(ctx context.Context, tx pgx.Tx) error {
			return tx.QueryRow(ctx, `select count(*) from `+table).Scan(&n)
		}); err != nil {
			t.Fatal(err)
		}
		if n != 0 {
			t.Fatalf("%s has %d rows; the runner recorded work it did not do", table, n)
		}
	}
}
