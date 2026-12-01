package patch

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// applySQL runs one statement in the fixture's tenant. The fixture helper with
// the shorter name is not used here so this file stays obvious to read.
func applySQL(t *testing.T, f *dlFixture, q string, args ...any) {
	t.Helper()
	err := f.s.db.InTenant(context.Background(), f.tenant, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, q, args...)
		return err
	})
	if err != nil {
		t.Fatalf("sql: %v", err)
	}
}

func TestSyncClearsLostAfterInstall(t *testing.T) {
	f := newDLFixture(t, newFS(t), "")
	f.seedDevice(t)
	ctx := context.Background()
	seen := time.Now().UTC().Format(time.RFC3339Nano)
	applySQL(t, f, `update patch_endpoints set inventory_at = $2, inventory = '[]', last_seen = $2 where endpoint_id = $1`,
		f.device.String(), seen)
	applySQL(t, f, `update patch_targets set state = $3, detail = $4 where deployment_id = $1 and endpoint_id = $2`,
		f.depID, f.device.String(), StateLostAfterInstall, lostAfterInstallDetail+"installed")

	st, err := f.s.PatchState(ctx, f.tenant, "")
	if err != nil {
		t.Fatal(err)
	}
	var before string
	for _, d := range st.Devices {
		if d.EndpointID == f.device.String() {
			before = d.State
		}
	}
	if before != DeviceLostAfterInstall {
		t.Fatalf("device status before check-in = %q, want %s", before, DeviceLostAfterInstall)
	}

	if _, err := f.s.Sync(ctx, f.tenant, f.device, SyncRequest{}); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := f.target(t); got != StateInstalled {
		t.Fatalf("target after check-in = %s, want installed", got)
	}
	st, err = f.s.PatchState(ctx, f.tenant, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range st.Devices {
		if d.EndpointID == f.device.String() && d.State == DeviceLostAfterInstall {
			t.Fatalf("device still lost after check-in: %+v", d)
		}
	}
	if n := f.count(t, `select count(*) from audit_log where action = 'target.recovered_after_install'`); n != 1 {
		t.Errorf("recovery audit rows = %d, want 1", n)
	}
}

func TestDispatchLockIsExclusiveAcrossReplicas(t *testing.T) {
	f := newDLFixture(t, newFS(t), "")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	held := make(chan struct{})
	release := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- f.s.db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `select pg_advisory_xact_lock($1)`, dispatchLockKey); err != nil {
				return err
			}
			close(held)
			select {
			case <-release:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
	}()
	select {
	case <-held:
	case err := <-done:
		t.Fatalf("first replica: %v", err)
	case <-ctx.Done():
		t.Fatal("first replica did not take the dispatch lock")
	}

	var second bool
	err := f.s.db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `select pg_try_advisory_xact_lock($1)`, dispatchLockKey).Scan(&second)
	})
	if err != nil {
		t.Fatal(err)
	}
	if second {
		t.Fatal("second replica took the dispatch lock while the first still holds it")
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
