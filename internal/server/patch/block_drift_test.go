package patch

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"
)

func TestBlockCancelsTheInstallAndReachesTheDevice(t *testing.T) {
	f := newDLFixture(t, newFS(t), "")
	f.seedDevice(t)
	ctx := context.Background()
	res, err := f.s.BlockPackage(ctx, f.tenant, "user:a", f.packageI, "known-bad update", false)
	if err != nil || !res.Blocked {
		t.Fatalf("block: %+v %v", res, err)
	}
	if state, _, _ := f.target(t); state != "cancelled" {
		t.Fatalf("target after block = %s, want cancelled", state)
	}
	resp, err := f.s.Sync(ctx, f.tenant, f.device, SyncRequest{
		OS: "windows", OSVersion: "Windows 11 (26100.1)", Build: 26100, Arch: "x64",
		Inventory: []InventoryItem{{Kind: "kb", ID: "KB9", Name: "other"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	seen := false
	for _, id := range resp.Blocked {
		if id == f.packageI {
			seen = true
		}
	}
	if !seen {
		t.Fatalf("sync did not tell the device about %s: %+v", f.packageI, resp.Blocked)
	}
}

func TestVerifiedInstallDriftIsNotCompliant(t *testing.T) {
	f := newDLFixture(t, newFS(t), "")
	f.seedDevice(t)
	f.setState(t, StateVerified)
	ctx := context.Background()
	if _, err := f.s.Sync(ctx, f.tenant, f.device, SyncRequest{
		OS: "windows", OSVersion: "Windows 11 (26100.1)", Build: 26100, Arch: "x64",
		Inventory: []InventoryItem{{Kind: "kb", ID: "KB9", Name: "other"}},
	}); err != nil {
		t.Fatal(err)
	}
	if state, _, _ := f.target(t); state != StateDrifted {
		t.Fatalf("target = %s, want drifted", state)
	}
	st, err := f.s.PatchState(ctx, f.tenant, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range st.Devices {
		if d.EndpointID == f.device.String() && d.State != DeviceDrifted {
			t.Fatalf("device status = %s, want drifted", d.State)
		}
	}
	if _, err := f.s.Sync(ctx, f.tenant, f.device, SyncRequest{
		OS: "windows", OSVersion: "Windows 11 (26100.1)", Build: 26100, Arch: "x64",
		Inventory: []InventoryItem{{Kind: "kb", ID: "KB1", Name: "KB1"}},
	}); err != nil {
		t.Fatal(err)
	}
	if state, _, _ := f.target(t); state != StateVerified {
		t.Fatalf("target after the package returned = %s, want verified", state)
	}
}

func TestDriftOpensARepairWhenAsked(t *testing.T) {
	f := newDLFixture(t, newFS(t), "")
	f.seedDevice(t)
	on := true
	if _, err := f.s.SetPatchSettings(context.Background(), f.tenant, "user:a", PatchSettings{UnverifiedAfterHrs: 6, AutoRepair: &on}); err != nil {
		t.Fatal(err)
	}
	applySQL(t, f, `update patch_deployments set state = 'completed' where deployment_id = $1`, f.depID)
	f.setState(t, StateVerified)
	if _, err := f.s.Sync(context.Background(), f.tenant, f.device, SyncRequest{
		OS: "windows", OSVersion: "Windows 11 (26100.1)", Build: 26100, Arch: "x64",
		Inventory: []InventoryItem{{Kind: "kb", ID: "KB9", Name: "other"}},
	}); err != nil {
		t.Fatal(err)
	}
	n := f.count(t, `select count(*) from patch_deployments where package_id = $1 and operation = 'repair'`, f.packageI)
	if n != 1 {
		t.Fatalf("repair deployments = %d, want 1", n)
	}
}

// The churn cap: a persistent removal cause (the package keeps leaving the
// device) must not make the drift loop open a repair deployment on every
// check-in forever. Once driftRepairCap system-opened repairs exist within
// driftRepairWindow, the loop stops opening and flags it instead.
func TestDriftRepairChurnCap(t *testing.T) {
	f := newDLFixture(t, newFS(t), "")
	f.seedDevice(t)
	ctx := context.Background()

	// The fixture's base deployment holds the package; complete it so the
	// one-deployment-per-package rule does not reject every repair open.
	f.exec(t, `update patch_deployments set state = 'completed' where deployment_id = $1`, f.depID)

	on := true
	f.exec(t, `insert into patch_settings (tenant_id, auto_repair)
		values ($1, $2) on conflict (tenant_id) do update set auto_repair = excluded.auto_repair`, f.tenant, on)

	missing := SyncRequest{
		OS: "windows", OSVersion: "Windows 11 (26100.1)", Build: 26100, Arch: "x64",
		Inventory: []InventoryItem{{Kind: "kb", ID: "KB9", Name: "other"}},
	}

	// Each verified -> drifted transition opens (or re-opens) a repair. The
	// verified state is restored between cycles, which is what the completed
	// repair would have done on the device. The cap counts only deployments
	// still open, so a cycle that is capped ends by closing the last repair
	// (its real end state, not one that merely hides the counter).
	for i := 0; i < driftRepairCap+2; i++ {
		f.setState(t, StateVerified)
		if _, err := f.s.Sync(ctx, f.tenant, f.device, missing); err != nil {
			t.Fatalf("cycle %d: %v", i, err)
		}
		if state, _, _ := f.target(t); state != StateDrifted {
			t.Fatalf("cycle %d: target = %s, want drifted", i, state)
		}
		if i > 0 {
			open, err := repairDeployment(f, ctx)
			if err != nil {
				t.Fatal(err)
			}
			if open != "" {
				if _, err := f.s.DeploymentAction(ctx, f.tenant, "user:ops", open, "cancel", "test: end the open repair"); err != nil {
					t.Fatalf("cancel repair %s: %v", open, err)
				}
			}
		}
	}

	var n int
	err := f.s.db.InTenant(ctx, f.tenant, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select count(*) from patch_deployments
			where package_id = $1 and operation = 'repair' and created_by = 'system:drift'`,
			f.packageI).Scan(&n)
	})
	if err != nil {
		t.Fatal(err)
	}
	if n != driftRepairCap {
		t.Fatalf("system-opened repair deployments = %d, want the cap %d", n, driftRepairCap)
	}
}

// repairDeployment is the deployment_id of an open system repair for the
// fixture's package, or "" when none is open.
func repairDeployment(f *dlFixture, ctx context.Context) (string, error) {
	var id string
	err := f.s.db.InTenant(ctx, f.tenant, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			select deployment_id from patch_deployments
			where package_id = $1 and operation = 'repair' and created_by = 'system:drift'
			  and state in ('pending_approval','active','paused')
			order by created_at desc limit 1`, f.packageI).Scan(&id)
		if noRows(err) {
			return nil
		}
		return err
	})
	return id, err
}
