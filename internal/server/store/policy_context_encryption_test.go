package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/jackc/pgx/v5"
)

// The disk_encryption compliance flag a device receives in its ops document
// comes from Patcher's per-volume encryption report when there is one, so a
// policy condition "only on encrypted devices" works from what the device
// actually reported -- and "partial" (one volume left unencrypted) is not
// compliant.
func TestDeviceContextDiskEncryptionFromEncryptionReport(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "policy-context-enc")
	device := dataFlowDevice(t, tenant, "enc")

	setState := func(state string) {
		t.Helper()
		if err := testDB.InTenant(ctx, tenant.ID, func(ctx context.Context, tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `
				insert into device_encryption_status (tenant_id, device_id, platform, encrypted)
				values ($1, $2, 'windows', $3)
				on conflict (tenant_id, device_id) do update set encrypted = excluded.encrypted`,
				tenant.ID, device.ID, state)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	flag := func() (bool, bool) {
		t.Helper()
		dc, err := testDB.DeviceContext(ctx, tenant.ID, device.ID, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		v, ok := dc.Compliance[policy.ComplianceDiskEncryption]
		return v, ok
	}

	if _, ok := flag(); ok {
		t.Fatal("a device that never reported encryption must not get a flag")
	}
	yes := true
	b := &policy.Bundle{Policies: []policy.Policy{{ID: "p", Enabled: true,
		Match: policy.Condition{Compliance: &policy.ComplianceSel{
			Checks: []string{policy.ComplianceDiskEncryption}, Compliant: &yes}},
		Action: policy.Action{Verdict: policy.Block}}}}

	for _, tc := range []struct {
		state string
		want  bool
	}{{"on", true}, {"partial", false}, {"off", false}} {
		setState(tc.state)
		v, ok := flag()
		if !ok || v != tc.want {
			t.Fatalf("state %s: flag = %v (known %v), want %v", tc.state, v, ok, tc.want)
		}
		got := policy.Evaluate(b, policy.Input{Compliance: map[string]bool{policy.ComplianceDiskEncryption: v}}).Verdict == policy.Block
		if got != tc.want {
			t.Errorf("state %s: the compliance condition matched = %v, want %v", tc.state, got, tc.want)
		}
	}

	// An "unknown" report falls back to the heartbeat fact, and with none
	// stays unknown.
	setState("unknown")
	if _, ok := flag(); ok {
		t.Error("unknown report with no heartbeat fact must stay unknown")
	}
	var state string
	_ = testDB.InTenant(ctx, tenant.ID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		state, err = store.DiskEncryptionStateTx(ctx, tx, device.ID)
		return err
	})
	if state != "" {
		t.Errorf("state = %q, want unknown", state)
	}
}
