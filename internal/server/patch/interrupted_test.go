package patch

import (
	"testing"

	"github.com/dataspace-security/dssone/internal/protocol"
)

func TestInterruptedInstallDoesNotSpendTheAutomaticRetryBudget(t *testing.T) {
	for _, form := range []string{"typed", "legacy"} {
		t.Run(form, func(t *testing.T) {
			f := newDLFixture(t, newFS(t), "")
			f.seedDevice(t)
			ctx := t.Context()
			req := f.report(StateFailed)
			if form == "typed" {
				// The server can still be one check-in behind the installer.
				f.setState(t, StateStaged)
				req.Targets[0].Interrupted = true
				req.Targets[0].Detail = "outcome could not be verified"
			} else {
				f.setState(t, StateInstalling)
				req.Targets[0].Detail = protocol.PatchInterruptedDetail
			}
			resp, err := f.s.Sync(ctx, f.tenant, f.device, req)
			if err != nil || len(resp.Reject) != 0 {
				t.Fatalf("sync = %+v, %v", resp, err)
			}
			if state, attempts, _ := f.target(t); state != StateFailed || attempts != 1 {
				t.Fatalf("state=%s attempts=%d; want held failure with one actual attempt", state, attempts)
			}
			if n := f.count(t, `select count(*) from patch_targets where retry_held`); n != 1 {
				t.Fatalf("retry hold was not persisted: %d", n)
			}
			d, _, err := f.s.GetDeployment(ctx, f.tenant, f.depID)
			if err != nil || d.State != "paused" {
				t.Fatalf("deployment = %s, %v; want auto-pause on unconfirmed failure", d.State, err)
			}
			if n, err := f.s.RetryFailed(ctx, f.tenant, "user:operator", f.depID); n != 1 || err != nil {
				t.Fatalf("manual retry = %d, %v", n, err)
			}
			if state, attempts, _ := f.target(t); state != StatePending || attempts != 0 {
				t.Fatalf("after manual retry: state=%s attempts=%d", state, attempts)
			}
			if n := f.count(t, `select count(*) from patch_targets where retry_held`); n != 0 {
				t.Fatalf("manual retry did not clear the hold: %d", n)
			}
		})
	}
}
