package patch

import "testing"

func TestRequeueClearsRequiredAssignmentTimestamp(t *testing.T) {
	for _, action := range []string{"halt", "retry"} {
		t.Run(action, func(t *testing.T) {
			f := newDLFixture(t, newFS(t), "")
			f.seedDevice(t)
			ctx := t.Context()
			const actor = "user:operator"
			switch action {
			case "halt":
				f.setState(t, StateAssigned)
				if got, err := f.s.SetInstallHalt(ctx, f.tenant, actor, true, "operator halt"); err != nil || !got.Halted {
					t.Fatalf("halt = %+v, %v", got, err)
				}
			case "retry":
				f.setState(t, StateFailed)
				if _, err := f.s.DeploymentAction(ctx, f.tenant, actor, f.depID, "pause", "keep retry pending for inspection"); err != nil {
					t.Fatal(err)
				}
				if n, err := f.s.RetryFailed(ctx, f.tenant, actor, f.depID); err != nil || n != 1 {
					t.Fatalf("retry = %d, %v", n, err)
				}
			}
			if n := f.count(t, `select count(*) from patch_targets where state = 'pending' and assigned_at = ''`); n != 1 {
				t.Fatalf("pending target with cleared timestamp: got %d, want 1", n)
			}
		})
	}
}
