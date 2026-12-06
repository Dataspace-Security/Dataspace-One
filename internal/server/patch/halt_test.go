package patch

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
)

func TestInstallHaltStopsNewInstallsAndLeavesOneRunning(t *testing.T) {
	f := newDLFixture(t, newFS(t), "")
	f.seedDevice(t)
	ctx := context.Background()

	got, err := f.s.InstallHalt(ctx, f.tenant)
	if err != nil || got.Halted {
		t.Fatalf("before any halt: %+v, %v", got, err)
	}
	if _, err := f.s.SetInstallHalt(ctx, f.tenant, "user:ada@acme", true, " "); !errors.Is(err, ErrInvalid) {
		t.Fatalf("empty reason = %v, want ErrInvalid", err)
	}

	first, err := f.s.SetInstallHalt(ctx, f.tenant, "user:ada@acme", true, "a bad package is in the rings")
	if err != nil || !first.Halted || first.HaltedBy != "user:ada@acme" || first.HaltedAt.IsZero() {
		t.Fatalf("halt = %+v, %v", first, err)
	}
	again, err := f.s.SetInstallHalt(ctx, f.tenant, "user:other@acme", true, "said again")
	if err != nil || !again.HaltedAt.Equal(first.HaltedAt) || again.HaltedBy != "user:ada@acme" {
		t.Fatalf("a second halt replaced the first: %+v, %v", again, err)
	}

	n, err := f.s.DispatchPending(ctx)
	if err != nil || n != 0 {
		t.Fatalf("dispatch while halted = %d, %v", n, err)
	}
	if st, _, _ := f.target(t); st != StatePending {
		t.Fatalf("pending target = %s, want it left pending", st)
	}

	f.setState(t, StateInstalling)
	if _, err := f.s.DispatchPending(ctx); err != nil {
		t.Fatal(err)
	}
	if st, _, _ := f.target(t); st != StateInstalling {
		t.Fatalf("installing target = %s, want it left to finish", st)
	}

	f.setState(t, StateStaged)
	if _, err := f.s.TriggerInstall(ctx, f.tenant, "user:ada@acme", f.depID, TriggerScope{All: true}, "now"); !errors.Is(err, ErrConflict) {
		t.Fatalf("trigger while halted = %v, want ErrConflict", err)
	}
	if st, _, _ := f.target(t); st != StateStaged {
		t.Fatalf("staged target = %s", st)
	}
	if c := f.count(t, `select count(*) from device_commands where kind = 'install_staged'`); c != 0 {
		t.Fatalf("%d install commands queued while halted", c)
	}

	f.setState(t, StateFailed)
	if _, err := f.s.RetryFailed(ctx, f.tenant, "user:ada@acme", f.depID); !errors.Is(err, ErrConflict) {
		t.Fatalf("retry while halted = %v, want ErrConflict", err)
	}
	if st, _, _ := f.target(t); st != StateFailed {
		t.Fatalf("failed target = %s", st)
	}

	if _, err := f.s.CreateDeployment(ctx, f.tenant, "user:ada@acme", NewDeployment{
		PackageID: f.packageI, Name: "next", AdminOnly: true,
		Rings: []Ring{{Name: "all", Groups: []string{"all"}}},
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("new deployment while halted = %v, want ErrConflict", err)
	}

	if c := f.count(t, `select count(*) from audit_log where action = 'patch.install_halt'`); c != 1 {
		t.Fatalf("halt audit rows = %d, want 1", c)
	}

	cleared, err := f.s.SetInstallHalt(ctx, f.tenant, "user:ada@acme", false, "the package was pulled")
	if err != nil || cleared.Halted {
		t.Fatalf("resume = %+v, %v", cleared, err)
	}
	if c := f.count(t, `select count(*) from audit_log where action = 'patch.install_resume'`); c != 1 {
		t.Fatalf("resume audit rows = %d, want 1", c)
	}

	f.setState(t, StateStaged)
	res, err := f.s.TriggerInstall(ctx, f.tenant, "user:ada@acme", f.depID, TriggerScope{All: true}, "now")
	if err != nil || res.Requested != 1 {
		t.Fatalf("trigger after resume = %+v, %v", res, err)
	}
}

func TestInstallAllowedRechecksWorkspaceAndAssignment(t *testing.T) {
	f := newDLFixture(t, newFS(t), "")
	f.seedDevice(t)
	ctx := context.Background()
	check := func(want bool) {
		t.Helper()
		if got, err := f.s.InstallAllowed(ctx, f.tenant, f.device, f.depID, f.packageI); got != want || err != nil {
			t.Fatalf("install allowed = %v, %v; want %v", got, err, want)
		}
	}
	f.setState(t, StatePending)
	check(false)
	f.setState(t, StateAssigned)
	check(true) // The local stage may precede the device's report.
	f.setState(t, StateStaged)
	check(true)

	for _, scope := range [][2]uuid.UUID{{f.tenant, uuid.New()}, {uuid.New(), f.device}} {
		if got, err := f.s.InstallAllowed(ctx, scope[0], scope[1], f.depID, f.packageI); got || err != nil {
			t.Fatalf("unassigned device or tenant = %v, %v", got, err)
		}
	}
	for _, halted := range []bool{true, false} {
		if _, err := f.s.SetInstallHalt(ctx, f.tenant, "user:operator", halted, "test change"); err != nil {
			t.Fatal(err)
		}
		check(!halted)
	}
	for _, action := range []string{"pause", "resume", "cancel"} {
		if _, err := f.s.DeploymentAction(ctx, f.tenant, "user:operator", f.depID, action, "test change"); err != nil {
			t.Fatal(err)
		}
		check(action == "resume")
	}
}
