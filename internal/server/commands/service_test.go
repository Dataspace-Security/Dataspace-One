package commands_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/commands"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
)

// Run is the cross-replica half of this package: a command created by
// whichever replica an operator's request happened to land on has to wake an
// agent's long-poll held open on a different one, and a console request
// waiting on the answer has to wake the same way when the completion lands
// elsewhere. Both only happen through the database, which is what these
// tests go through -- CreateCommand and CompleteCommand directly, never
// Pending().Notify or Results().Notify, the calls a same-process handler
// would make and that Run exists precisely to stand in for.
func TestServiceRunWakesAPendingWaiterForACommandQueuedElsewhere(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()
	tenant := env.NewTenant(t, "alpha-bank")
	device, err := env.DB.EnrollDevice(ctx, store.Device{
		TenantID: tenant.ID, MachineID: "M1", Hostname: "alpha-laptop", OS: "windows",
	})
	if err != nil {
		t.Fatalf("enroll device: %v", err)
	}

	svc := commands.New(env.DB, time.Now)
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	go svc.Run(runCtx, nil)

	done := make(chan bool, 1)
	go func() {
		done <- svc.Pending().Wait(ctx, tenant.ID, device.ID, 6*time.Second)
	}()

	// Give the waiter a moment to register before the poller has anything to
	// find, then queue the command the way a different replica's console
	// handler would -- through the store alone.
	time.Sleep(100 * time.Millisecond)
	payload, err := json.Marshal(protocol.QueryPayload{Table: "device_info"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.DB.CreateCommand(ctx, tenant.ID, device.ID, protocol.CommandKindQuery, payload, nil); err != nil {
		t.Fatalf("create command: %v", err)
	}

	select {
	case woke := <-done:
		if !woke {
			t.Error("the pending waiter timed out despite a command queued through the store")
		}
	case <-time.After(6 * time.Second):
		t.Fatal("Run never woke the waiter")
	}
}

func TestServiceRunWakesAResultWaiterForACommandCompletedElsewhere(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()
	tenant := env.NewTenant(t, "alpha-bank")
	device, err := env.DB.EnrollDevice(ctx, store.Device{
		TenantID: tenant.ID, MachineID: "M1", Hostname: "alpha-laptop", OS: "windows",
	})
	if err != nil {
		t.Fatalf("enroll device: %v", err)
	}

	payload, err := json.Marshal(protocol.QueryPayload{Table: "device_info"})
	if err != nil {
		t.Fatal(err)
	}
	cmd, err := env.DB.CreateCommand(ctx, tenant.ID, device.ID, protocol.CommandKindQuery, payload, nil)
	if err != nil {
		t.Fatalf("create command: %v", err)
	}

	svc := commands.New(env.DB, time.Now)
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	go svc.Run(runCtx, nil)

	done := make(chan bool, 1)
	go func() {
		done <- svc.Results().Wait(ctx, cmd.ID, 6*time.Second)
	}()

	time.Sleep(100 * time.Millisecond)
	answer, err := json.Marshal(protocol.DeviceInfoResult{Hostname: "alpha-laptop", OS: "windows"})
	if err != nil {
		t.Fatal(err)
	}
	if err := env.DB.CompleteCommand(ctx, tenant.ID, device.ID, cmd.ID, answer, ""); err != nil {
		t.Fatalf("complete command: %v", err)
	}

	select {
	case woke := <-done:
		if !woke {
			t.Error("the result waiter timed out despite the command being completed through the store")
		}
	case <-time.After(6 * time.Second):
		t.Fatal("Run never woke the waiter")
	}
}

// TestServiceRunStopsWhenItsContextEnds: Run must not leak past the server
// shutdown that owns it.
func TestServiceRunStopsWhenItsContextEnds(t *testing.T) {
	env := storetest.Start(t)
	svc := commands.New(env.DB, time.Now)
	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan struct{})
	go func() {
		svc.Run(ctx, nil)
		close(done)
	}()

	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not return after its context was cancelled")
	}
}
