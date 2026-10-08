package bundle_test

import (
	"context"
	"testing"
	"time"

	"github.com/dataspace-security/dlp/internal/server/bundle"
	"github.com/google/uuid"
)

// waitAsync starts a Wait and reports its result on a channel, and returns
// only once the waiter is registered, so a notification sent next cannot be
// lost to a race with registration.
func waitAsync(n *bundle.Notifier, tenant uuid.UUID, group *uuid.UUID, since int64) <-chan bool {
	out := make(chan bool, 1)
	go func() {
		out <- n.Wait(context.Background(), tenant, group, since, 2*time.Second)
	}()
	time.Sleep(50 * time.Millisecond)
	return out
}

// A ring promotion makes an existing bundle visible to more devices without
// publishing anything, so it has no group to notify by. NotifyTenant must wake
// every waiter in the tenant, tenant-wide and grouped alike.
func TestNotifyTenantWakesEveryTargetInTheTenant(t *testing.T) {
	n := bundle.NewNotifier()
	tenant, group := uuid.New(), uuid.New()

	wide := waitAsync(n, tenant, nil, 2)
	grouped := waitAsync(n, tenant, &group, 2)

	n.NotifyTenant(tenant, 3)

	for name, ch := range map[string]<-chan bool{"tenant-wide": wide, "grouped": grouped} {
		select {
		case got := <-ch:
			if !got {
				t.Errorf("%s waiter timed out; it should have been woken", name)
			}
		case <-time.After(time.Second):
			t.Errorf("%s waiter was not woken", name)
		}
	}
}

func TestNotifyTenantLeavesOtherTenantsAlone(t *testing.T) {
	n := bundle.NewNotifier()
	mine, theirs := uuid.New(), uuid.New()

	other := waitAsync(n, theirs, nil, 2)
	n.NotifyTenant(mine, 3)

	select {
	case <-other:
		t.Fatal("a promotion in one tenant woke another tenant's agent")
	case <-time.After(300 * time.Millisecond):
	}
}
