package bundle_test

import (
	"context"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/bundle"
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

// A notification that arrives while the caller is still checking must not be
// lost. Check-then-wait loses it: the bundle is not there yet, the promotion
// lands, and the waiter registers a moment too late and sleeps out the whole
// poll. WaitUntil registers first, so the check runs with the waiter in place.
func TestWaitUntilDoesNotLoseANotificationDuringTheFirstCheck(t *testing.T) {
	n := bundle.NewNotifier()
	tenant := uuid.New()

	calls := 0
	check := func() bool {
		calls++
		if calls == 1 {
			n.NotifyTenant(tenant, 3) // lands mid-check
			return false              // and the check, which started earlier, saw nothing
		}
		return true // by the next look the bundle is there
	}

	start := time.Now()
	got := n.WaitUntil(context.Background(), tenant, nil, 5*time.Second, time.Minute, check)
	if !got {
		t.Fatal("WaitUntil timed out; the notification sent during the check was lost")
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("took %s; the missed notification should have woken it at once", d)
	}
}

// A wake-up that finds nothing for this caller (a promotion that has not
// reached its ring) is not the end of the wait.
func TestWaitUntilKeepsWaitingAfterAWakeThatFindsNothing(t *testing.T) {
	n := bundle.NewNotifier()
	tenant := uuid.New()

	ready := make(chan struct{})
	check := func() bool {
		select {
		case <-ready:
			return true
		default:
			return false
		}
	}

	done := make(chan bool, 1)
	go func() { done <- n.WaitUntil(context.Background(), tenant, nil, 5*time.Second, time.Minute, check) }()
	time.Sleep(100 * time.Millisecond)

	n.NotifyTenant(tenant, 3) // wakes it; check still says no
	select {
	case <-done:
		t.Fatal("WaitUntil returned after a wake-up that delivered nothing")
	case <-time.After(300 * time.Millisecond):
	}

	close(ready)
	n.NotifyTenant(tenant, 4)
	select {
	case got := <-done:
		if !got {
			t.Fatal("WaitUntil timed out instead of delivering")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("WaitUntil never delivered after the second notification")
	}
}

// A promotion on another replica reaches this one only through the database,
// which the notifier does not poll. The periodic re-check bounds how long such
// a change can go unseen.
func TestWaitUntilRechecksPeriodicallyWithoutAnyNotification(t *testing.T) {
	n := bundle.NewNotifier()
	tenant := uuid.New()

	start := time.Now()
	check := func() bool { return time.Since(start) > 250*time.Millisecond }

	got := n.WaitUntil(context.Background(), tenant, nil, 5*time.Second, 100*time.Millisecond, check)
	if !got {
		t.Fatal("WaitUntil timed out; the periodic re-check never saw the change")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("took %s; the re-check interval is 100ms", d)
	}
}

func TestWaitUntilTimesOutWhenNothingEverArrives(t *testing.T) {
	n := bundle.NewNotifier()
	got := n.WaitUntil(context.Background(), uuid.New(), nil, 200*time.Millisecond, 50*time.Millisecond,
		func() bool { return false })
	if got {
		t.Fatal("WaitUntil reported delivery with nothing to deliver")
	}
}
