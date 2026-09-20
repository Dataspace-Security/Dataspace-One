package commands

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
)

// --- PendingNotifier --------------------------------------------------------

func TestPendingNotifierWakesAWaiter(t *testing.T) {
	n := NewPendingNotifier()
	tenantID, deviceID := uuid.New(), uuid.New()

	done := make(chan bool, 1)
	go func() {
		done <- n.Wait(context.Background(), tenantID, deviceID, time.Second)
	}()

	time.Sleep(20 * time.Millisecond)
	n.Notify(tenantID, deviceID)

	select {
	case woke := <-done:
		if !woke {
			t.Error("waiter timed out despite a notification for its (tenant, device)")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("waiter never returned")
	}
}

func TestPendingNotifierIsScopedToADevice(t *testing.T) {
	n := NewPendingNotifier()
	tenantID, deviceA, deviceB := uuid.New(), uuid.New(), uuid.New()

	done := make(chan bool, 1)
	go func() {
		done <- n.Wait(context.Background(), tenantID, deviceA, 300*time.Millisecond)
	}()

	time.Sleep(20 * time.Millisecond)
	n.Notify(tenantID, deviceB)

	if woke := <-done; woke {
		t.Error("a command queued for another device woke this device's waiter")
	}
}

func TestPendingNotifierTimesOutWithNoNotification(t *testing.T) {
	n := NewPendingNotifier()

	start := time.Now()
	if woke := n.Wait(context.Background(), uuid.New(), uuid.New(), 100*time.Millisecond); woke {
		t.Error("Wait reported a command that was never queued")
	}
	if elapsed := time.Since(start); elapsed < 100*time.Millisecond {
		t.Errorf("Wait returned after %v, want at least the 100ms timeout", elapsed)
	}
}

func TestPendingNotifierRespectsContextCancellation(t *testing.T) {
	n := NewPendingNotifier()
	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan bool, 1)
	go func() {
		done <- n.Wait(ctx, uuid.New(), uuid.New(), time.Minute)
	}()

	time.Sleep(20 * time.Millisecond)
	cancel()

	select {
	case woke := <-done:
		if woke {
			t.Error("Wait reported a command after its context was cancelled")
		}
	case <-time.After(time.Second):
		t.Fatal("Wait did not return when its context was cancelled -- a disconnected agent would hold a goroutine")
	}
}

// TestPendingNotifierDropsExtraNotifications: Notify must never block on a
// waiter that is not currently receiving -- the channel is buffered by one
// and the send is non-blocking, so a burst of notifications before Wait
// reads any of them costs nothing beyond the one bit "something changed".
func TestPendingNotifierDropsExtraNotifications(t *testing.T) {
	n := NewPendingNotifier()
	tenantID, deviceID := uuid.New(), uuid.New()

	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 5 {
			n.Notify(tenantID, deviceID)
		}
	}()

	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Notify blocked with no active waiter")
	}
}

// --- ResultNotifier -----------------------------------------------------

func TestResultNotifierWakesAWaiter(t *testing.T) {
	n := NewResultNotifier()
	commandID := uuid.New()

	done := make(chan bool, 1)
	go func() {
		done <- n.Wait(context.Background(), commandID, time.Second)
	}()

	time.Sleep(20 * time.Millisecond)
	n.Notify(commandID)

	select {
	case woke := <-done:
		if !woke {
			t.Error("waiter timed out despite a notification for its command id")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("waiter never returned")
	}
}

func TestResultNotifierIsScopedToACommand(t *testing.T) {
	n := NewResultNotifier()
	commandA, commandB := uuid.New(), uuid.New()

	done := make(chan bool, 1)
	go func() {
		done <- n.Wait(context.Background(), commandA, 300*time.Millisecond)
	}()

	time.Sleep(20 * time.Millisecond)
	n.Notify(commandB)

	if woke := <-done; woke {
		t.Error("a different command's answer woke this waiter")
	}
}

func TestResultNotifierRespectsContextCancellation(t *testing.T) {
	n := NewResultNotifier()
	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan bool, 1)
	go func() {
		done <- n.Wait(ctx, uuid.New(), time.Minute)
	}()

	time.Sleep(20 * time.Millisecond)
	cancel()

	select {
	case woke := <-done:
		if woke {
			t.Error("Wait reported an answer after its context was cancelled")
		}
	case <-time.After(time.Second):
		t.Fatal("Wait did not return when its context was cancelled")
	}
}
