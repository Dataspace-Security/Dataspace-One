// Package commands wakes long-polling connections on both ends of an
// operator command: the agent waiting for something new to answer, and the
// console waiting for that answer to arrive. Same shape as
// internal/server/bundle's Notifier, applied to a different pair of
// questions -- a connection held per replica, woken in-process for a write
// on that replica, and picked up by a shared poller for a write on another
// one, so a fleet of held connections costs one query per interval rather
// than one per connection.
package commands

import (
	"context"
	"sync"
	"time"

	"github.com/google/uuid"
)

// pollInterval mirrors bundle's: a couple of seconds of detection latency
// across replicas is free next to the tens-of-seconds a live query is
// already waiting.
const pollInterval = 2 * time.Second

type pendingKey struct {
	tenantID uuid.UUID
	deviceID uuid.UUID
}

// PendingNotifier wakes an agent's long-poll for new commands.
type PendingNotifier struct {
	mu      sync.Mutex
	waiters map[pendingKey]map[chan struct{}]struct{}
}

func NewPendingNotifier() *PendingNotifier {
	return &PendingNotifier{waiters: make(map[pendingKey]map[chan struct{}]struct{})}
}

// Wait blocks until a command is queued for (tenantID, deviceID), the
// context ends, or timeout expires. Reports whether something arrived --
// the caller still has to read PendingCommands to find out what, the same
// way a bundle long-poll re-reads the store rather than trusting the wake.
func (n *PendingNotifier) Wait(ctx context.Context, tenantID, deviceID uuid.UUID, timeout time.Duration) bool {
	key := pendingKey{tenantID, deviceID}
	ch := make(chan struct{}, 1)

	n.mu.Lock()
	if n.waiters[key] == nil {
		n.waiters[key] = make(map[chan struct{}]struct{})
	}
	n.waiters[key][ch] = struct{}{}
	n.mu.Unlock()

	defer func() {
		n.mu.Lock()
		delete(n.waiters[key], ch)
		if len(n.waiters[key]) == 0 {
			delete(n.waiters, key)
		}
		n.mu.Unlock()
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case <-ch:
		return true
	case <-timer.C:
		return false
	case <-ctx.Done():
		return false
	}
}

// Notify wakes every waiter for one device.
func (n *PendingNotifier) Notify(tenantID, deviceID uuid.UUID) {
	key := pendingKey{tenantID, deviceID}
	n.mu.Lock()
	defer n.mu.Unlock()
	for ch := range n.waiters[key] {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// ResultNotifier wakes a console request waiting on one command's answer.
// Keyed by command id alone -- a UUID is already globally unique, and the
// console call that creates a Wait already knows which tenant it asked
// about, so there is nothing a tenant scope in this key would add.
type ResultNotifier struct {
	mu      sync.Mutex
	waiters map[uuid.UUID]map[chan struct{}]struct{}
}

func NewResultNotifier() *ResultNotifier {
	return &ResultNotifier{waiters: make(map[uuid.UUID]map[chan struct{}]struct{})}
}

func (n *ResultNotifier) Wait(ctx context.Context, commandID uuid.UUID, timeout time.Duration) bool {
	ch := make(chan struct{}, 1)

	n.mu.Lock()
	if n.waiters[commandID] == nil {
		n.waiters[commandID] = make(map[chan struct{}]struct{})
	}
	n.waiters[commandID][ch] = struct{}{}
	n.mu.Unlock()

	defer func() {
		n.mu.Lock()
		delete(n.waiters[commandID], ch)
		if len(n.waiters[commandID]) == 0 {
			delete(n.waiters, commandID)
		}
		n.mu.Unlock()
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case <-ch:
		return true
	case <-timer.C:
		return false
	case <-ctx.Done():
		return false
	}
}

func (n *ResultNotifier) Notify(commandID uuid.UUID) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for ch := range n.waiters[commandID] {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}
