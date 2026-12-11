package agent

import (
	"context"
	"errors"
	"sync/atomic"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/collector"
	"github.com/dataspace-security/dssone/internal/agent/verdict"
	"github.com/dataspace-security/dssone/internal/policy"
)

// appChannels reports which app channels the current bundle's policies name.
func (a *Agent) appChannels() map[string]bool {
	b := a.cache.Bundle()
	out := map[string]bool{}
	if b.Names(policy.Bluetooth) {
		out[collector.ChannelBluetooth] = true
	}
	if b.Names(policy.Messaging) {
		out[collector.ChannelMessaging] = true
	}
	if b.Names(policy.RDP) {
		out[collector.ChannelRDP] = true
	}
	if b.Names(policy.FileTransfer) {
		out[collector.ChannelFileTransfer] = true
	}
	return out
}

// maxSampledHandlers bounds the observations from the sampled app-channel
// sensor (Windows, macOS) being decided at once.
const maxSampledHandlers = 8

// boundedEmit runs handle for each observation on its own goroutine, at most
// limit at a time; an observation arriving while all are busy is dropped and
// counted by onDrop rather than starting an unbounded number of goroutines.
func boundedEmit(limit int, handle func(collector.Observation), onDrop func()) func(collector.Observation) {
	sem := make(chan struct{}, limit)
	return func(obs collector.Observation) {
		select {
		case sem <- struct{}{}:
			go func() {
				defer func() { <-sem }()
				handle(obs)
			}()
		default:
			onDrop()
		}
	}
}

// appGateRetry is how long after a failed start the gate is tried again.
var appGateRetry = 10 * time.Minute

// startAppGate is a seam for tests.
var startAppGate = verdict.StartAppGate

// appChannelsLoop runs the Bluetooth and messaging-app gate while a policy
// names either channel, and lifts it when none does: on a machine without
// such a policy no file open goes through it at all. It runs in monitor mode
// too (the verdict is recorded and the open allowed), so a monitor-first
// rollout sees what enforcing would stop.
func (a *Agent) appChannelsLoop(ctx context.Context) {
	const check = 30 * time.Second
	var current atomic.Value
	current.Store(map[string]bool{})
	var stop context.CancelFunc
	var failedAt atomic.Int64 // unix seconds of the last start that failed
	done := make(chan struct{})
	close(done)
	for {
		want := a.appChannels()
		current.Store(want)
		running := stop != nil
		select {
		case <-done:
			// The gate ended on its own: release its context before a
			// restart overwrites the cancel func.
			if stop != nil {
				stop()
				stop = nil
			}
			running = false
		default:
		}
		switch {
		case len(want) > 0 && !running && time.Since(time.Unix(failedAt.Load(), 0)) > appGateRetry:
			gctx, cancel := context.WithCancel(ctx)
			stop = cancel
			done = make(chan struct{})
			go func(finished chan struct{}) {
				defer close(finished)
				err := a.runAppChannels(gctx, verdict.AppGateOptions{
					Channels: func() map[string]bool { return current.Load().(map[string]bool) },
				})
				switch {
				case err == nil || gctx.Err() != nil:
				case errors.Is(err, verdict.ErrNoShim):
					failedAt.Store(time.Now().Add(100 * 365 * 24 * time.Hour).Unix())
					a.log.Info("app-channel sensor (Bluetooth, messaging, RDP, file transfer) not available on this platform")
				default:
					failedAt.Store(time.Now().Unix())
					a.log.Warn("app-channel sensor unavailable; Bluetooth, messaging, RDP and file-transfer reads are not seen", "err", err, "retry_in", appGateRetry)
				}
			}(done)
		case len(want) == 0 && running:
			stop()
			stop = nil
			a.log.Info("app-channel sensor lifted: no policy names those channels")
		}
		select {
		case <-ctx.Done():
			if stop != nil {
				stop()
			}
			return
		case <-time.After(check):
		}
	}
}

// screenCaptureLoop runs the screenshot watch while a policy names the
// screenshot channel, like appChannelsLoop.
func (a *Agent) screenCaptureLoop(ctx context.Context) {
	const check = 30 * time.Second
	var stop context.CancelFunc
	var failedAt atomic.Int64 // unix seconds
	done := make(chan struct{})
	close(done)
	for {
		want := a.cache.Bundle().Names(policy.Screenshot)
		running := stop != nil
		select {
		case <-done:
			if stop != nil {
				stop()
			}
			running, stop = false, nil
		default:
		}
		switch {
		case want && !running && time.Since(time.Unix(failedAt.Load(), 0)) > appGateRetry:
			gctx, cancel := context.WithCancel(ctx)
			stop = cancel
			done = make(chan struct{})
			finished := done
			go func() {
				defer close(finished)
				if err := screenCapture(gctx, a); err != nil && gctx.Err() == nil {
					if errors.Is(err, verdict.ErrNoShim) {
						a.log.Info("screenshot watch not available on this platform")
						failedAt.Store(time.Now().Add(100 * 365 * 24 * time.Hour).Unix())
						return
					}
					failedAt.Store(time.Now().Unix())
					a.log.Warn("screenshot watch unavailable", "err", err, "retry_in", appGateRetry)
				}
			}()
		case !want && running:
			stop()
			stop = nil
		}
		select {
		case <-ctx.Done():
			if stop != nil {
				stop()
			}
			return
		case <-time.After(check):
		}
	}
}

// screenCapture is a seam for tests.
var screenCapture = func(ctx context.Context, a *Agent) error { return a.screenCapture(ctx) }
