package agent

import (
	"context"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/config"
	patchengine "github.com/dataspace-security/dssone/internal/agent/patch"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// Presence: how the control plane tells a closed laptop from a machine whose
// agent was killed.
//
// The agent beats every few minutes (config.DefaultHeartbeatInterval, or what
// the server asks for). Before the machine sleeps or shuts down it sends one
// more beat that says so -- a goodbye -- and the server then expects the
// silence. Three missed beats with no goodbye, on a machine that would have
// said one, is the "missed check-ins" gap: something stopped the agent or cut
// it off, and an administrator hears within minutes rather than a day later.

// Bounds on the interval the server may ask for. Below a minute is load for no
// gain at fleet scale; above fifteen minutes "three missed check-ins" stops
// meaning "soon".
const (
	minHeartbeatInterval = time.Minute
	maxHeartbeatInterval = 15 * time.Minute
)

// goodbyeHold is how long after a goodbye the heartbeat loop holds its
// ordinary beats: an ordinary beat in the seconds between "going to sleep" and
// the machine actually suspending would tell the server the machine is still
// up. Bounded, so a resume notice that never comes cannot silence the agent.
const goodbyeHold = 30 * time.Second

// goodbyeTimeout bounds the goodbye beat. Windows gives a service about two
// seconds to answer a suspend notice, and a shutdown waits on us; a goodbye
// that cannot be delivered in that time is simply not delivered.
const goodbyeTimeout = 2 * time.Second

// wakeCheckEvery is how often the agent looks for a sleep it did not see
// coming (wall clock jumped ahead of the monotonic one), and wakeJump how
// large that jump must be to count.
const (
	wakeCheckEvery = 15 * time.Second
	wakeJump       = 2 * time.Minute
)

// PowerEvent is the service manager telling the agent the machine is about to
// sleep, shut down, or has resumed. Done, when set, is closed once the agent
// has acted on it, so the sender can hold the transition until the goodbye is
// out (within its own deadline).
type PowerEvent struct {
	// Reason is protocol.DepartSleep, protocol.DepartShutdown, or PowerResume.
	Reason string
	Done   chan struct{}
}

// PowerResume is the PowerEvent reason for a machine that has woken.
const PowerResume = "resume"

// heartbeatEvery is the current beat interval: the server's request when it
// made one, otherwise the configured one.
func (a *Agent) heartbeatEvery() time.Duration {
	if d := time.Duration(a.hbInterval.Load()); d > 0 {
		return d
	}
	if a.cfg.HeartbeatInterval > 0 {
		return a.cfg.HeartbeatInterval
	}
	return config.DefaultHeartbeatInterval
}

// adoptServerInterval applies the interval a heartbeat response asked for.
// Zero (a server that predates the field) leaves the agent's own.
func (a *Agent) adoptServerInterval(seconds int) {
	if seconds <= 0 {
		return
	}
	d := time.Duration(seconds) * time.Second
	d = max(minHeartbeatInterval, min(d, maxHeartbeatInterval))
	if old := time.Duration(a.hbInterval.Swap(int64(d))); old != d && old != 0 {
		a.log.Info("heartbeat interval changed by the control plane", "from", old, "to", d)
	}
}

// nudgeHeartbeat asks the heartbeat loop to beat now rather than at its next
// tick: after a wake, so the console sees the machine back at once.
func (a *Agent) nudgeHeartbeat() {
	select {
	case a.beatNow <- struct{}{}:
	default:
	}
}

// sayGoodbye sends the last beat before the agent goes quiet. Best effort: a
// goodbye that fails leaves the server to count the silence as unexpected,
// which errs towards telling someone.
func (a *Agent) sayGoodbye(reason string) {
	if reason == "" {
		return
	}
	now := time.Now()
	prev := a.departedAt.Load()
	if prev != 0 && now.Sub(time.Unix(0, prev)) < goodbyeHold {
		return // already said: a shutdown notice, then the stop it causes
	}
	if !a.departedAt.CompareAndSwap(prev, now.UnixNano()) {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), goodbyeTimeout)
	defer cancel()
	beat := a.heartbeat()
	beat.Departing = reason
	// EventsDropped is a delta the server adds up, cleared here only once a
	// beat carrying it is acknowledged. Before a sleep the agent keeps
	// running, and the first beat after waking reports the same delta -- so
	// a sleep goodbye carries none. When the process is ending (shutdown,
	// stop) this is the last chance to report it, and it is committed below.
	if reason == protocol.DepartSleep {
		beat.Health.EventsDropped = 0
		beat.Health.Drops = nil
	}
	if _, err := a.api().Heartbeat(ctx, beat); err != nil {
		a.log.Debug("goodbye heartbeat not delivered", "reason", reason, "err", err)
		return
	}
	a.spool.CommitDrops(beat.Health.Drops)
	a.log.Info("told the control plane this machine is going quiet", "reason", reason)
}

// powerLoop acts on the service manager's power notices until ctx ends.
func (a *Agent) powerLoop(ctx context.Context, events <-chan PowerEvent) {
	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-events:
			if !ok {
				return
			}
			switch ev.Reason {
			case PowerResume:
				a.departedAt.Store(0)
				a.nudgeHeartbeat()
			default:
				a.sayGoodbye(ev.Reason)
			}
			if ev.Done != nil {
				close(ev.Done)
			}
		}
	}
}

// wakeWatch notices a sleep after the fact. The monotonic clock does not
// advance while Linux and macOS are suspended, so the heartbeat timer would
// otherwise wait out a full interval after the lid opens; a wall clock far
// ahead of the monotonic one means the machine was asleep, and the agent beats
// at once. A clock stepped forward looks the same and costs one early beat.
func (a *Agent) wakeWatch(ctx context.Context) {
	t := time.NewTicker(wakeCheckEvery)
	defer t.Stop()
	last := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			mono := now.Sub(last)
			wall := now.Round(0).Sub(last.Round(0))
			last = now
			if wall-mono > wakeJump {
				a.log.Info("machine woke from sleep", "asleep_for", (wall - mono).Round(time.Second))
				a.departedAt.Store(0)
				a.nudgeHeartbeat()
			}
		}
	}
}

// holdingBeats reports whether a goodbye went out moments ago.
func (a *Agent) holdingBeats(now time.Time) bool {
	at := a.departedAt.Load()
	return at != 0 && now.Sub(time.Unix(0, at)) < goodbyeHold
}

// announcesDeparture decides Health.AnnouncesDeparture once at start: true
// where silence without a goodbye is news. A Windows service gets suspend and
// shutdown notices from the service manager. A Linux machine without a battery
// -- a server, a VM, a desktop -- does not sleep in practice and says goodbye
// on shutdown. A laptop on Linux, any Mac, and a per-user install can go quiet
// without warning, so they are left to the tenant's silent threshold.
func announcesDeparture(powerEvents bool, userMode bool) bool {
	if userMode {
		return false
	}
	switch runtime.GOOS {
	case "windows":
		return powerEvents
	case "linux":
		// Without systemd a shutdown cannot be told from a stop (stopReason),
		// so this machine cannot promise a goodbye: a container, or a
		// minimal VM, stays on the silent threshold.
		if !systemdRunning() {
			return false
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return !patchengine.HasBattery(ctx)
	default:
		return false
	}
}

// systemdRunning reports whether systemd is the init system: it creates
// /run/systemd/system at boot (sd_booted(3)).
func systemdRunning() bool {
	fi, err := os.Stat("/run/systemd/system")
	return err == nil && fi.IsDir()
}

// stopReason is why the agent is stopping when the service manager did not
// say: on Linux, systemd reports "stopping" while the system shuts down.
// Elsewhere a shutdown arrives as a PowerEvent first (Windows) or cannot be
// told from a stop (macOS), and no goodbye is better than a wrong one.
func stopReason() string {
	switch runtime.GOOS {
	case "linux":
		if !systemdRunning() {
			// A container being deleted, or an init that cannot say: a
			// wrong "stopped" would raise a critical gap for a machine that
			// simply went away.
			return ""
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		out, _ := exec.CommandContext(ctx, "systemctl", "is-system-running").Output()
		if strings.TrimSpace(string(out)) == "stopping" {
			return protocol.DepartShutdown
		}
		return protocol.DepartStopped
	case "windows":
		return protocol.DepartStopped
	default:
		return ""
	}
}
