package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/patch/patchtypes"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// Restarting after an update, under the tenant's reboot policy.
//
// The server sends the tenant's policy on every patch sync
// (protocol.PatchRebootPolicy). When an install this manager ran needs a
// restart, and the ticket's own reboot rule is not "never", the restart is
// handed to the policy instead of the ticket's legacy rule:
//
//   - never: nothing restarts the machine; the server shows the restart as
//     pending on the device page;
//   - window: restart inside the maintenance window, after the countdown;
//   - deferrable: ask the user "Restart now?" (Yes restarts after a one-minute
//     warning, No defers by one step). The user may defer up to MaxDeferrals
//     times and until MaxDeferHours after the restart became pending; after
//     that the restart is forced, in the maintenance window when there is
//     one, with the countdown as the warning. No answer is not consent and
//     not a deferral: the user is asked again a step later.
//
// The decision is decideReboot, a pure function of the policy, the persisted
// state and the clock, proved by a table test. The state lives in
// reboot_state.json so a restart of the agent does not reset the user's
// deferral count, and the last policy is kept with it so a device that cannot
// reach the server keeps to the rule it had.
//
// What the user sees on Windows is the same session message box the install
// prompt uses (WTSSendMessageW, prompt_windows.go), and the forced restart's
// warning is shutdown.exe's own countdown notice. On macOS and Linux the
// prompt is asked in the person's own session (prompt_session.go: osascript,
// zenity, kdialog or notify-send) and the forced restart's warning is a
// desktop notice beside shutdown's own broadcast. Where no prompt program
// exists the question is logged and treated as no answer.
//
// Neither the question nor a forced restart interrupts a call or a
// presentation (busy.go): the manager looks again in busyRecheck, for at
// most maxBusyHold, without using a deferral.

// rebootStateFile is the state file under the agent's data directory.
const rebootStateFile = "reboot_state.json"

// rebootNowCountdown is the warning before a restart the user asked for.
const rebootNowCountdown = time.Minute

// rebootState is the persisted reboot state.
type rebootState struct {
	Policy *protocol.PatchRebootPolicy `json:"policy,omitempty"`
	// PendingSince is when an install of ours left a restart pending; zero
	// when none is.
	PendingSince  time.Time `json:"pending_since,omitempty"`
	Deferrals     int       `json:"deferrals,omitempty"`
	DeferredUntil time.Time `json:"deferred_until,omitempty"`
	PromptedAt    time.Time `json:"prompted_at,omitempty"`
	// ForcedAt is when a restart was scheduled (forced or asked for); the
	// machine is going down, so nothing more is decided until it has.
	ForcedAt time.Time `json:"forced_at,omitempty"`
	// BusyUntil holds the restart back for a call or a presentation;
	// BusyHeldSince is when that started (busy.go).
	BusyUntil     time.Time `json:"busy_until,omitempty"`
	BusyHeldSince time.Time `json:"busy_held_since,omitempty"`
}

// rebootAction is what decideReboot calls for.
type rebootAction int

const (
	rebootWait rebootAction = iota
	rebootAsk
	rebootForce
)

// rebootDecision is decideReboot's answer.
type rebootDecision struct {
	Action rebootAction
	// Deadline is when the restart stops being deferrable (zero: none by
	// time), for the prompt's wording.
	Deadline time.Time
	Reason   string
}

func rebootStep(p protocol.PatchRebootPolicy) time.Duration {
	if p.DeferStepMinutes > 0 {
		return time.Duration(p.DeferStepMinutes) * time.Minute
	}
	return time.Hour
}

func rebootCountdown(p protocol.PatchRebootPolicy) time.Duration {
	if p.CountdownMinutes > 0 {
		return time.Duration(p.CountdownMinutes) * time.Minute
	}
	return 10 * time.Minute
}

// rebootDeadline is when deferring ends by time (zero when the policy has no
// time limit).
func rebootDeadline(p protocol.PatchRebootPolicy, s rebootState) time.Time {
	if p.MaxDeferHours <= 0 || s.PendingSince.IsZero() {
		return time.Time{}
	}
	return s.PendingSince.Add(time.Duration(p.MaxDeferHours) * time.Hour)
}

// decideReboot applies the policy. It never reads the clock or the disk.
func decideReboot(p protocol.PatchRebootPolicy, s rebootState, now time.Time) rebootDecision {
	if s.PendingSince.IsZero() {
		return rebootDecision{Reason: "no restart pending"}
	}
	if !s.ForcedAt.IsZero() {
		return rebootDecision{Reason: "a restart is already scheduled"}
	}
	inWin := patchtypes.InWindow(p.WindowStart, p.WindowEnd, now)
	switch p.Mode {
	case protocol.RebootModeWindow:
		if inWin {
			return rebootDecision{Action: rebootForce, Reason: "inside the maintenance window"}
		}
		return rebootDecision{Reason: "waiting for the maintenance window"}
	case protocol.RebootModeDeferrable:
		deadline := rebootDeadline(p, s)
		exhausted := (p.MaxDeferrals > 0 && s.Deferrals >= p.MaxDeferrals) ||
			(!deadline.IsZero() && !now.Before(deadline))
		if exhausted {
			if p.WindowStart != "" && !inWin {
				return rebootDecision{Reason: "deferrals used up; the restart is forced in the next maintenance window"}
			}
			return rebootDecision{Action: rebootForce, Deadline: deadline, Reason: "deferrals used up"}
		}
		due := s.DeferredUntil
		if !s.PromptedAt.IsZero() {
			if next := s.PromptedAt.Add(rebootStep(p)); next.After(due) {
				due = next
			}
		}
		if now.Before(due) {
			return rebootDecision{Deadline: deadline, Reason: "deferred by the user"}
		}
		return rebootDecision{Action: rebootAsk, Deadline: deadline, Reason: "ask the user"}
	}
	return rebootDecision{Reason: "the reboot policy does not restart this machine"}
}

// deferReboot is the state after the user said "later": one more deferral,
// for one step, never past the time limit.
func deferReboot(p protocol.PatchRebootPolicy, s rebootState, now time.Time) rebootState {
	s.Deferrals++
	s.PromptedAt = now
	until := now.Add(rebootStep(p))
	if dl := rebootDeadline(p, s); !dl.IsZero() && until.After(dl) {
		until = dl
	}
	s.DeferredUntil = until
	return s
}

// rebootPrompt is what the user is asked.
func rebootPrompt(p protocol.PatchRebootPolicy, s rebootState, d rebootDecision) Prompt {
	left := ""
	if p.MaxDeferrals > 0 {
		left = fmt.Sprintf(" You can put it off %d more time(s).", max(0, p.MaxDeferrals-s.Deferrals))
	}
	when := ""
	if !d.Deadline.IsZero() {
		when = fmt.Sprintf(" It will restart by itself after %s.", d.Deadline.Local().Format("Mon 2 Jan 15:04"))
	}
	return Prompt{
		Title: "Restart needed",
		Message: fmt.Sprintf("Updates were installed on this computer and it needs to restart to finish.%s%s\n\n"+
			"Yes = restart in one minute (save your work first), No = remind me in %s.",
			left, when, rebootStep(p).Round(time.Minute)),
		DeadlineAt: d.Deadline,
		CanDefer:   true,
	}
}

// countdownRebooter restarts after a given warning. Windows implements it;
// elsewhere the platform's own Reboot is used.
type countdownRebooter interface {
	RebootIn(ctx context.Context, reason string, after time.Duration) error
}

// --- persistence --------------------------------------------------------

func (m *Manager) rebootPath() string { return filepath.Join(m.opt.DataDir, rebootStateFile) }

func (m *Manager) loadReboot() rebootState {
	var s rebootState
	b, err := os.ReadFile(m.rebootPath())
	if err != nil {
		return s
	}
	if err := json.Unmarshal(b, &s); err != nil {
		m.log.Warn("reboot state is corrupt; starting from none", "path", m.rebootPath(), "err", err)
		return rebootState{}
	}
	return s
}

func (m *Manager) saveReboot(s rebootState) {
	b, err := json.Marshal(s)
	if err != nil {
		return
	}
	tmp := m.rebootPath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		m.log.Debug("could not write the reboot state", "err", err)
		return
	}
	if err := os.Rename(tmp, m.rebootPath()); err != nil {
		m.log.Debug("could not write the reboot state", "err", err)
	}
}

// updateReboot applies fn to the persisted state under the manager lock.
func (m *Manager) updateReboot(fn func(*rebootState)) rebootState {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.loadReboot()
	fn(&s)
	m.saveReboot(s)
	return s
}

// setRebootPolicy keeps the tenant policy from a sync (nil clears it).
func (m *Manager) setRebootPolicy(p *protocol.PatchRebootPolicy) {
	m.updateReboot(func(s *rebootState) { s.Policy = p })
}

// rebootManaged reports whether a tenant reboot policy governs restarts.
func (m *Manager) rebootManaged() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.loadReboot().Policy != nil
}

// noteRebootPending records that an install of ours left a restart pending.
func (m *Manager) noteRebootPending() {
	now := m.now()
	m.updateReboot(func(s *rebootState) {
		if s.PendingSince.IsZero() {
			s.PendingSince = now
		}
	})
}

// noteRebootDone clears the state once the OS no longer reports a restart
// pending (the machine restarted).
func (m *Manager) noteRebootDone() {
	m.updateReboot(func(s *rebootState) {
		p := s.Policy
		*s = rebootState{Policy: p}
	})
}

// rebootHealthPath returns the path of the post-restart health list.
func (m *Manager) rebootHealthPath() string { return filepath.Join(m.opt.DataDir, rebootHealthFile) }

// loadRebootHealth reads the post-restart health list from disk.
func (m *Manager) loadRebootHealth() []rebootHealth {
	b, err := os.ReadFile(m.rebootHealthPath())
	if err != nil {
		return nil
	}
	var l []rebootHealth
	if err := json.Unmarshal(b, &l); err != nil {
		m.log.Warn("ignoring unreadable post-restart health list", "err", err)
		return nil
	}
	return l
}

// saveRebootHealth writes the post-restart health list to disk.
func (m *Manager) saveRebootHealth(l []rebootHealth) {
	if len(l) == 0 {
		_ = os.Remove(m.rebootHealthPath())
		return
	}
	b, err := json.Marshal(l)
	if err != nil {
		return
	}
	if err := writeFileAtomic(m.rebootHealthPath(), b, 0o600); err != nil {
		m.log.Warn("could not save the post-restart health list", "err", err)
	}
}

// rememberRebootHealth records a target that needs a post-restart health check.
func (m *Manager) rememberRebootHealth(deploymentID, packageID string, checks []patchtypes.HealthCheck, exitCode int, detail string) {
	e := rebootHealth{
		DeploymentID: deploymentID, PackageID: packageID, Checks: checks,
		ExitCode: exitCode, Detail: detail, RecordedAt: m.now(),
	}
	l := m.loadRebootHealth()
	out := make([]rebootHealth, 0, len(l)+1)
	for _, x := range l {
		if x.DeploymentID != e.DeploymentID || x.PackageID != e.PackageID {
			out = append(out, x)
		}
	}
	out = append(out, e)
	if len(out) > maxRebootHealth {
		out = out[len(out)-maxRebootHealth:]
	}
	m.saveRebootHealth(out)
}

// runPostRebootHealth processes any post-restart health checks after the OS
// reports that a restart is no longer pending. This is the Manager equivalent
// of the legacy agent's postRebootHealth.
func (m *Manager) runPostRebootHealth(ctx context.Context, rebootPending bool) {
	l := m.loadRebootHealth()
	if len(l) == 0 {
		return
	}
	boot, bootKnown := m.bootTime()
	keep := make([]rebootHealth, 0, len(l))
	changed := false
	for _, e := range l {
		if ctx.Err() != nil {
			keep = append(keep, e)
			continue
		}
		switch rebootHealthDue(e, m.now(), boot, bootKnown, m.started, rebootPending) {
		case rhWait:
			keep = append(keep, e)
			continue
		case rhDrop:
			m.log.Info("no restart after the install for two weeks; post-restart health check dropped",
				"deployment", e.DeploymentID, "package", e.PackageID)
			changed = true
			continue
		}
		if m.reportPostRebootHealth(ctx, e, boot, bootKnown) {
			changed = true
		} else {
			keep = append(keep, e) // server unreachable: try again next cycle
		}
	}
	if changed {
		m.saveRebootHealth(keep)
	}
}

// reportPostRebootHealth checks one target after restart and reports it;
// false means the server could not be reached.
func (m *Manager) reportPostRebootHealth(ctx context.Context, e rebootHealth, boot time.Time, bootKnown bool) bool {
	log := m.log.With("deployment", e.DeploymentID, "package", e.PackageID)
	if m.opt.Platform == nil {
		return false
	}
	ok, detail := m.opt.Platform.Health(ctx, e.Checks)
	health := map[bool]string{true: "ok", false: "failed"}[ok]
	if !ok {
		log.Warn("post-restart health check failed", "detail", detail)
	}
	rctx, cancel := context.WithTimeout(ctx, reportTimeout)
	defer cancel()
	_, err := m.opt.API.PatchSync(rctx, protocol.PatchSyncRequest{
		AgentVersion: m.opt.AgentVersion, LenientTickets: true,
		Targets: []protocol.PatchTargetReport{{
			DeploymentID: e.DeploymentID, PackageID: e.PackageID,
			State:    "installed",
			ExitCode: e.ExitCode,
			Detail:   restartedDetail(e.Detail),
		}},
	})
	var se *serverError
	switch {
	case err == nil:
		log.Info("post-restart health reported", "health", health)
		return true
	case errors.As(err, &se) && se.Code/100 == 4:
		log.Info("post-restart health not recorded by the server", "err", err)
		return true
	default:
		log.Warn("post-restart health report failed; will retry", "err", err)
		return false
	}
}

// bootTime returns the OS boot time when the platform provides it.
func (m *Manager) bootTime() (time.Time, bool) {
	bt, ok := m.opt.Platform.(bootTimer)
	if !ok {
		return time.Time{}, false
	}
	t, err := bt.BootTime()
	if err != nil {
		m.log.Debug("boot time unknown", "err", err)
		return time.Time{}, false
	}
	return t, true
}

// rebootReport fills the sync request's reboot fields.
func (m *Manager) rebootReport(req *protocol.PatchSyncRequest) {
	m.mu.Lock()
	s := m.loadReboot()
	m.mu.Unlock()
	if s.PendingSince.IsZero() {
		return
	}
	req.RebootPending = true
	req.RebootPendingSince = s.PendingSince.UTC().Format(time.RFC3339)
	req.RebootDeferrals = s.Deferrals
	if !s.ForcedAt.IsZero() {
		req.RebootForcedAt = s.ForcedAt.UTC().Format(time.RFC3339)
	}
}

// --- the pass -----------------------------------------------------------

// rebootPass decides about a pending restart once per decision pass.
func (m *Manager) rebootPass(ctx context.Context) {
	m.mu.Lock()
	s := m.loadReboot()
	asking := m.prompting[rebootStateFile]
	m.mu.Unlock()
	if s.Policy == nil || asking {
		return
	}
	d := decideReboot(*s.Policy, s, m.now())
	if d.Action == rebootForce || d.Action == rebootAsk {
		now := m.now()
		if now.Before(s.BusyUntil) {
			return
		}
		busy, why := m.busy(ctx)
		until, since := busyHold(busy, s.BusyHeldSince, now)
		if !until.IsZero() {
			m.updateReboot(func(st *rebootState) { st.BusyUntil, st.BusyHeldSince = until, since })
			m.log.Info("restart held back: the person is in a call or presenting", "why", why, "until", until)
			return
		}
		if !s.BusyHeldSince.IsZero() {
			m.updateReboot(func(st *rebootState) { st.BusyUntil, st.BusyHeldSince = time.Time{}, time.Time{} })
		}
	}
	switch d.Action {
	case rebootForce:
		m.restart(ctx, rebootCountdown(*s.Policy), "Restart required to finish installing approved updates ("+d.Reason+").")
	case rebootAsk:
		m.mu.Lock()
		m.prompting[rebootStateFile] = true
		m.mu.Unlock()
		go func() {
			defer func() {
				if v := recover(); v != nil {
					m.log.Error("restart prompt panicked; continuing", "panic", v)
				}
				m.mu.Lock()
				delete(m.prompting, rebootStateFile)
				m.mu.Unlock()
			}()
			m.askReboot(ctx, *s.Policy, s, d)
		}()
	}
}

// askReboot shows the restart prompt and applies the answer.
func (m *Manager) askReboot(ctx context.Context, p protocol.PatchRebootPolicy, s rebootState, d rebootDecision) {
	if m.opt.Prompter == nil {
		// Nobody can be asked: count it as asked, so the limits run out
		// and the restart is forced at them.
		m.updateReboot(func(st *rebootState) { st.PromptedAt = m.now() })
		return
	}
	m.updateReboot(func(st *rebootState) { st.PromptedAt = m.now() })
	choice, err := m.opt.Prompter.Ask(ctx, rebootPrompt(p, s, d))
	if err != nil {
		if !errors.Is(err, ErrPromptUnsupported) {
			m.log.Debug("restart prompt failed; treated as no answer", "err", err)
		}
		choice = NoAnswer
	}
	switch choice {
	case InstallNow:
		m.log.Info("the user asked to restart now")
		m.restart(ctx, rebootNowCountdown, "Restarting now, as you asked, to finish installing updates.")
	case Defer:
		st := m.updateReboot(func(st *rebootState) { *st = deferReboot(p, *st, m.now()) })
		m.log.Info("the user put the restart off", "deferrals", st.Deferrals, "until", st.DeferredUntil)
		m.Wake()
	}
}

// restart schedules the restart with a warning and records it.
func (m *Manager) restart(ctx context.Context, after time.Duration, reason string) {
	plat := m.opt.Platform
	if plat == nil {
		return
	}
	var err error
	c, countdown := plat.(countdownRebooter)
	if countdown {
		err = c.RebootIn(ctx, reason, after)
	} else {
		err = plat.Reboot(ctx, reason)
	}
	if err != nil {
		m.log.Error("restart failed", "err", err)
		return
	}
	if !countdown {
		// macOS and Linux restart in ten minutes (shutdown -r +10); say so
		// on the person's screen as well as in shutdown's broadcast.
		if why := ShowNotice(ctx, "Restart in 10 minutes", countdownMessage(10*time.Minute, reason)); why != NoticeShown {
			m.log.Info("restart notice not shown", "why", string(why))
		}
	}
	now := m.now()
	m.updateReboot(func(s *rebootState) { s.ForcedAt = now })
	m.log.Info("restart scheduled to finish updates", "in", after)
	m.Wake()
}
