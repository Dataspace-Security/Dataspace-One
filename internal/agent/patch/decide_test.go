package agent

import (
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

func tpTime(h, m int) time.Time { return time.Date(2025, 3, 1, h, m, 0, 0, time.UTC) }

func tpDeadline(t time.Time) *time.Time { return &t }

func TestDecide(t *testing.T) {
	now := tpTime(12, 0)
	inWin := protocol.DeliveryPolicy{WindowStart: "11:00", WindowEnd: "13:00"}
	outWin := protocol.DeliveryPolicy{WindowStart: "02:00", WindowEnd: "04:00"}
	wrap := protocol.DeliveryPolicy{WindowStart: "22:00", WindowEnd: "06:00"}

	with := func(p protocol.DeliveryPolicy, f func(*protocol.DeliveryPolicy)) protocol.DeliveryPolicy {
		f(&p)
		return p
	}

	cases := []struct {
		name      string
		policy    protocol.DeliveryPolicy
		trig      Trigger
		want      Action
		wantUntil time.Time
	}{
		// --- admin ---
		{"admin installs inside the window", inWin, Trigger{Kind: TriggerAdmin}, ActInstall, time.Time{}},
		{"admin waits outside the window", outWin, Trigger{Kind: TriggerAdmin}, ActWait, time.Time{}},
		{"admin overrides admin_only", with(inWin, func(p *protocol.DeliveryPolicy) { p.AdminOnly = true }), Trigger{Kind: TriggerAdmin}, ActInstall, time.Time{}},
		{"admin overrides a past deadline and prior deferral", with(inWin, func(p *protocol.DeliveryPolicy) { p.DeadlineAt = tpDeadline(now.Add(-time.Hour)) }), Trigger{Kind: TriggerAdmin}, ActInstall, time.Time{}},
		{"admin ignore-window needs the policy to allow it", outWin, Trigger{Kind: TriggerAdmin, IgnoreWindow: true}, ActWait, time.Time{}},
		{"admin ignore-window with the policy allowing it", with(outWin, func(p *protocol.DeliveryPolicy) { p.IgnoreWindows = true }), Trigger{Kind: TriggerAdmin, IgnoreWindow: true}, ActInstall, time.Time{}},
		{"policy allows ignoring but admin did not ask", with(outWin, func(p *protocol.DeliveryPolicy) { p.IgnoreWindows = true }), Trigger{Kind: TriggerAdmin}, ActWait, time.Time{}},
		{"no window means always open", protocol.DeliveryPolicy{}, Trigger{Kind: TriggerAdmin}, ActInstall, time.Time{}},
		{"window wrapping midnight, outside", wrap, Trigger{Kind: TriggerAdmin}, ActWait, time.Time{}},

		// --- user ---
		{"user installs when allowed", protocol.DeliveryPolicy{DeadlineAt: tpDeadline(now.Add(time.Hour))}, Trigger{Kind: TriggerUser}, ActInstall, time.Time{}},
		{"user install with no deadline", protocol.DeliveryPolicy{}, Trigger{Kind: TriggerUser}, ActInstall, time.Time{}},
		{"admin_only disables the user trigger", protocol.DeliveryPolicy{AdminOnly: true, DeadlineAt: tpDeadline(now.Add(time.Hour))}, Trigger{Kind: TriggerUser}, ActRefuse, time.Time{}},
		{"user trigger after the deadline is refused", protocol.DeliveryPolicy{DeadlineAt: tpDeadline(now.Add(-time.Minute))}, Trigger{Kind: TriggerUser}, ActRefuse, time.Time{}},

		// --- defer ---
		{"defer moves one step", protocol.DeliveryPolicy{DeadlineAt: tpDeadline(now.Add(48 * time.Hour)), DeferStepMinutes: 60}, Trigger{Kind: TriggerDefer}, ActDefer, now.Add(time.Hour)},
		{"defer uses the default step", protocol.DeliveryPolicy{DeadlineAt: tpDeadline(now.Add(48 * time.Hour))}, Trigger{Kind: TriggerDefer}, ActDefer, now.Add(DefaultDeferStep)},
		{"defer is clamped to the deadline", protocol.DeliveryPolicy{DeadlineAt: tpDeadline(now.Add(30 * time.Minute)), DeferStepMinutes: 240}, Trigger{Kind: TriggerDefer}, ActDefer, now.Add(30 * time.Minute)},
		{"defer one second before the deadline stays on the deadline", protocol.DeliveryPolicy{DeadlineAt: tpDeadline(now.Add(time.Second)), DeferStepMinutes: 5}, Trigger{Kind: TriggerDefer}, ActDefer, now.Add(time.Second)},
		{"defer at the deadline is refused", protocol.DeliveryPolicy{DeadlineAt: tpDeadline(now)}, Trigger{Kind: TriggerDefer}, ActRefuse, time.Time{}},
		{"defer past the deadline is refused", protocol.DeliveryPolicy{DeadlineAt: tpDeadline(now.Add(-time.Hour))}, Trigger{Kind: TriggerDefer}, ActRefuse, time.Time{}},
		{"defer without a deadline is refused", protocol.DeliveryPolicy{}, Trigger{Kind: TriggerDefer}, ActRefuse, time.Time{}},
		{"admin_only disables defer", protocol.DeliveryPolicy{AdminOnly: true, DeadlineAt: tpDeadline(now.Add(time.Hour))}, Trigger{Kind: TriggerDefer}, ActRefuse, time.Time{}},

		// --- deadline ---
		{"deadline not reached waits", protocol.DeliveryPolicy{DeadlineAt: tpDeadline(now.Add(time.Hour))}, Trigger{Kind: TriggerDeadline}, ActWait, time.Time{}},
		{"no deadline never auto-installs", protocol.DeliveryPolicy{}, Trigger{Kind: TriggerDeadline}, ActWait, time.Time{}},
		{"deadline passed installs inside the window", with(inWin, func(p *protocol.DeliveryPolicy) { p.DeadlineAt = tpDeadline(now.Add(-time.Minute)) }), Trigger{Kind: TriggerDeadline}, ActInstall, time.Time{}},
		{"deadline passed waits for the window", with(outWin, func(p *protocol.DeliveryPolicy) { p.DeadlineAt = tpDeadline(now.Add(-time.Minute)) }), Trigger{Kind: TriggerDeadline}, ActWait, time.Time{}},
		{"deadline passed installs for admin_only too", with(inWin, func(p *protocol.DeliveryPolicy) {
			p.AdminOnly = true
			p.DeadlineAt = tpDeadline(now.Add(-time.Minute))
		}), Trigger{Kind: TriggerDeadline}, ActInstall, time.Time{}},

		{"unknown trigger is refused", protocol.DeliveryPolicy{}, Trigger{Kind: "bogus"}, ActRefuse, time.Time{}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := decide(c.policy, now, c.trig)
			if d.Action != c.want {
				t.Fatalf("action = %v (%s), want %v", d.Action, d.Reason, c.want)
			}
			if c.want == ActDefer {
				if !d.DeferUntil.Equal(c.wantUntil) {
					t.Errorf("defer until %v, want %v", d.DeferUntil, c.wantUntil)
				}
				if c.policy.DeadlineAt != nil && d.DeferUntil.After(*c.policy.DeadlineAt) {
					t.Errorf("a deferral moved past the deadline: %v > %v", d.DeferUntil, *c.policy.DeadlineAt)
				}
			}
		})
	}
}

// A deferral can never extend past the deadline, however many times it is used.
func TestRepeatedDeferralsNeverPassTheDeadline(t *testing.T) {
	deadline := tpTime(18, 0)
	p := protocol.DeliveryPolicy{DeadlineAt: &deadline, DeferStepMinutes: 240}
	now := tpTime(8, 0)
	for i := 0; i < 10; i++ {
		d := decide(p, now, Trigger{Kind: TriggerDefer})
		if d.Action == ActRefuse {
			break
		}
		if d.DeferUntil.After(deadline) {
			t.Fatalf("round %d: deferred to %v, past the deadline %v", i, d.DeferUntil, deadline)
		}
		now = d.DeferUntil
	}
	if !now.Equal(deadline) {
		t.Errorf("deferrals should end exactly at the deadline, ended at %v", now)
	}
}

func TestRebootAllowed(t *testing.T) {
	now := tpTime(12, 0)
	cases := []struct {
		name string
		p    protocol.DeliveryPolicy
		want bool
	}{
		{"unset means never", protocol.DeliveryPolicy{}, false},
		{"never", protocol.DeliveryPolicy{RebootPolicy: protocol.RebootNever, WindowStart: "11:00", WindowEnd: "13:00"}, false},
		{"in_window inside", protocol.DeliveryPolicy{RebootPolicy: protocol.RebootInWindow, WindowStart: "11:00", WindowEnd: "13:00"}, true},
		{"in_window outside", protocol.DeliveryPolicy{RebootPolicy: protocol.RebootInWindow, WindowStart: "02:00", WindowEnd: "04:00"}, false},
		{"at_deadline before", protocol.DeliveryPolicy{RebootPolicy: protocol.RebootAtDeadline, DeadlineAt: tpDeadline(now.Add(time.Hour))}, false},
		{"at_deadline after", protocol.DeliveryPolicy{RebootPolicy: protocol.RebootAtDeadline, DeadlineAt: tpDeadline(now.Add(-time.Hour))}, true},
		{"at_deadline with no deadline", protocol.DeliveryPolicy{RebootPolicy: protocol.RebootAtDeadline}, false},
	}
	for _, c := range cases {
		if got := rebootAllowed(c.p, now); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

func TestPromptDue(t *testing.T) {
	now := tpTime(12, 0)
	dl := tpDeadline(now.Add(48 * time.Hour))
	pol := protocol.DeliveryPolicy{DeadlineAt: dl, DeferStepMinutes: 60}

	cases := []struct {
		name string
		p    protocol.DeliveryPolicy
		s    StageState
		want bool
	}{
		{"first prompt right after staging", pol, StageState{State: TargetStaged, StagedAt: now.Add(-time.Minute)}, true},
		{"not before the staging time", pol, StageState{State: TargetStaged, StagedAt: now.Add(time.Minute)}, false},
		{"asked a moment ago, no answer: not again within a step", pol, StageState{State: TargetStaged, StagedAt: now.Add(-time.Hour), PromptedAt: now.Add(-time.Minute)}, false},
		{"asked a full step ago, no answer: again", pol, StageState{State: TargetStaged, StagedAt: now.Add(-3 * time.Hour), PromptedAt: now.Add(-time.Hour)}, true},
		{"deferred and still waiting", pol, StageState{State: TargetDeferred, DeferredUntil: now.Add(30 * time.Minute), PromptedAt: now.Add(-30 * time.Minute)}, false},
		{"deferral elapsed", pol, StageState{State: TargetDeferred, DeferredUntil: now.Add(-time.Minute), PromptedAt: now.Add(-61 * time.Minute)}, true},
		{"admin_only never prompts", protocol.DeliveryPolicy{AdminOnly: true, DeadlineAt: dl}, StageState{State: TargetStaged, StagedAt: now.Add(-time.Hour)}, false},
		{"never after the deadline", protocol.DeliveryPolicy{DeadlineAt: tpDeadline(now.Add(-time.Minute))}, StageState{State: TargetStaged, StagedAt: now.Add(-time.Hour)}, false},
		{"not while downloading", pol, StageState{State: TargetDownloading}, false},
		{"not once installing", pol, StageState{State: TargetInstalling}, false},
	}
	for _, c := range cases {
		if got := promptDue(c.p, c.s, now); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

func TestNextHopNeverSkipsAServerState(t *testing.T) {
	cases := []struct {
		reported, state string
		want            string
		ok              bool
	}{
		{TargetAssigned, TargetAssigned, "", false},
		{TargetAssigned, TargetDownloading, TargetDownloading, true},
		{TargetAssigned, TargetStaged, TargetDownloading, true}, // a rollback is staged at once
		{TargetDownloading, TargetStaged, TargetStaged, true},
		{TargetStaged, TargetInstalled, TargetInstalling, true},
		{TargetStaged, TargetPendingReboot, TargetInstalling, true},
		{TargetDeferred, TargetInstalling, TargetStaged, true}, // the server only allows deferred -> staged
		{TargetDeferred, TargetFailed, TargetStaged, true},
		{TargetStaged, TargetDeferred, TargetDeferred, true},
		{TargetInstalling, TargetFailed, TargetFailed, true},
		{TargetStaged, TargetStaged, "", false},
		{TargetDownloading, TargetAssigned, "", false},
	}
	for _, c := range cases {
		got, ok := nextHop(c.reported, c.state)
		if got != c.want || ok != c.ok {
			t.Errorf("nextHop(%s -> %s) = %q,%v want %q,%v", c.reported, c.state, got, ok, c.want, c.ok)
		}
	}
}

func TestMaintenanceWindowDaysTimezoneAndRestartForbidden(t *testing.T) {
	// 2026-11-30 is Monday. 12:00 UTC == 17:30 Asia/Kolkata.
	monUTC := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	pol := protocol.DeliveryPolicy{
		WindowStart:    "17:00",
		WindowEnd:      "18:00",
		WindowDays:     []string{"mon"},
		WindowTimezone: "Asia/Kolkata",
		RebootPolicy:   protocol.RebootInWindow,
	}
	if !inWindow(pol, monUTC) {
		t.Fatalf("expected Monday 17:30 IST to match Asia/Kolkata 17:00-18:00 mon")
	}
	if !rebootAllowed(pol, monUTC) {
		t.Fatalf("expected rebootAllowed true when RestartForbidden is false")
	}
	pol.RestartForbidden = true
	if rebootAllowed(pol, monUTC) {
		t.Fatalf("expected rebootAllowed false when RestartForbidden is true")
	}
	pol.WindowDays = []string{"tue"}
	if inWindow(pol, monUTC) {
		t.Fatalf("expected Monday not to match Tuesday-only window")
	}
}
