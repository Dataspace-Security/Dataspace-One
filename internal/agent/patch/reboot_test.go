package agent

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

func TestDecideReboot(t *testing.T) {
	now := time.Date(2026, 11, 24, 14, 0, 0, 0, time.UTC) // 14:00 UTC
	pending := now.Add(-2 * time.Hour)
	deferrable := protocol.PatchRebootPolicy{Mode: protocol.RebootModeDeferrable, MaxDeferrals: 3, MaxDeferHours: 48,
		DeferStepMinutes: 60, CountdownMinutes: 10}
	withWindow := deferrable
	withWindow.WindowStart, withWindow.WindowEnd = "22:00", "02:00"

	cases := []struct {
		name string
		p    protocol.PatchRebootPolicy
		s    rebootState
		want rebootAction
	}{
		{"nothing pending", deferrable, rebootState{}, rebootWait},
		{"already scheduled", deferrable, rebootState{PendingSince: pending, ForcedAt: now.Add(-time.Minute)}, rebootWait},
		{"never restarts", protocol.PatchRebootPolicy{Mode: protocol.RebootModeNever}, rebootState{PendingSince: pending}, rebootWait},
		{"window: outside", protocol.PatchRebootPolicy{Mode: protocol.RebootModeWindow, WindowStart: "22:00", WindowEnd: "02:00"},
			rebootState{PendingSince: pending}, rebootWait},
		{"window: inside", protocol.PatchRebootPolicy{Mode: protocol.RebootModeWindow, WindowStart: "13:00", WindowEnd: "15:00"},
			rebootState{PendingSince: pending}, rebootForce},
		{"first ask", deferrable, rebootState{PendingSince: pending}, rebootAsk},
		{"deferred, not yet due", deferrable, rebootState{PendingSince: pending, Deferrals: 1, DeferredUntil: now.Add(30 * time.Minute)}, rebootWait},
		{"deferred, due again", deferrable, rebootState{PendingSince: pending, Deferrals: 1, DeferredUntil: now.Add(-time.Minute),
			PromptedAt: now.Add(-61 * time.Minute)}, rebootAsk},
		{"no answer: wait a step", deferrable, rebootState{PendingSince: pending, PromptedAt: now.Add(-10 * time.Minute)}, rebootWait},
		{"deferrals used up: forced", deferrable, rebootState{PendingSince: pending, Deferrals: 3}, rebootForce},
		{"time limit reached: forced", deferrable, rebootState{PendingSince: now.Add(-49 * time.Hour)}, rebootForce},
		{"used up, window closed: wait for it", withWindow, rebootState{PendingSince: pending, Deferrals: 3}, rebootWait},
		{"time limit reached, window closed: wait for it", withWindow, rebootState{PendingSince: now.Add(-49 * time.Hour)}, rebootWait},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := decideReboot(c.p, c.s, now).Action; got != c.want {
				t.Fatalf("decideReboot = %v, want %v", got, c.want)
			}
		})
	}

	// Inside the window, a used-up deferrable policy forces.
	night := time.Date(2026, 11, 24, 23, 0, 0, 0, time.UTC)
	if got := decideReboot(withWindow, rebootState{PendingSince: pending, Deferrals: 3}, night).Action; got != rebootForce {
		t.Fatalf("used up inside the window = %v, want force", got)
	}
}

func TestDeferRebootNeverPassesTheTimeLimit(t *testing.T) {
	now := time.Date(2026, 11, 24, 14, 0, 0, 0, time.UTC)
	p := protocol.PatchRebootPolicy{Mode: protocol.RebootModeDeferrable, MaxDeferrals: 5, MaxDeferHours: 2, DeferStepMinutes: 90}
	s := rebootState{PendingSince: now.Add(-time.Hour)}
	s = deferReboot(p, s, now)
	if s.Deferrals != 1 {
		t.Fatalf("deferrals = %d", s.Deferrals)
	}
	if want := now.Add(time.Hour); !s.DeferredUntil.Equal(want) {
		t.Fatalf("deferred until %v, want the time limit %v", s.DeferredUntil, want)
	}
}

// promptStub answers every prompt with one choice.
type promptStub struct {
	choice Choice
	asked  []Prompt
}

func (p *promptStub) Ask(_ context.Context, pr Prompt) (Choice, error) {
	p.asked = append(p.asked, pr)
	return p.choice, nil
}

func TestRebootPassAsksDefersThenForces(t *testing.T) {
	dir := t.TempDir()
	clock := time.Date(2026, 11, 24, 14, 0, 0, 0, time.UTC)
	plat := &tpPlat{}
	prompt := &promptStub{choice: Defer}
	m, err := NewManager(ManagerOptions{DataDir: dir, Platform: plat, Prompter: prompt,
		// Nobody is presenting: the real check reads this machine's own
		// session, which a CI runner's desktop can answer either way.
		Busy: func(context.Context) (bool, string) { return false, "" },
		Log:  slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return clock }})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	m.setRebootPolicy(&protocol.PatchRebootPolicy{Mode: protocol.RebootModeDeferrable, MaxDeferrals: 2,
		DeferStepMinutes: 60, CountdownMinutes: 5})
	m.noteRebootPending()

	wait := func() {
		t.Helper()
		for i := 0; i < 200; i++ {
			m.mu.Lock()
			busy := m.prompting[rebootStateFile]
			m.mu.Unlock()
			if !busy {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatal("prompt did not finish")
	}

	// Two deferrals, an hour apart.
	for i := 1; i <= 2; i++ {
		m.rebootPass(ctx)
		wait()
		if got := m.loadReboot().Deferrals; got != i {
			t.Fatalf("after prompt %d deferrals = %d", i, got)
		}
		clock = clock.Add(61 * time.Minute)
	}
	if len(prompt.asked) != 2 || !prompt.asked[0].CanDefer {
		t.Fatalf("asked %d times", len(prompt.asked))
	}
	if _, _, r := plat.counts(); r != 0 {
		t.Fatalf("restarted while the user could still defer")
	}

	// Deferrals used up: forced, without asking.
	m.rebootPass(ctx)
	wait()
	if len(prompt.asked) != 2 {
		t.Fatalf("asked again after the deferrals ran out")
	}
	if _, _, r := plat.counts(); r != 1 {
		t.Fatalf("reboots = %d, want the forced restart", r)
	}
	if m.loadReboot().ForcedAt.IsZero() {
		t.Fatal("the forced restart was not recorded")
	}

	// The sync reports it.
	var req protocol.PatchSyncRequest
	m.rebootReport(&req)
	if !req.RebootPending || req.RebootDeferrals != 2 || req.RebootForcedAt == "" || req.RebootPendingSince == "" {
		t.Fatalf("sync report = %+v", req)
	}

	// No policy from the server: nothing is decided.
	m.noteRebootDone()
	m.setRebootPolicy(nil)
	if m.rebootManaged() {
		t.Fatal("still managed with no policy")
	}
}

// With a tenant reboot policy, an install that needs a restart hands it to
// the policy (no immediate restart, even where the ticket would allow one);
// a ticket that says "never" is never restarted by it.
func TestTenantRebootPolicyTakesOverFromTheTicket(t *testing.T) {
	for _, c := range []struct {
		name        string
		ticket      string
		wantPending bool
	}{
		{"in window ticket", protocol.RebootInWindow, true},
		{"never ticket", protocol.RebootNever, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newTPEnv(t, nil)
			e.m.setRebootPolicy(&protocol.PatchRebootPolicy{Mode: protocol.RebootModeDeferrable, MaxDeferrals: 1})
			e.plat.res = Result{State: "pending_reboot", Detail: "reboot required"}
			e.stage(func(tk *protocol.PatchTicket) {
				tk.Policy = protocol.DeliveryPolicy{RebootPolicy: c.ticket, WindowStart: "00:00", WindowEnd: "23:59"}
			})
			if _, err := e.engine.InstallStaged(context.Background(), "d-1", "pkg-1", "t", true); err != nil {
				t.Fatal(err)
			}
			if _, _, r := e.plat.counts(); r != 0 {
				t.Fatalf("restarted at once: %d", r)
			}
			if got := !e.m.loadReboot().PendingSince.IsZero(); got != c.wantPending {
				t.Fatalf("pending under the tenant policy = %v, want %v", got, c.wantPending)
			}
		})
	}
}
