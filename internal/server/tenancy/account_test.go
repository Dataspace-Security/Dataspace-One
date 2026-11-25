package tenancy

import (
	"strings"
	"testing"
	"time"
)

func TestAccountState(t *testing.T) {
	now := time.Date(2026, 10, 1, 9, 0, 0, 0, time.UTC)
	at := func(d time.Duration) *time.Time { v := now.Add(d); return &v }
	day := 24 * time.Hour

	tests := []struct {
		name     string
		tenant   Tenant
		mode     Mode
		write    bool
		enroll   bool
		banner   string // substring of the banner text, "" for no banner
		tone     string
		audience string
		step     int
	}{
		{
			name:   "paid and current",
			tenant: Tenant{Plan: "team"},
			mode:   ModeActive, write: true, enroll: true,
		},
		{
			name:   "open-ended trial never degrades",
			tenant: Tenant{Plan: "trial"},
			mode:   ModeTrial, write: true, enroll: true,
		},
		{
			name:   "trial with a week left is silent",
			tenant: Tenant{Plan: "trial", TrialEndsAt: at(7 * day)},
			mode:   ModeTrial, write: true, enroll: true,
		},
		{
			name:   "trial countdown from four days out",
			tenant: Tenant{Plan: "trial", TrialEndsAt: at(4 * day)},
			mode:   ModeTrial, write: true, enroll: true,
			banner: "Trial ends in 4 days", tone: "warn", audience: "all",
		},
		{
			name:   "trial countdown rounds up",
			tenant: Tenant{Plan: "trial", TrialEndsAt: at(3*day + 2*time.Hour)},
			mode:   ModeTrial, write: true, enroll: true,
			banner: "Trial ends in 4 days", tone: "warn", audience: "all",
		},
		{
			name:   "trial ends today",
			tenant: Tenant{Plan: "trial", TrialEndsAt: at(2 * time.Hour)},
			mode:   ModeTrial, write: true, enroll: true,
			banner: "Trial ends today", tone: "warn", audience: "all",
		},
		{
			name:   "trial ended: console read-only, enrollment stopped",
			tenant: Tenant{Plan: "trial", TrialEndsAt: at(-time.Minute)},
			mode:   ModeTrialEnded, write: false, enroll: false,
			banner: "Trial ended", tone: "crit", audience: "all",
		},
		{
			name:   "a chosen plan ends the trial clock",
			tenant: Tenant{Plan: "team", TrialEndsAt: at(-10 * day)},
			mode:   ModeActive, write: true, enroll: true,
		},
		{
			name:   "a cancelled subscription is read-only with one way out",
			tenant: Tenant{Plan: "cancelled"},
			mode:   ModeReadOnly, write: false, enroll: false,
			banner: "Subscription ended", tone: "crit", audience: "all",
		},
		{
			name:   "cancelled: a stale trial clock does not make it a trial",
			tenant: Tenant{Plan: "cancelled", TrialEndsAt: at(-40 * day), ReadOnlySince: at(-2 * day)},
			mode:   ModeReadOnly, write: false, enroll: false,
			banner: "Subscription ended", tone: "crit", audience: "all",
		},
		{
			name:   "cancelled and then suspended: suspension wins",
			tenant: Tenant{Plan: "cancelled", SuspendedAt: at(-time.Hour), SuspendedReason: "terms"},
			mode:   ModeSuspended, write: false, enroll: false,
			banner: "Suspended for a terms-of-service review", tone: "crit", audience: "all",
		},
		{
			name:   "dunning day 0: owners warned",
			tenant: Tenant{Plan: "team", PaymentFailedAt: at(-time.Hour)},
			mode:   ModeDunning, write: true, enroll: true,
			banner: "We could not charge your card. We will retry on 4 Oct", tone: "warn", audience: "owner", step: 1,
		},
		{
			name:   "dunning day 3: second attempt",
			tenant: Tenant{Plan: "team", PaymentFailedAt: at(-3 * day)},
			mode:   ModeDunning, write: true, enroll: true,
			banner: "Second attempt failed", tone: "warn", audience: "owner", step: 2,
		},
		{
			name:   "dunning day 7: critical, admins too",
			tenant: Tenant{Plan: "team", PaymentFailedAt: at(-7 * day)},
			mode:   ModeDunning, write: true, enroll: true,
			banner: "Console goes read-only on", tone: "crit", audience: "admin", step: 3,
		},
		{
			name:   "dunning day 14: read-only for everyone",
			tenant: Tenant{Plan: "team", PaymentFailedAt: at(-14 * day)},
			mode:   ModeReadOnly, write: false, enroll: false,
			banner: "Read-only: payment 14 days overdue", tone: "crit", audience: "all", step: 4,
		},
		{
			name:   "dunning day 30: suspended before the tick ran",
			tenant: Tenant{Plan: "team", PaymentFailedAt: at(-30 * day)},
			mode:   ModeSuspended, write: false, enroll: false,
			banner: "Suspended for non-payment", tone: "crit", audience: "all", step: 5,
		},
		{
			name:   "recorded step is never softened by the clock",
			tenant: Tenant{Plan: "team", PaymentFailedAt: at(-time.Hour), DunningStep: 4},
			mode:   ModeReadOnly, write: false, enroll: false,
			banner: "Read-only", tone: "crit", audience: "all", step: 4,
		},
		{
			name:   "payment failure in the future reads as day 0",
			tenant: Tenant{Plan: "team", PaymentFailedAt: at(time.Hour)},
			mode:   ModeDunning, write: true, enroll: true,
			banner: "We could not charge", tone: "warn", audience: "owner", step: 1,
		},
		{
			name:   "dunning on a trial still warns, trial still runs",
			tenant: Tenant{Plan: "trial", TrialEndsAt: at(10 * day), PaymentFailedAt: at(-day)},
			mode:   ModeDunning, write: true, enroll: true,
			banner: "We could not charge", tone: "warn", audience: "owner", step: 1,
		},
		{
			name:   "suspended by the platform for terms",
			tenant: Tenant{Plan: "team", SuspendedAt: at(-day), SuspendedReason: "terms"},
			mode:   ModeSuspended, write: false, enroll: false,
			banner: "Suspended for a terms-of-service review", tone: "crit", audience: "all",
		},
		{
			name:   "suspended for a legal request outranks a healthy trial",
			tenant: Tenant{Plan: "trial", TrialEndsAt: at(10 * day), SuspendedAt: at(-day), SuspendedReason: "legal_hold"},
			mode:   ModeSuspended, write: false, enroll: false,
			banner: "Suspended for a legal request", tone: "crit", audience: "all",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := AccountState(tc.tenant, now)
			if got.Mode != tc.mode {
				t.Errorf("mode = %s, want %s", got.Mode, tc.mode)
			}
			if got.WriteAllowed != tc.write {
				t.Errorf("write_allowed = %v, want %v", got.WriteAllowed, tc.write)
			}
			if got.EnrollAllowed != tc.enroll {
				t.Errorf("enroll_allowed = %v, want %v", got.EnrollAllowed, tc.enroll)
			}
			if got.DunningStep != tc.step {
				t.Errorf("dunning_step = %d, want %d", got.DunningStep, tc.step)
			}
			switch {
			case tc.banner == "" && got.Banner != nil:
				t.Errorf("unexpected banner %q", got.Banner.Text)
			case tc.banner != "" && got.Banner == nil:
				t.Errorf("no banner, want one containing %q", tc.banner)
			case tc.banner != "":
				if !strings.Contains(got.Banner.Text, tc.banner) {
					t.Errorf("banner = %q, want it to contain %q", got.Banner.Text, tc.banner)
				}
				if got.Banner.Tone != tc.tone {
					t.Errorf("tone = %s, want %s", got.Banner.Tone, tc.tone)
				}
				if got.Banner.Audience != tc.audience {
					t.Errorf("audience = %s, want %s", got.Banner.Audience, tc.audience)
				}
			}
			if !got.WriteAllowed && got.DataKeptUntil == nil {
				t.Error("a stopped console must say until when data is kept")
			}
		})
	}
}

func TestAccountStateForRole(t *testing.T) {
	now := time.Now()
	failed := now.Add(-time.Hour)
	ownerOnly := AccountState(Tenant{Plan: "team", PaymentFailedAt: &failed}, now)

	if ownerOnly.ForRole("owner").Banner == nil {
		t.Error("owner lost a banner addressed to owners")
	}
	for _, role := range []string{"admin", "analyst", "auditor"} {
		if ownerOnly.ForRole(role).Banner != nil {
			t.Errorf("%s sees the day-0 dunning banner", role)
		}
		// Permissions are not a matter of audience.
		if !ownerOnly.ForRole(role).WriteAllowed {
			t.Errorf("%s lost write permission by losing the banner", role)
		}
	}

	failed = now.Add(-8 * 24 * time.Hour)
	admins := AccountState(Tenant{Plan: "team", PaymentFailedAt: &failed}, now)
	if admins.ForRole("admin").Banner == nil {
		t.Error("admin does not see the day-7 banner")
	}
	if admins.ForRole("analyst").Banner != nil {
		t.Error("analyst sees the day-7 banner; the board says day 14")
	}

	failed = now.Add(-15 * 24 * time.Hour)
	everyone := AccountState(Tenant{Plan: "team", PaymentFailedAt: &failed}, now)
	if everyone.ForRole("auditor").Banner == nil {
		t.Error("auditor does not see the read-only banner")
	}
}

func TestAccountStateSignIn(t *testing.T) {
	now := time.Now()
	suspended := AccountState(Tenant{Plan: "team", SuspendedAt: &now, SuspendedReason: "terms"}, now)
	if !suspended.SignInAllowed("owner") {
		t.Error("owners must still sign in to a suspended workspace")
	}
	for _, role := range []string{"admin", "analyst", "auditor"} {
		if suspended.SignInAllowed(role) {
			t.Errorf("%s may sign in to a suspended workspace", role)
		}
	}
	ended := now.Add(-time.Hour)
	if !AccountState(Tenant{Plan: "trial", TrialEndsAt: &ended}, now).SignInAllowed("analyst") {
		t.Error("an ended trial is read-only, not closed: everyone may still sign in")
	}
	if !AccountState(Tenant{Plan: "cancelled"}, now).SignInAllowed("analyst") {
		t.Error("a cancelled subscription is read-only, not closed: everyone may still sign in")
	}
}

func TestCancelledSubscriptionGate(t *testing.T) {
	now := time.Date(2026, 10, 1, 9, 0, 0, 0, time.UTC)

	// Before the sweep has recorded read_only_since, the retention window
	// is counted from now; afterwards, from the mark.
	fresh := AccountState(Tenant{Plan: "cancelled"}, now)
	if fresh.Banner == nil || fresh.Banner.Action != "Choose a plan" {
		t.Fatalf("banner = %+v, want the Choose a plan action", fresh.Banner)
	}
	if fresh.DataKeptUntil == nil || !fresh.DataKeptUntil.Equal(now.Add(DataRetentionAfterStop)) {
		t.Errorf("data_kept_until = %v, want 30 days from now", fresh.DataKeptUntil)
	}
	since := now.Add(-5 * 24 * time.Hour)
	marked := AccountState(Tenant{Plan: "cancelled", ReadOnlySince: &since}, now)
	if marked.DataKeptUntil == nil || !marked.DataKeptUntil.Equal(since.Add(DataRetentionAfterStop)) {
		t.Errorf("data_kept_until = %v, want 30 days from read_only_since", marked.DataKeptUntil)
	}
	if marked.ReadOnlySince == nil || !marked.ReadOnlySince.Equal(since) {
		t.Errorf("read_only_since = %v, want %v echoed", marked.ReadOnlySince, since)
	}
}

func TestDunningStepAt(t *testing.T) {
	now := time.Now()
	day := 24 * time.Hour
	for _, tc := range []struct {
		age  time.Duration
		want int
	}{
		{0, 1}, {2 * day, 1}, {3 * day, 2}, {6*day + 23*time.Hour, 2},
		{7 * day, 3}, {13 * day, 3}, {14 * day, 4}, {29 * day, 4}, {30 * day, 5}, {400 * day, 5},
	} {
		failed := now.Add(-tc.age)
		if got := DunningStepAt(&failed, now); got != tc.want {
			t.Errorf("DunningStepAt(%s ago) = %d, want %d", tc.age, got, tc.want)
		}
	}
	if DunningStepAt(nil, now) != 0 {
		t.Error("no failure must be step 0")
	}
}
