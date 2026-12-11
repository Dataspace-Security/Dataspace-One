package release

import (
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/patch"
	"github.com/dataspace-security/dssone/internal/server/rollout"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

func TestPresetsMatchTheEnginesSpeeds(t *testing.T) {
	for _, p := range Presets {
		if !rollout.ValidSpeed(string(p)) {
			t.Errorf("preset %q is not a rollout speed", p)
		}
	}
	// What each preset asks of the engines is what RolloutOptionsFor stores.
	for _, p := range Presets {
		o := rollout.RolloutOptionsFor(string(p))
		if o.AutoPromote != p.Info().AutoPromote {
			t.Errorf("%s: auto-promote %v, engine says %v", p, p.Info().AutoPromote, o.AutoPromote)
		}
		if (o.SoakSeconds != nil && *o.SoakSeconds == 0) != p.Info().SkipsSoak {
			t.Errorf("%s: skips-soak disagrees with the engine", p)
		}
	}
}

func TestPresetSoakByType(t *testing.T) {
	cases := []struct {
		p    Preset
		t    Type
		want time.Duration
	}{
		{PresetStandard, TypePolicy, rollout.Soak},
		{"", TypePolicy, rollout.Soak},
		{PresetCautious, TypeAgent, time.Hour},
		{PresetStandard, TypePatch, 24 * time.Hour},
		{PresetEmergency, TypePatch, 0},
	}
	for _, c := range cases {
		if got := c.p.Soak(c.t); got != c.want {
			t.Errorf("%q %s soak = %v, want %v", c.p, c.t, got, c.want)
		}
	}
}

func TestOnlyEmergencyNeedsASecondApprover(t *testing.T) {
	for _, p := range Presets {
		if got := p.Info().NeedsSecondApprover; got != (p == PresetEmergency) {
			t.Errorf("%s needs second approver = %v", p, got)
		}
	}
}

func TestRingNamesCoverEveryStoreRing(t *testing.T) {
	if MaxRing != store.MaxRing {
		t.Fatalf("MaxRing = %d, store says %d", MaxRing, store.MaxRing)
	}
	if RingName(store.RingInternal) != "Pilot" || RingName(store.RingGeneral) != "General" {
		t.Error("ring names are out of step with the store")
	}
	if RingName(-1) != "" || RingName(MaxRing+1) != "" {
		t.Error("a ring outside the five has no name")
	}
}

func TestStatusReadsHoldsAndPauses(t *testing.T) {
	cases := []struct {
		status       string
		held, paused bool
		want         Status
	}{
		{"rolling", false, false, StatusRolling},
		{"rolling", true, false, StatusHeld},
		{"rolling", false, true, StatusPaused},
		{store.RolloutStatusPaused, false, false, StatusPaused},
		{"complete", false, false, StatusComplete},
		{"halted", false, false, StatusStopped},
		{"anything else", false, false, StatusStopped},
	}
	for _, c := range cases {
		if got := statusOf(c.status, c.held, c.paused); got != c.want {
			t.Errorf("statusOf(%q,%v,%v) = %s, want %s", c.status, c.held, c.paused, got, c.want)
		}
	}
	if !StatusHeld.Active() || StatusComplete.Active() || StatusStopped.Active() {
		t.Error("Active is wrong")
	}
}

func TestFromPolicyRollout(t *testing.T) {
	now := time.Now()
	reason := "blocks jumped"
	r := store.Rollout{
		ID: uuid.New(), BundleVersion: 14, Ring: store.RingEarly, Status: "rolling",
		Speed: "cautious", StartedAt: now, RingEnteredAt: now, HeldAt: &now, HeldReason: &reason,
	}
	got := FromPolicyRollout(r, "")
	if got.Type != TypePolicy || got.Title != "Policy bundle v14" || got.Scope != "All devices" {
		t.Errorf("unexpected release: %+v", got)
	}
	if got.Status != StatusHeld || got.Ring != 2 || got.RingName != "Early" || got.Preset != PresetCautious {
		t.Errorf("unexpected state: %+v", got)
	}
	if got.Reason != reason || len(got.Checks) != 1 || got.Checks[0].Passed {
		t.Errorf("the held impact gate should show as a failing check: %+v", got)
	}
}

func TestFromAgentUpdate(t *testing.T) {
	now := time.Now()
	by := uuid.New()
	u := store.AgentUpdateRollout{
		ID: uuid.New(), Version: "2.4.1", Ring: store.RingBroad, Status: "rolling",
		Speed: "bogus", StartedAt: now, RingEnteredAt: now, StartedBy: &by, Rollback: true,
	}
	got := FromAgentUpdate(u)
	if got.Type != TypeAgent || got.Title != "Agent 2.4.1 (rollback)" || got.StartedBy != by.String() {
		t.Errorf("unexpected release: %+v", got)
	}
	if got.Preset != PresetStandard || got.Status != StatusRolling {
		t.Errorf("an unknown speed reads as standard: %+v", got)
	}
}

func TestFromPatchDeployment(t *testing.T) {
	id := uuid.New()
	d := patch.Deployment{
		ID: id, DeploymentID: "DEP-7", State: "pending_approval", CurrentRing: 0, CreatedAt: "2026-12-01T10:00:00Z",
		RingEnteredAt: "2026-12-01T10:00:00Z", CreatedBy: "ana@example.com",
		ApprovalsRequired: 2, Approvals: []patch.Approval{{By: "bo@example.com", At: "2026-12-01T11:00:00Z"}},
		ScopeEndpoints: 40,
	}
	d.Name = "KB5034441"
	d.PackageID = "pkg-1"
	got := FromPatchDeployment(d)
	if got.ID != "DEP-7" {
		t.Errorf("a patch release is keyed by its deployment id, got %q", got.ID)
	}
	if got.Type != TypePatch || got.Title != "KB5034441" || got.Scope != "40 devices" {
		t.Errorf("unexpected release: %+v", got)
	}
	if got.Status != StatusHeld {
		t.Errorf("a deployment waiting for approval reads as held, got %s", got.Status)
	}
	if len(got.Approvals) != 1 || len(got.Checks) != 1 || got.Checks[0].Passed || got.Checks[0].Detail != "1 of 2" {
		t.Errorf("the two-person rule should show as one of two: %+v", got)
	}
	d.Emergency = true
	d.State = "completed"
	d.UpdatedAt = "2026-12-02T10:00:00Z"
	got = FromPatchDeployment(d)
	if got.Preset != PresetEmergency || got.Status != StatusComplete || got.FinishedAt == nil {
		t.Errorf("an emergency deployment that completed: %+v", got)
	}
}

func TestEngineActionRouting(t *testing.T) {
	cases := []struct {
		t    Type
		a    Action
		verb string
		ok   bool
	}{
		{TypePolicy, ActionPause, "pause", true},
		{TypePolicy, ActionRollback, "rollback", true},
		{TypeAgent, ActionPromote, "promote", true},
		{TypeAgent, ActionPause, "pause", true},
		{TypePatch, ActionPromote, "advance", true},
		{TypePatch, ActionRollback, "", false},
		{TypePolicy, "explode", "", false},
	}
	for _, c := range cases {
		verb, ok := EngineAction(c.t, c.a)
		if verb != c.verb || ok != c.ok {
			t.Errorf("%s %s = %q,%v want %q,%v", c.t, c.a, verb, ok, c.verb, c.ok)
		}
	}
}

func TestAllowedFollowsStatusAndRing(t *testing.T) {
	names := func(r Release) string {
		s := ""
		for _, a := range r.Allowed() {
			s += string(a) + ","
		}
		return s
	}
	if got := names(Release{Type: TypePolicy, Status: StatusRolling, Ring: 1}); got != "promote,pause,rollback," {
		t.Errorf("rolling policy: %q", got)
	}
	if got := names(Release{Type: TypePolicy, Status: StatusRolling, Ring: MaxRing}); got != "pause,rollback," {
		t.Errorf("a release on the last ring cannot be promoted: %q", got)
	}
	if got := names(Release{Type: TypePolicy, Status: StatusPaused}); got != "resume,rollback," {
		t.Errorf("paused policy: %q", got)
	}
	if got := names(Release{Type: TypeAgent, Status: StatusRolling}); got != "promote,pause,rollback," {
		t.Errorf("rolling agent update: %q", got)
	}
	if got := names(Release{Type: TypePatch, Status: StatusHeld}); got != "promote,pause," {
		t.Errorf("held patch: %q", got)
	}
	if got := names(Release{Type: TypePolicy, Status: StatusComplete}); got != "" {
		t.Errorf("a finished release takes no action: %q", got)
	}
}

func TestHistoryEntriesReadAuditRowsInOneVocabulary(t *testing.T) {
	at := time.Now()
	e := FromAudit(at, " ana@example.com ", "rollout.pause", []byte(`{"reason":"disk alerts","ring":2}`))
	if e.Label != "Paused" || e.By != "ana@example.com" || e.Reason != "disk alerts" || e.Ring == nil || *e.Ring != 2 {
		t.Errorf("unexpected entry: %+v", e)
	}
	if e := FromAudit(at, "", "deployment.advanced", []byte(`{"to_ring":3}`)); e.Label != "Promoted to the next ring" || *e.Ring != 3 {
		t.Errorf("unexpected entry: %+v", e)
	}
	if e := FromAudit(at, "", "something.new", []byte(`not json`)); e.Label != "something.new" || e.Ring != nil {
		t.Errorf("an unknown action reads as itself: %+v", e)
	}
	for _, c := range []struct {
		t        Type
		wantType string
	}{{TypePolicy, "rollout"}, {TypeAgent, "agent_update"}, {TypePatch, "deployment"}} {
		if tt, id, ok := AuditTarget(c.t, "x"); !ok || tt != c.wantType || id != "x" {
			t.Errorf("AuditTarget(%s) = %q %q %v", c.t, tt, id, ok)
		}
	}
	if _, _, ok := AuditTarget("bogus", "x"); ok {
		t.Error("an unknown type has no audit target")
	}
}
