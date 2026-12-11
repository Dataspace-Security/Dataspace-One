package agentupdate

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/jackc/pgx/v5"
)

// A paused update (0642) stops widening and the promoter skips it; the ring
// it reached keeps its version; its soak does not count the pause; resume
// puts it back to rolling at the same ring; halt works from paused; a pause
// of a paused update and a resume of a rolling one are refused.
func TestAPausedAgentUpdateStopsWideningAndItsSoakIgnoresThePause(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()
	tenant := env.NewTenant(t, "agent-update-pause")
	dist := t.TempDir()
	release(t, dist, "1.3.0")
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	svc := New(env.DB, NewCatalog(dist), edSigner{priv}, nil)
	u, err := svc.Start(ctx, tenant.ID, "1.3.0", "standard", nil)
	if err != nil {
		t.Fatal(err)
	}

	pausedAt := time.Now()
	inTx := func(f func(tx pgx.Tx) error) error {
		return env.DB.InTenant(ctx, tenant.ID, func(ctx context.Context, tx pgx.Tx) error { return f(tx) })
	}
	if err := inTx(func(tx pgx.Tx) error { return env.DB.PauseAgentUpdateTx(ctx, tx, u.ID, "disk alerts", pausedAt) }); err != nil {
		t.Fatalf("pause: %v", err)
	}
	if err := inTx(func(tx pgx.Tx) error { return env.DB.PauseAgentUpdateTx(ctx, tx, u.ID, "again", time.Now()) }); !errors.Is(err, store.ErrAgentUpdatePaused) {
		t.Fatalf("a second pause: want ErrAgentUpdatePaused, got %v", err)
	}
	got, _ := env.DB.AgentUpdateByID(ctx, tenant.ID, u.ID)
	if got.Status != "paused" || got.PausedAt == nil || got.PauseReason == nil || *got.PauseReason != "disk alerts" {
		t.Fatalf("paused row: %+v", got)
	}

	// The promoter reads rolling rows only, and a manual advance is refused.
	toPromote, err := env.DB.AgentUpdateRolloutsToPromote(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range toPromote {
		if r.ID == u.ID {
			t.Error("the promoter must not see a paused update")
		}
	}
	if _, err := env.DB.AdvanceAgentUpdate(ctx, tenant.ID, u.ID, u.Ring, time.Now()); !errors.Is(err, store.ErrNoAgentUpdate) {
		t.Errorf("advancing a paused update: want ErrNoAgentUpdate, got %v", err)
	}
	// The ring it reached still gets its version.
	if offer, err := env.DB.AgentUpdateTargetForRing(ctx, tenant.ID, u.Ring); err != nil || offer.ID != u.ID {
		t.Errorf("the reached ring should still be offered it: %+v %v", offer, err)
	}

	// The soak stands still while paused.
	if later, base := got.SoakElapsed(time.Now().Add(2*time.Hour)), got.SoakElapsed(time.Now()); later-base > time.Second {
		t.Errorf("soak counted two paused hours: %v then %v", base, later)
	}

	// Resume: back to rolling at the same ring, the paused stretch recorded.
	if err := inTx(func(tx pgx.Tx) error {
		return env.DB.ResumeAgentUpdateTx(ctx, tx, u.ID, time.Now().Add(90*time.Minute))
	}); err != nil {
		t.Fatalf("resume: %v", err)
	}
	if err := inTx(func(tx pgx.Tx) error { return env.DB.ResumeAgentUpdateTx(ctx, tx, u.ID, time.Now()) }); !errors.Is(err, store.ErrAgentUpdateNotPaused) {
		t.Fatalf("resuming a rolling update: want ErrAgentUpdateNotPaused, got %v", err)
	}
	got, _ = env.DB.AgentUpdateByID(ctx, tenant.ID, u.ID)
	if got.Status != "rolling" || got.Ring != u.Ring || got.PausedAt != nil || got.PausedSeconds < 5000 {
		t.Fatalf("resumed row: status %s ring %d pausedAt %v pausedSeconds %d", got.Status, got.Ring, got.PausedAt, got.PausedSeconds)
	}

	// Halt works from paused.
	if err := inTx(func(tx pgx.Tx) error { return env.DB.PauseAgentUpdateTx(ctx, tx, u.ID, "", time.Now()) }); err != nil {
		t.Fatal(err)
	}
	if err := env.DB.HaltAgentUpdate(ctx, tenant.ID, u.ID, "stop"); err != nil {
		t.Fatalf("halt from paused: %v", err)
	}
}
