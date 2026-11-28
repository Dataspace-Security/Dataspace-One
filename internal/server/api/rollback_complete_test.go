package api_test

import (
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/bundle"
)

// Low 4: a rollout that completed between the Rollback click and its
// transaction (the promoter widening the last ring) is still closed as
// rolled back, so the history records the move as a rollback, not a
// restore.
func TestRollingBackARolloutThatJustCompletedIsRecordedAsARollback(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	id, _ := f.policy(t, "Block USB", true)
	f.publish(t, map[string]any{"note": "block"})
	f.updatePolicy(t, id, "Block USB", "log")
	f.publish(t, map[string]any{"note": "log"})
	active := f.rolloutStatus(t)["active"].(map[string]any)
	rolloutID := active["id"].(string)
	if _, err := f.env.AdminConn(t).Exec(ctx,
		`update policy_rollouts set status = 'complete', completed_at = now() where id = $1`, rolloutID); err != nil {
		t.Fatal(err)
	}
	ro, err := f.env.DB.RolloutByID(ctx, f.tenantA.ID, mustUUID(t, rolloutID))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := bundle.New(f.env.DB, f.sealer, time.Now).Restore(ctx, f.tenantA.ID, 1, nil, "bad log rule", &ro.ID); err != nil {
		t.Fatal(err)
	}
	moves, _, err := f.env.DB.RolloutMoves(ctx, f.tenantA.ID, 5, 0)
	if err != nil || len(moves) == 0 {
		t.Fatalf("moves = %v, %v", moves, err)
	}
	if moves[0].Kind != "rollback" || moves[0].RolledBackVersion == nil || *moves[0].RolledBackVersion != ro.BundleVersion {
		t.Errorf("newest move = %+v, want a rollback of v%d", moves[0], ro.BundleVersion)
	}
	if after, _ := f.env.DB.RolloutByID(ctx, f.tenantA.ID, ro.ID); after.Status != "rolled_back" {
		t.Errorf("the completed rollout is %q, want rolled_back", after.Status)
	}
}
