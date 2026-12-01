package maintenance

import (
	"context"
	"log/slog"
	"sync"
	"testing"
	"time"
)

// Low 5: every replica runs the sweep at start. Racing passes check each
// workspace's chain once, not once per replica.
func TestRacingAuditVerifySweepsCheckEachWorkspaceOnce(t *testing.T) {
	env, _ := coverageEnv(t)
	ctx := context.Background()
	a := env.NewTenant(t, "alpha")
	log := slog.New(slog.DiscardHandler)
	now := time.Now()

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			AuditVerifySweepOnce(ctx, env.DB, log, nil, now, nil)
		}()
	}
	wg.Wait()

	var n int
	if err := env.AdminConn(t).QueryRow(ctx,
		`select count(*) from audit_verifications where tenant_id = $1`, a.ID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("%d checks recorded by 4 racing passes, want 1", n)
	}
	// A day on, it is due again and checked again.
	AuditVerifySweepOnce(ctx, env.DB, log, nil, now.Add(25*time.Hour), nil)
	if err := env.AdminConn(t).QueryRow(ctx,
		`select count(*) from audit_verifications where tenant_id = $1`, a.ID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Errorf("after a day: %d checks, want 2", n)
	}
}
