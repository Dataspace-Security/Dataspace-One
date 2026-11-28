package store_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
)

// TestSupportAccessIsNotGrandfatheredByTheUpgrade: 0127 makes vendor support
// access the owner's to grant. A workspace support had already entered has
// a live support user and, possibly, a live support session, and no grant.
// After the upgrade that workspace refuses entry, the old session no longer
// works, and its audit log says support access now requires the owner's
// grant -- once, however many times the server starts.
func TestSupportAccessIsNotGrandfatheredByTheUpgrade(t *testing.T) {
	ctx := context.Background()
	sc := storetest.NewScratch(t, "supportaccess")
	mc := sc.Conn(t, "dlp_migrate")

	if err := store.MigrateThroughForTest(ctx, mc, "0126_retrieval_agent_notified.sql"); err != nil {
		t.Fatalf("migrate to 0126: %v", err)
	}

	admin := sc.Conn(t, "")
	entered, untouched := store.NewID(), store.NewID()
	support, owner := store.NewID(), store.NewID()
	liveToken, expiredToken := "live-support-session", "expired-support-session"
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`insert into tenants (id, slug, name) values ($1,'alpha','Alpha'), ($2,'beta','Beta')`,
			[]any{entered, untouched}},
		{`insert into users (id, tenant_id, email, display_name, role, may_view_evidence)
		  values ($2, $1, $3, 'Dataspace support', 'admin', false),
		         ($4, $1, 'owner@alpha.example', 'Owner', 'owner', true)`,
			[]any{entered, support, store.SupportUserEmail, owner}},
		{`insert into sessions (id, tenant_id, user_id, token_hash, expires_at)
		  values ($3, $1, $2, $4, now() + interval '50 minutes'),
		         ($5, $1, $2, $6, now() - interval '1 hour')`,
			[]any{entered, support, store.NewID(), store.HashSessionToken(liveToken),
				store.NewID(), store.HashSessionToken(expiredToken)}},
	} {
		if _, err := admin.Exec(ctx, q.sql, q.args...); err != nil {
			t.Fatalf("seed: %v\n%s", err, q.sql)
		}
	}

	migrateAll(t, mc)

	db, err := store.Open(ctx, store.Config{AppURL: sc.AppURL, SystemURL: sc.SystemURL, MaxConns: storetest.TestPoolCap()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	now := time.Now()

	// The old session no longer works, and was ended, not just refused.
	if _, err := db.LookupSession(ctx, liveToken, now); !errors.Is(err, store.ErrSessionInvalid) {
		t.Errorf("the support session live at the upgrade still works: %v", err)
	}
	var revoked int
	if err := admin.QueryRow(ctx,
		`select count(*) from sessions where tenant_id = $1 and revoked_at is not null`, entered).Scan(&revoked); err != nil {
		t.Fatal(err)
	}
	if revoked != 1 {
		t.Errorf("%d sessions revoked by the upgrade, want the one live session", revoked)
	}

	// Both workspaces are off, and both owners are told so; neither has a grant
	// for entry to find.
	for name, id := range map[string]uuid.UUID{"entered": entered, "untouched": untouched} {
		a, err := db.GetSupportAccess(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if a.ActiveAt(now) || a.GrantedAt != nil {
			t.Errorf("%s: support access after the upgrade = %+v, want no grant", name, a)
		}
		if !a.NoticePending {
			t.Errorf("%s: the owner is not told support access is now off", name)
		}
	}

	// One audit row, for the workspace support had entered, and only once.
	for i, want := range []int{1, 0} {
		n, err := db.AuditSupportAccessUpgrade(ctx, now)
		if err != nil || n != want {
			t.Fatalf("start-up %d: wrote %d audit rows (%v), want %d", i+1, n, err, want)
		}
	}
	rows, err := db.ListAuditEntries(ctx, entered, store.AuditFilter{Action: store.SupportAccessUpgradeAction})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("%d upgrade audit rows for the entered workspace, want 1", len(rows))
	}
	var detail map[string]any
	if err := json.Unmarshal(rows[0].Detail, &detail); err != nil {
		t.Fatal(err)
	}
	if detail["message"] != "Support access now requires your grant." || detail["sessions_ended"] != float64(1) {
		t.Errorf("upgrade audit detail = %v", detail)
	}
	if rows, err := db.ListAuditEntries(ctx, untouched, store.AuditFilter{Action: store.SupportAccessUpgradeAction}); err != nil || len(rows) != 0 {
		t.Errorf("the workspace support never entered got %d upgrade audit rows (%v)", len(rows), err)
	}
	if n, err := db.VerifyAuditChain(ctx, entered); err != nil || n < 1 {
		t.Errorf("audit chain after the upgrade row: %d %v", n, err)
	}

	// A grant from the owner lets support back in and clears the notice.
	a, err := db.GrantSupportAccess(ctx, entered, owner, time.Hour, "ticket 4471", now)
	if err != nil {
		t.Fatal(err)
	}
	if !a.ActiveAt(now) || a.NoticePending || a.GrantedByEmail != "owner@alpha.example" {
		t.Errorf("after the owner's grant: %+v", a)
	}
	if _, err := db.GrantSupportAccess(ctx, entered, owner, store.MaxSupportGrant+time.Minute, "too long", now); err == nil {
		t.Error("a grant longer than three days was accepted")
	}
}
