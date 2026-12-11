package store_test

import (
	"context"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
)

// 0634: a workspace that existed before automatic agent updates keeps
// starting updates by hand (its row says off), while one created after has
// no row and so has them on.
func TestExistingWorkspacesKeepManualAgentUpdates(t *testing.T) {
	ctx := context.Background()
	sc := storetest.NewScratch(t, "agentautoupdate")
	mc := sc.Conn(t, "dlp_migrate")
	if err := store.MigrateThroughForTest(ctx, mc, "0633_agent_update_installing.sql"); err != nil {
		t.Fatalf("migrate to 0633: %v", err)
	}
	admin := sc.Conn(t, "")
	existing := store.NewID()
	if _, err := admin.Exec(ctx, `insert into tenants (id, slug, name) values ($1, 'older', 'Older')`, existing); err != nil {
		t.Fatal(err)
	}
	migrateAll(t, mc)

	db, err := store.Open(ctx, store.Config{AppURL: sc.AppURL, SystemURL: sc.SystemURL, MaxConns: storetest.TestPoolCap()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	s, err := db.GetAgentAutoUpdate(ctx, existing)
	if err != nil || s.Enabled {
		t.Fatalf("existing workspace: %+v, %v; want automatic updates off", s, err)
	}
	fresh := store.NewID()
	if _, err := admin.Exec(ctx, `insert into tenants (id, slug, name) values ($1, 'newer', 'Newer')`, fresh); err != nil {
		t.Fatal(err)
	}
	if s, err := db.GetAgentAutoUpdate(ctx, fresh); err != nil || !s.Enabled {
		t.Fatalf("new workspace: %+v, %v; want automatic updates on", s, err)
	}
}
