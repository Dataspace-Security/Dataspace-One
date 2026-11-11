package status

import (
	"context"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/store"
)

// The public notes are count-free: the sink probe reads every tenant's
// destinations, and how many exist is deployment-wide scale.
// Written but not compiled or run by its author.
func TestSinkNotesNeverCarryCounts(t *testing.T) {
	svc, env := healthy(t)
	ctx := context.Background()
	admin := env.AdminConn(t)

	sink := func() Component { return byName(svc.Probe(ctx))[WebhooksSIEM] }

	if got := sink(); got.Note != "outbound delivery · no destinations configured" {
		t.Errorf("no destinations: %q", got.Note)
	}

	tenant := store.NewID()
	if _, err := admin.Exec(ctx, `insert into tenants (id, slug, name) values ($1, 'sinks-a', 'Sinks A')`, tenant); err != nil {
		t.Fatal(err)
	}
	add := func(name string, failing bool) {
		t.Helper()
		q := `insert into siem_destinations (id, tenant_id, name, kind, url, enabled)
		      values ($1, $2, $3, 'webhook', 'https://soc.example', true)`
		if failing {
			q = `insert into siem_destinations (id, tenant_id, name, kind, url, enabled, last_error_at)
			     values ($1, $2, $3, 'webhook', 'https://soc.example', true, now())`
		}
		if _, err := admin.Exec(ctx, q, store.NewID(), tenant, name); err != nil {
			t.Fatal(err)
		}
	}

	add("ok-feed", false)
	if got := sink(); got.Status != store.StatusOK || got.Note != "outbound delivery · all destinations delivering" {
		t.Errorf("all delivering: %s %q", got.Status, got.Note)
	}

	add("bad-feed", true)
	if got := sink(); got.Status != store.StatusDegraded || got.Note != "outbound delivery · some destinations failing" {
		t.Errorf("some failing: %s %q", got.Status, got.Note)
	}

	if _, err := admin.Exec(ctx, `update siem_destinations set last_error_at = now(), last_ok_at = null`); err != nil {
		t.Fatal(err)
	}
	if got := sink(); got.Status != store.StatusOutage || got.Note != "outbound delivery · every destination failing" {
		t.Errorf("all failing: %s %q", got.Status, got.Note)
	}
}
