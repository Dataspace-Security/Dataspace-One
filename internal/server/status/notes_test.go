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

	// One tenant's failing destination is that tenant's news, not the
	// platform's: the public status stays ok.
	add("bad-feed", true)
	if got := sink(); got.Status != store.StatusOK ||
		got.Note != "outbound delivery · destination failures are reported to the tenants that own them" {
		t.Errorf("one tenant failing: %s %q", got.Status, got.Note)
	}
	if _, err := admin.Exec(ctx, `update siem_destinations set last_error_at = now(), last_ok_at = null`); err != nil {
		t.Fatal(err)
	}
	if got := sink(); got.Status != store.StatusOK {
		t.Errorf("every destination of one tenant failing: %s %q -- one tenant must not decide the platform's status", got.Status, got.Note)
	}

	// Several tenants failing together does point at the platform, but is a
	// degradation, never an outage.
	other := store.NewID()
	if _, err := admin.Exec(ctx, `insert into tenants (id, slug, name) values ($1, 'sinks-b', 'Sinks B')`, other); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `insert into siem_destinations (id, tenant_id, name, kind, url, enabled, last_error_at)
		values ($1, $2, 'b-feed', 'webhook', 'https://soc.example', true, now())`, store.NewID(), other); err != nil {
		t.Fatal(err)
	}
	if got := sink(); got.Status != store.StatusDegraded || got.Note != "outbound delivery · destinations failing for several tenants" {
		t.Errorf("several tenants failing: %s %q", got.Status, got.Note)
	}

	// A destination paused for the plan is not a failing one: delivery is not
	// being attempted, which says nothing about the platform's egress.
	if _, err := admin.Exec(ctx, `update siem_destinations set last_error = $1, last_error_at = now(), last_ok_at = null`,
		"Paused: SIEM export is on the Team plan."); err != nil {
		t.Fatal(err)
	}
	if got := sink(); got.Status != store.StatusOK {
		t.Errorf("paused-for-plan destinations across tenants: %s %q, want ok", got.Status, got.Note)
	}
}
