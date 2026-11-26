package store_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
)

// TestMailAddinEventsLoseTheClaimedUserOnUpgrade: before 0129 the Outlook
// add-in's event recorded the mailbox it claimed as actor_user, and an
// incident opened from it named that address. 0131 moves the address into
// unverified_mailbox on every event recorded against the add-in's stand-in
// device, leaves an agent's event alone, flags (does not re-point) the
// incident, and the workspace's audit log says so with counts -- once,
// however many times the server starts.
func TestMailAddinEventsLoseTheClaimedUserOnUpgrade(t *testing.T) {
	ctx := context.Background()
	sc := storetest.NewScratch(t, "mailbackfill")
	mc := sc.Conn(t, "dlp_migrate")

	if err := store.MigrateThroughForTest(ctx, mc, "0129_events_unverified_mailbox.sql"); err != nil {
		t.Fatalf("migrate to 0129: %v", err)
	}

	admin := sc.Conn(t, "")
	alpha, beta := store.NewID(), store.NewID()
	addin, laptop, betaLaptop := store.NewID(), store.NewID(), store.NewID()
	mailIncident, usbIncident := store.NewID(), store.NewID()
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`insert into tenants (id, slug, name) values ($1,'alpha','Alpha'), ($2,'beta','Beta')`,
			[]any{alpha, beta}},
		{`insert into devices (id, tenant_id, machine_id, hostname, os, agent_version, retired_at, retirement_reason)
		  values ($1, $2, $3, $4, 'm365', 'outlook-addin', now() - interval '30 days',
			  'the mailbox device of the mail add-in, retired when the tenant decommissions it')`,
			[]any{addin, alpha, store.MailAddinMachineID, store.MailAddinHostname}},
		{`insert into devices (id, tenant_id, machine_id, hostname, os)
		  values ($1, $2, 'LAPTOP-1', 'laptop-1.alpha.example', 'windows'),
		         ($3, $4, 'LAPTOP-9', 'laptop-9.beta.example', 'windows')`,
			[]any{laptop, alpha, betaLaptop, beta}},
		// The incident the forged sender opened, against a real colleague.
		{`insert into incidents (id, tenant_id, dedupe_key, severity, channel, device_id, user_ref,
		                        first_seen, last_seen)
		  values ($1, $2, 'mail-ceo', 'high', 'email', $3, 'ceo@alpha.example',
		          now() - interval '3 days', now() - interval '3 days'),
		         ($4, $2, 'usb-samiran', 'high', 'usb', $5, 'samiran@alpha.example',
		          now() - interval '3 days', now() - interval '3 days')`,
			[]any{mailIncident, alpha, addin, usbIncident, laptop}},
		{`insert into events (id, tenant_id, event_id, device_id, incident_id, occurred_at,
		                      channel, operation, actor_user, verdict, risk_score)
		  values ($1, $2, 'mail-1', $3, $4, now() - interval '3 days',
		          'email', 'send', 'ceo@alpha.example', 'block', 80),
		         ($5, $2, 'usb-1', $6, $7, now() - interval '3 days',
		          'usb', 'write', 'samiran@alpha.example', 'block', 80),
		         ($8, $9, 'usb-9', $10, null, now() - interval '3 days',
		          'usb', 'write', 'priya@beta.example', 'log', 10)`,
			[]any{store.NewID(), alpha, addin, mailIncident,
				store.NewID(), laptop, usbIncident,
				store.NewID(), beta, betaLaptop}},
	} {
		if _, err := admin.Exec(ctx, q.sql, q.args...); err != nil {
			t.Fatalf("seed: %v\n%s", err, q.sql)
		}
	}

	migrateAll(t, mc)

	db, err := store.Open(ctx, store.Config{AppURL: sc.AppURL, SystemURL: sc.SystemURL})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	now := time.Now()

	// The add-in's event names nobody; the claimed address sits beside it.
	// The agent's event is untouched.
	events, err := db.ListEvents(ctx, alpha, store.EventFilter{})
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]store.Event{}
	for _, e := range events {
		byID[e.EventID] = e
	}
	if e := byID["mail-1"]; e.ActorUser != "" || e.UnverifiedMailbox != "ceo@alpha.example" {
		t.Errorf("add-in event after the upgrade: user %q, unverified mailbox %q; want none and ceo@alpha.example",
			e.ActorUser, e.UnverifiedMailbox)
	}
	if e := byID["usb-1"]; e.ActorUser != "samiran@alpha.example" || e.UnverifiedMailbox != "" {
		t.Errorf("agent event after the upgrade: user %q, unverified mailbox %q; want it unchanged",
			e.ActorUser, e.UnverifiedMailbox)
	}
	betaEvents, err := db.ListEvents(ctx, beta, store.EventFilter{})
	if err != nil || len(betaEvents) != 1 || betaEvents[0].ActorUser != "priya@beta.example" {
		t.Errorf("the other workspace's event after the upgrade: %+v %v", betaEvents, err)
	}

	// The incident keeps its user and is flagged; the agent's is not.
	inc, err := db.GetIncident(ctx, alpha, mailIncident)
	if err != nil {
		t.Fatal(err)
	}
	if !inc.AttributedUnverifiedMailbox || inc.UserRef != "ceo@alpha.example" {
		t.Errorf("add-in incident: flagged %v, user %q; want flagged and not re-pointed",
			inc.AttributedUnverifiedMailbox, inc.UserRef)
	}
	if inc, err := db.GetIncident(ctx, alpha, usbIncident); err != nil || inc.AttributedUnverifiedMailbox {
		t.Errorf("agent incident flagged %v (%v), want not flagged", inc.AttributedUnverifiedMailbox, err)
	}
	list, err := db.ListIncidents(ctx, alpha, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range list {
		if want := i.ID == mailIncident; i.AttributedUnverifiedMailbox != want {
			t.Errorf("incident list: %s flagged %v, want %v", i.ID, i.AttributedUnverifiedMailbox, want)
		}
	}

	// One audit row, for the workspace with add-in events, and only once.
	for i, want := range []int{1, 0} {
		n, err := db.AuditMailAddinBackfill(ctx, now)
		if err != nil || n != want {
			t.Fatalf("start-up %d: wrote %d audit rows (%v), want %d", i+1, n, err, want)
		}
	}
	rows, err := db.ListAuditEntries(ctx, alpha, store.AuditFilter{Action: store.MailAddinBackfillAction})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("%d backfill audit rows for the workspace with add-in events, want 1", len(rows))
	}
	var detail map[string]any
	if err := json.Unmarshal(rows[0].Detail, &detail); err != nil {
		t.Fatal(err)
	}
	if detail["events_moved"] != float64(1) || detail["incidents_flagged"] != float64(1) {
		t.Errorf("backfill audit detail = %v, want 1 event moved and 1 incident flagged", detail)
	}
	if rows, err := db.ListAuditEntries(ctx, beta, store.AuditFilter{Action: store.MailAddinBackfillAction}); err != nil || len(rows) != 0 {
		t.Errorf("the workspace with no add-in events got %d backfill audit rows (%v)", len(rows), err)
	}
	if n, err := db.VerifyAuditChain(ctx, alpha); err != nil || n < 1 {
		t.Errorf("audit chain after the backfill row: %d %v", n, err)
	}
}
