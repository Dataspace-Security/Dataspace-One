package store_test

import (
	"context"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/jackc/pgx/v5"
)

// Unlike SIEM forwarding, a ticketing destination has no cursor or lease --
// it is a one-shot action an analyst triggers per incident, not a stream.
// So the properties that actually matter here are simpler: tenant isolation,
// upsert-by-name, and the health fields recording an outcome correctly.

func newTicketingDest(t *testing.T, tenant store.Tenant, name string) store.TicketingDestination {
	t.Helper()
	d, err := testDB.PutTicketingDestination(context.Background(), store.TicketingDestination{
		TenantID: tenant.ID, Name: name, URL: "https://tickets.bank.example/webhook", Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("put ticketing destination: %v", err)
	}
	return d
}

func TestPuttingATicketingDestinationTwiceUpdatesRatherThanDuplicates(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "ticket-upsert")

	first := newTicketingDest(t, tenant, "jira")

	second, err := testDB.PutTicketingDestination(ctx, store.TicketingDestination{
		TenantID: tenant.ID, Name: "jira", URL: "https://tickets.bank.example/v2", Enabled: false,
	}, nil)
	if err != nil {
		t.Fatalf("put again: %v", err)
	}
	if second.ID != first.ID {
		t.Fatalf("upsert by name created a second row: first=%s second=%s", first.ID, second.ID)
	}

	got := onlyTicketingDest(t, tenant)
	if got.URL != "https://tickets.bank.example/v2" || got.Enabled {
		t.Errorf("update did not take: %+v", got)
	}
}

// AutoFileTicket round-trips like Enabled: a PUT replaces it wholesale
// rather than only turning it on, since 0037_ticketing_auto_file.sql's own
// upsert sets auto_file_ticket = excluded.auto_file_ticket unconditionally.
func TestAutoFileTicketRoundTripsAndCanBeTurnedBackOff(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "ticket-autofile")

	on, err := testDB.PutTicketingDestination(ctx, store.TicketingDestination{
		TenantID: tenant.ID, Name: "jira", URL: "https://tickets.bank.example/webhook",
		Enabled: true, AutoFileTicket: true,
	}, nil)
	if err != nil {
		t.Fatalf("put with auto-file on: %v", err)
	}
	if !on.AutoFileTicket {
		t.Error("PutTicketingDestination did not return auto_file_ticket = true")
	}
	if got := onlyTicketingDest(t, tenant); !got.AutoFileTicket {
		t.Error("stored destination does not have auto_file_ticket = true")
	}

	off, err := testDB.PutTicketingDestination(ctx, store.TicketingDestination{
		TenantID: tenant.ID, Name: "jira", URL: "https://tickets.bank.example/webhook",
		Enabled: true, AutoFileTicket: false,
	}, nil)
	if err != nil {
		t.Fatalf("put with auto-file off: %v", err)
	}
	if off.AutoFileTicket {
		t.Error("PutTicketingDestination did not return auto_file_ticket = false after turning it off")
	}
	if got := onlyTicketingDest(t, tenant); got.AutoFileTicket {
		t.Error("stored destination still has auto_file_ticket = true after turning it off")
	}
}

func TestPuttingATicketingDestinationWithNoSecretKeepsTheExistingOne(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "ticket-secret")

	dest, err := testDB.PutTicketingDestination(ctx, store.TicketingDestination{
		TenantID: tenant.ID, Name: "jira", URL: "https://tickets.bank.example/webhook",
		Enabled: true, SecretSealed: []byte("sealed-secret-v1"),
	}, nil)
	if err != nil {
		t.Fatalf("put with secret: %v", err)
	}

	if _, err := testDB.PutTicketingDestination(ctx, store.TicketingDestination{
		TenantID: tenant.ID, Name: "jira", URL: "https://tickets.bank.example/webhook", Enabled: true,
	}, nil); err != nil {
		t.Fatalf("put without secret: %v", err)
	}

	// SecretSealed is never read back through the store's own List (it is
	// json:"-" but still a real column) -- check it directly the same way
	// production code would, by re-fetching and inspecting the field.
	got := onlyTicketingDest(t, tenant)
	if string(got.SecretSealed) != "sealed-secret-v1" {
		t.Errorf("a coalesce-on-conflict update lost the sealed secret: got %q", got.SecretSealed)
	}
	_ = dest
}

func TestTicketingDestinationsAreTenantIsolated(t *testing.T) {
	ctx := context.Background()
	alpha := newTenant(t, "ticket-alpha")
	beta := newTenant(t, "ticket-beta")

	newTicketingDest(t, alpha, "alpha-jira")

	got, err := testDB.ListTicketingDestinations(ctx, beta.ID)
	if err != nil {
		t.Fatalf("list as beta: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("beta sees %d of alpha's ticketing destinations", len(got))
	}

	if err := testDB.DeleteTicketingDestination(ctx, beta.ID, "alpha-jira"); err != pgx.ErrNoRows {
		t.Fatalf("beta deleting alpha's destination returned %v, want ErrNoRows", err)
	}
	if len(mustListTicketing(t, alpha)) != 1 {
		t.Fatal("beta deleted alpha's ticketing destination across the tenant boundary")
	}
}

func TestTicketingSuccessAndFailureUpdateHealthFields(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "ticket-health")
	dest := newTicketingDest(t, tenant, "jira")

	if err := testDB.RecordTicketingFailure(ctx, tenant.ID, dest.ID, "webhook returned 503"); err != nil {
		t.Fatalf("record failure: %v", err)
	}
	got := onlyTicketingDest(t, tenant)
	if got.LastError == "" || got.LastErrorAt == nil {
		t.Fatal("a delivery failure was not recorded")
	}
	if got.TicketsCreated != 0 {
		t.Errorf("tickets_created = %d after a failure, want 0", got.TicketsCreated)
	}

	if err := testDB.RecordTicketingSuccess(ctx, tenant.ID, dest.ID); err != nil {
		t.Fatalf("record success: %v", err)
	}
	got = onlyTicketingDest(t, tenant)
	if got.LastError != "" {
		t.Errorf("last_error survived a successful delivery: %q", got.LastError)
	}
	if got.LastOKAt == nil {
		t.Error("last_ok_at was not set after a successful delivery")
	}
	if got.TicketsCreated != 1 {
		t.Errorf("tickets_created = %d, want 1", got.TicketsCreated)
	}

	// A second success increments rather than resets.
	if err := testDB.RecordTicketingSuccess(ctx, tenant.ID, dest.ID); err != nil {
		t.Fatalf("record second success: %v", err)
	}
	if got := onlyTicketingDest(t, tenant); got.TicketsCreated != 2 {
		t.Errorf("tickets_created = %d after two successes, want 2", got.TicketsCreated)
	}
}

func TestDeletingAMissingTicketingDestinationReturnsErrNoRows(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "ticket-missing")

	if err := testDB.DeleteTicketingDestination(ctx, tenant.ID, "does-not-exist"); err != pgx.ErrNoRows {
		t.Fatalf("delete missing destination = %v, want ErrNoRows", err)
	}
}

// --- helpers ----------------------------------------------------------------

func mustListTicketing(t *testing.T, tenant store.Tenant) []store.TicketingDestination {
	t.Helper()
	got, err := testDB.ListTicketingDestinations(context.Background(), tenant.ID)
	if err != nil {
		t.Fatalf("list ticketing destinations: %v", err)
	}
	return got
}

func onlyTicketingDest(t *testing.T, tenant store.Tenant) store.TicketingDestination {
	t.Helper()
	got := mustListTicketing(t, tenant)
	if len(got) != 1 {
		t.Fatalf("expected exactly one ticketing destination, got %d", len(got))
	}
	return got[0]
}
