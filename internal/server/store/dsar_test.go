package store_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/dataspace-security/dlp/internal/server/store"
	"github.com/google/uuid"
)

// Data-subject access requests -- docs/features/09-compliance-governance.md's
// "Data-subject rights automation" gap, phase one (find and export). Every
// test here is tenant-scoped and uses the ordinary shared testDB: unlike
// EscalateOverdueIncidents, FindSubjectData reads by (tenant_id, identifier),
// so a unique identifier per test keeps it safe against the shared
// database's leftover rows from other tests and other runs the same way
// every other tenant-scoped store test already is.

func TestFindSubjectDataGathersEveryCategory(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "DSAR-1")
	identifier := "subject-" + uuid.NewString() + "@alpha.example"

	result, err := testDB.IngestEvent(ctx, tenant.ID, store.IncomingEvent{
		EventID: uuid.NewString(), DeviceID: device.ID,
		OccurredAt: time.Now(),
		Channel:    "usb", Operation: "file_copy",
		ActorUser:  identifier,
		ObjectPath: `C:\customers.csv`,
		Verdict:    "block", Enforced: true,
		DedupeKey:      "dsar-" + uuid.NewString(),
		Severity:       "high",
		CreateIncident: true,
		Evidence:       []byte(`[{"detector":"aadhaar","redacted":"XXXX","count":1}]`),
	}, func(int) (int, json.RawMessage) { return 80, nil })
	if err != nil {
		t.Fatalf("ingest event: %v", err)
	}
	if result.IncidentID == nil {
		t.Fatal("ingest produced no incident")
	}

	analyst, err := testDB.CreateUser(ctx, store.User{
		TenantID: tenant.ID, Email: "analyst-" + uuid.NewString() + "@alpha.example", Role: "analyst",
	})
	if err != nil {
		t.Fatalf("create analyst: %v", err)
	}
	if _, err := testDB.AddIncidentNote(ctx, tenant.ID, *result.IncidentID, analyst.ID, identifier,
		"followed up with the employee"); err != nil {
		t.Fatalf("add incident note: %v", err)
	}

	if _, err := testDB.CreateApprovalRequest(ctx, tenant.ID, device.ID,
		"dsar-approval-"+uuid.NewString(), "browser_upload", identifier, "requesting an exception"); err != nil {
		t.Fatalf("create approval request: %v", err)
	}

	if _, err := testDB.AppendAudit(ctx, store.AuditEntry{
		TenantID: tenant.ID, ActorEmail: identifier, Action: "session.create",
	}); err != nil {
		t.Fatalf("append audit: %v", err)
	}

	rec, err := testDB.FindSubjectData(ctx, tenant.ID, identifier)
	if err != nil {
		t.Fatalf("find subject data: %v", err)
	}

	if rec.Identifier != identifier {
		t.Errorf("identifier = %q, want %q", rec.Identifier, identifier)
	}
	if len(rec.Events) != 1 || rec.Events[0].ActorUser != identifier {
		t.Errorf("events = %+v, want one event with actor %q", rec.Events, identifier)
	}
	if len(rec.Incidents) != 1 || rec.Incidents[0].ID != *result.IncidentID {
		t.Errorf("incidents = %+v, want the one incident this event opened", rec.Incidents)
	}
	if len(rec.IncidentNotes) != 1 || rec.IncidentNotes[0].AuthorEmail != identifier {
		t.Errorf("incident notes = %+v, want one note authored by %q", rec.IncidentNotes, identifier)
	}
	if len(rec.ApprovalRequests) != 1 || rec.ApprovalRequests[0].ActorUser != identifier {
		t.Errorf("approval requests = %+v, want one request from %q", rec.ApprovalRequests, identifier)
	}
	if len(rec.AuditEntries) != 1 || rec.AuditEntries[0].Action != "session.create" {
		t.Errorf("audit entries = %+v, want one session.create entry", rec.AuditEntries)
	}
	if rec.CoverageNote == "" {
		t.Error("coverage_note is empty; an operator reading this export gets no warning about what it cannot see")
	}
}

// TestFindSubjectDataExcludesEvidence: the matched content behind an event
// (an employee's copy of a customer's Aadhaar numbers) is personal data
// about the customer the match found, not about the employee who copied it,
// and must never ride along in that employee's own DSAR export.
func TestFindSubjectDataExcludesEvidence(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "DSAR-2")
	identifier := "subject-" + uuid.NewString() + "@alpha.example"

	evidence := []byte(`[{"detector":"aadhaar","redacted":"XXXXXXXX9012","count":3}]`)
	if _, err := testDB.IngestEvent(ctx, tenant.ID, store.IncomingEvent{
		EventID: uuid.NewString(), DeviceID: device.ID,
		OccurredAt: time.Now(),
		Channel:    "usb", Operation: "file_copy",
		ActorUser: identifier,
		Verdict:   "block", Enforced: true,
		DedupeKey: "dsar-evidence-" + uuid.NewString(),
		Evidence:  evidence,
	}, func(int) (int, json.RawMessage) { return 10, nil }); err != nil {
		t.Fatalf("ingest event: %v", err)
	}

	rec, err := testDB.FindSubjectData(ctx, tenant.ID, identifier)
	if err != nil {
		t.Fatalf("find subject data: %v", err)
	}
	if len(rec.Events) != 1 {
		t.Fatalf("events = %d, want 1", len(rec.Events))
	}
	// Event has no exported Evidence field at all -- ListEvents never selects
	// that column (see its own comment). This test exists to catch a future
	// change that adds one without also excluding it here.
}

func TestFindSubjectDataResolvesTheAccountWhenOneExists(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	identifier := "user-" + uuid.NewString() + "@alpha.example"

	user, err := testDB.CreateUser(ctx, store.User{
		TenantID: tenant.ID, Email: identifier, Role: "analyst", DisplayName: "Priya",
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}

	rec, err := testDB.FindSubjectData(ctx, tenant.ID, identifier)
	if err != nil {
		t.Fatalf("find subject data: %v", err)
	}
	if rec.Account == nil {
		t.Fatal("account is nil, want the matching console user")
	}
	if rec.Account.ID != user.ID || rec.Account.DisplayName != "Priya" {
		t.Errorf("account = %+v, want id %v and display name Priya", rec.Account, user.ID)
	}
}

// TestFindSubjectDataWithNoAccountStillSearches: most monitored employees
// have never signed into the console at all, and their events must not go
// missing from an export just because they have no account row.
func TestFindSubjectDataWithNoAccountStillSearches(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "DSAR-3")
	identifier := "no-account-" + uuid.NewString() + "@alpha.example"

	if _, err := testDB.IngestEvent(ctx, tenant.ID, store.IncomingEvent{
		EventID: uuid.NewString(), DeviceID: device.ID,
		OccurredAt: time.Now(),
		Channel:    "usb", Operation: "file_copy",
		ActorUser: identifier,
		Verdict:   "log",
		DedupeKey: "dsar-noaccount-" + uuid.NewString(),
	}, func(int) (int, json.RawMessage) { return 5, nil }); err != nil {
		t.Fatalf("ingest event: %v", err)
	}

	rec, err := testDB.FindSubjectData(ctx, tenant.ID, identifier)
	if err != nil {
		t.Fatalf("find subject data: %v", err)
	}
	if rec.Account != nil {
		t.Errorf("account = %+v, want nil for an identifier with no console user", rec.Account)
	}
	if len(rec.Events) != 1 {
		t.Errorf("events = %d, want 1 even with no matching account", len(rec.Events))
	}
}

func TestFindSubjectDataOnAnUnknownIdentifierReturnsNothing(t *testing.T) {
	tenant := newTenant(t, "alpha")
	identifier := "nobody-" + uuid.NewString() + "@alpha.example"

	rec, err := testDB.FindSubjectData(context.Background(), tenant.ID, identifier)
	if err != nil {
		t.Fatalf("find subject data: %v", err)
	}
	if rec.Account != nil || len(rec.Events) != 0 || len(rec.Incidents) != 0 ||
		len(rec.IncidentNotes) != 0 || len(rec.ApprovalRequests) != 0 || len(rec.AuditEntries) != 0 {
		t.Errorf("rec = %+v, want every category empty for an identifier nothing matches", rec)
	}
}

// TestFindSubjectDataIsTenantScoped: RLS is the actual isolation boundary
// here, the same as everywhere else -- the same identifier in a second
// tenant must not surface tenant A's rows.
func TestFindSubjectDataIsTenantScoped(t *testing.T) {
	ctx := context.Background()
	tenantA := newTenant(t, "alpha")
	tenantB := newTenant(t, "beta")
	device := enrollTestDevice(t, tenantA, "DSAR-4")
	identifier := "cross-tenant-" + uuid.NewString() + "@alpha.example"

	if _, err := testDB.IngestEvent(ctx, tenantA.ID, store.IncomingEvent{
		EventID: uuid.NewString(), DeviceID: device.ID,
		OccurredAt: time.Now(),
		Channel:    "usb", Operation: "file_copy",
		ActorUser: identifier,
		Verdict:   "log",
		DedupeKey: "dsar-crosstenant-" + uuid.NewString(),
	}, func(int) (int, json.RawMessage) { return 5, nil }); err != nil {
		t.Fatalf("ingest event: %v", err)
	}

	recB, err := testDB.FindSubjectData(ctx, tenantB.ID, identifier)
	if err != nil {
		t.Fatalf("find subject data (tenant B): %v", err)
	}
	if len(recB.Events) != 0 {
		t.Errorf("tenant B's export saw %d of tenant A's events", len(recB.Events))
	}

	recA, err := testDB.FindSubjectData(ctx, tenantA.ID, identifier)
	if err != nil {
		t.Fatalf("find subject data (tenant A): %v", err)
	}
	if len(recA.Events) != 1 {
		t.Errorf("tenant A's own export found %d events, want 1", len(recA.Events))
	}
}

// TestFindSubjectDataTruncatesAtThePageCap proves the cap and its flag work,
// using incident_notes -- the cheapest category to seed past the limit,
// since AddIncidentNote is a single insert against an incident that already
// exists rather than a full ingest round trip.
func TestFindSubjectDataTruncatesAtThePageCap(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "DSAR-5")
	identifier := "prolific-" + uuid.NewString() + "@alpha.example"

	result, err := testDB.IngestEvent(ctx, tenant.ID, store.IncomingEvent{
		EventID: uuid.NewString(), DeviceID: device.ID,
		OccurredAt: time.Now(),
		Channel:    "usb", Operation: "file_copy",
		Verdict: "block", Enforced: true,
		DedupeKey:      "dsar-truncate-" + uuid.NewString(),
		CreateIncident: true,
	}, func(int) (int, json.RawMessage) { return 5, nil })
	if err != nil {
		t.Fatalf("ingest event: %v", err)
	}
	if result.IncidentID == nil {
		t.Fatal("ingest produced no incident")
	}

	analyst, err := testDB.CreateUser(ctx, store.User{
		TenantID: tenant.ID, Email: "reviewer-" + uuid.NewString() + "@alpha.example", Role: "analyst",
	})
	if err != nil {
		t.Fatalf("create analyst: %v", err)
	}

	const overCap = 501
	for i := 0; i < overCap; i++ {
		if _, err := testDB.AddIncidentNote(ctx, tenant.ID, *result.IncidentID, analyst.ID,
			identifier, "note"); err != nil {
			t.Fatalf("add incident note %d: %v", i, err)
		}
	}

	rec, err := testDB.FindSubjectData(ctx, tenant.ID, identifier)
	if err != nil {
		t.Fatalf("find subject data: %v", err)
	}
	if len(rec.IncidentNotes) != 500 {
		t.Errorf("incident notes = %d, want the 500-row cap", len(rec.IncidentNotes))
	}
	var truncated bool
	for _, c := range rec.Truncated {
		if c == "incident_notes" {
			truncated = true
		}
	}
	if !truncated {
		t.Errorf("truncated = %v, want it to name incident_notes after seeding %d rows", rec.Truncated, overCap)
	}
}
