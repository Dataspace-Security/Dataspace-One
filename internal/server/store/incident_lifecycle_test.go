package store_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// The transition table (PRD 51) on its own: no database.
func TestIncidentTransitionTable(t *testing.T) {
	table := store.IncidentTransitionTable()
	for _, from := range store.IncidentStatuses {
		next, ok := table[from]
		if !ok || len(next) == 0 {
			t.Errorf("%s has no way out", from)
		}
		if slices.Contains(next, from) {
			t.Errorf("%s lists itself as a transition", from)
		}
		for _, to := range next {
			if !store.IsIncidentStatus(to) {
				t.Errorf("%s -> %q is not a status", from, to)
			}
		}
	}
	// The open set is every status but the two terminal ones; the SQL in the
	// store writes it as "not in ('resolved', 'closed')".
	var open []string
	for _, s := range store.IncidentStatuses {
		if s != store.IncidentResolved && s != store.IncidentClosed {
			open = append(open, s)
		}
	}
	if !slices.Equal(open, store.OpenIncidentStatuses) {
		t.Errorf("open statuses = %v, want %v", store.OpenIncidentStatuses, open)
	}

	for _, tc := range []struct {
		from, to string
		ok       bool
	}{
		{"new", "triaged", true},
		{"triaged", "investigating", true},
		{"investigating", "escalated", true},
		{"escalated", "resolved", true},
		{"resolved", "closed", true},
		{"closed", "investigating", true}, // reopened
		{"resolved", "investigating", true},
		{"resolved", "new", true}, // the API's historical reopen
		{"new", "closed", false},  // closing needs a verdict first
		{"investigating", "closed", false},
		{"closed", "resolved", false}, // a closed verdict changes only by reopening
		{"escalated", "new", false},
		{"closed", "triaged", false},
	} {
		if got := store.CanTransitionIncident(tc.from, tc.to); got != tc.ok {
			t.Errorf("%s -> %s allowed = %v, want %v", tc.from, tc.to, got, tc.ok)
		}
	}
	// Every status is reachable from new.
	seen := map[string]bool{"new": true}
	queue := []string{"new"}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, n := range table[cur] {
			if !seen[n] {
				seen[n] = true
				queue = append(queue, n)
			}
		}
	}
	for _, s := range store.IncidentStatuses {
		if !seen[s] {
			t.Errorf("%s cannot be reached from new", s)
		}
	}
}

func asAnalyst(tenant store.Tenant, u store.User) context.Context {
	return tenancy.WithPrincipal(context.Background(), tenancy.Principal{
		UserID: u.ID, TenantID: tenant.ID, Email: u.Email, Role: u.Role,
	})
}

func historyOf(t *testing.T, tenant store.Tenant, id uuid.UUID) []store.IncidentStatusChange {
	t.Helper()
	h, err := testDB.IncidentStatusHistory(context.Background(), tenant.ID, id)
	if err != nil {
		t.Fatalf("history: %v", err)
	}
	return h
}

// The whole lifecycle against the database: every move is recorded with who
// and why, a false positive keeps its tuning note through the close, the
// table refuses what it should, and a reopen is counted.
func TestIncidentLifecycleIsRecorded(t *testing.T) {
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "LIFE-1")
	analyst := inboxUser(t, tenant, "asha@alpha.example", "analyst")
	ctx := asAnalyst(tenant, analyst)
	id := *ingestInbox(t, tenant, device, inboxEvent{}).IncidentID

	if err := testDB.SetIncidentStatusAs(ctx, tenant.ID, id, store.IncidentTriaged,
		store.IncidentChange{Reason: "real exfiltration pattern"}, store.IncidentPrecondition{Status: "new"}); err != nil {
		t.Fatalf("triage: %v", err)
	}
	// Assigning a triaged incident moves it to investigating.
	if err := testDB.AssignIncidentIf(ctx, tenant.ID, id, &analyst.ID, store.IncidentPrecondition{}); err != nil {
		t.Fatalf("assign: %v", err)
	}
	if got := incidentByIDIn(t, testDB, tenant, id).Status; got != store.IncidentInvestigating {
		t.Fatalf("status after assigning = %s, want investigating", got)
	}
	if err := testDB.SetIncidentStatusAs(ctx, tenant.ID, id, store.IncidentEscalated,
		store.IncidentChange{Reason: "legal hold"}, store.IncidentPrecondition{}); err != nil {
		t.Fatalf("escalate: %v", err)
	}

	// Closing before resolving is refused, with where it can go instead.
	err := testDB.SetIncidentStatusAs(ctx, tenant.ID, id, store.IncidentClosed, store.IncidentChange{}, store.IncidentPrecondition{})
	var illegal *store.ErrIncidentTransition
	if !errors.As(err, &illegal) || illegal.From != "escalated" || !slices.Contains(illegal.Allowed, "resolved") {
		t.Fatalf("close from escalated: err = %v, want an invalid transition listing resolved", err)
	}

	if err := testDB.ResolveIncidentAs(ctx, tenant.ID, id, store.Resolution{
		Resolution: "false_positive", FPDetector: "aadhaar", FPCause: "detector",
		Change: store.IncidentChange{Reason: "test data"},
	}, analyst.ID); err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if err := testDB.SetIncidentStatusAs(ctx, tenant.ID, id, store.IncidentClosed, store.IncidentChange{}, store.IncidentPrecondition{}); err != nil {
		t.Fatalf("close: %v", err)
	}
	closed := incidentByIDIn(t, testDB, tenant, id)
	if closed.Status != "closed" || closed.ClosedAt == nil || closed.ClosedBy == nil || *closed.ClosedBy != analyst.ID {
		t.Fatalf("close not stamped: %+v", closed)
	}
	if closed.Resolution == nil || *closed.Resolution != "false_positive" || closed.FPDetector != "aadhaar" || closed.FPCause != "detector" {
		t.Fatalf("closing lost the false-positive verdict and tuning note: %+v", closed)
	}
	// Closing again is a no-op, not an error and not a second history row.
	if err := testDB.SetIncidentStatusAs(ctx, tenant.ID, id, store.IncidentClosed, store.IncidentChange{}, store.IncidentPrecondition{}); err != nil {
		t.Fatalf("close twice: %v", err)
	}
	// A closed verdict is not rewritten in place.
	err = testDB.ResolveIncidentAs(ctx, tenant.ID, id, store.Resolution{Resolution: "true_positive"}, analyst.ID)
	if !errors.As(err, &illegal) {
		t.Fatalf("re-resolve a closed incident: err = %v, want an invalid transition", err)
	}

	// Reopen: back to investigating, counted, marked on the history row.
	if err := testDB.SetIncidentStatusAs(ctx, tenant.ID, id, store.IncidentInvestigating,
		store.IncidentChange{Reason: "same user again"}, store.IncidentPrecondition{Status: "closed"}); err != nil {
		t.Fatalf("reopen: %v", err)
	}
	reopened := incidentByIDIn(t, testDB, tenant, id)
	if reopened.ReopenCount != 1 || reopened.LastReopenedAt == nil || reopened.ClosedAt != nil || reopened.Resolution != nil {
		t.Fatalf("reopen not recorded on the row: %+v", reopened)
	}

	h := historyOf(t, tenant, id)
	want := [][2]string{
		{"new", "triaged"}, {"triaged", "investigating"}, {"investigating", "escalated"},
		{"escalated", "resolved"}, {"resolved", "closed"}, {"closed", "investigating"},
	}
	if len(h) != len(want) {
		t.Fatalf("history has %d rows, want %d: %+v", len(h), len(want), h)
	}
	for i, w := range want {
		if h[i].FromStatus != w[0] || h[i].ToStatus != w[1] {
			t.Errorf("history[%d] = %s -> %s, want %s -> %s", i, h[i].FromStatus, h[i].ToStatus, w[0], w[1])
		}
		if h[i].Actor != analyst.Email || h[i].ActorID == nil || *h[i].ActorID != analyst.ID {
			t.Errorf("history[%d] actor = %q, want the analyst", i, h[i].Actor)
		}
	}
	if h[0].Reason != "real exfiltration pattern" || h[1].Reason != "assigned" || h[3].Reason != "test data" {
		t.Errorf("reasons not kept: %q, %q, %q", h[0].Reason, h[1].Reason, h[3].Reason)
	}
	if !h[5].Reopened || h[4].Reopened {
		t.Errorf("reopen marker wrong: %+v", h)
	}
}

// A closed incident that a new event matches is reopened like a resolved one,
// by the system, and counted.
func TestIngestReopensAClosedIncident(t *testing.T) {
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "LIFE-2")
	analyst := inboxUser(t, tenant, "ravi@alpha.example", "analyst")
	ctx := asAnalyst(tenant, analyst)
	dedupe := "life-" + uuid.NewString()
	id := *ingestInbox(t, tenant, device, inboxEvent{dedupe: dedupe}).IncidentID

	if err := testDB.ResolveIncidentAs(ctx, tenant.ID, id, store.Resolution{Resolution: "true_positive"}, analyst.ID); err != nil {
		t.Fatal(err)
	}
	if err := testDB.SetIncidentStatusAs(ctx, tenant.ID, id, store.IncidentClosed, store.IncidentChange{}, store.IncidentPrecondition{}); err != nil {
		t.Fatal(err)
	}
	res := ingestInbox(t, tenant, device, inboxEvent{dedupe: dedupe})
	if !res.Reopened || *res.IncidentID != id {
		t.Fatalf("the new event did not reopen the closed incident: %+v", res)
	}
	inc := incidentByIDIn(t, testDB, tenant, id)
	if inc.Status != "new" || inc.ReopenCount != 1 || inc.ClosedAt != nil {
		t.Fatalf("reopened incident: %+v", inc)
	}
	h := historyOf(t, tenant, id)
	last := h[len(h)-1]
	if last.FromStatus != "closed" || last.ToStatus != "new" || !last.Reopened || last.Actor != "system" || last.Reason == "" {
		t.Fatalf("the reopen by ingest was not recorded as the system's: %+v", last)
	}
}

// The bulk resolve goes by the transition table: closed incidents are left
// alone like resolved ones.
func TestBulkResolveSkipsClosedIncidents(t *testing.T) {
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "LIFE-3")
	analyst := inboxUser(t, tenant, "mei@alpha.example", "analyst")
	ctx := asAnalyst(tenant, analyst)
	open := *ingestInbox(t, tenant, device, inboxEvent{}).IncidentID
	done := *ingestInbox(t, tenant, device, inboxEvent{}).IncidentID
	if err := testDB.ResolveIncidentAs(ctx, tenant.ID, done, store.Resolution{Resolution: "accepted_risk"}, analyst.ID); err != nil {
		t.Fatal(err)
	}
	if err := testDB.SetIncidentStatusAs(ctx, tenant.ID, done, store.IncidentClosed, store.IncidentChange{}, store.IncidentPrecondition{}); err != nil {
		t.Fatal(err)
	}
	got, err := testDB.BulkResolveIncidents(ctx, tenant.ID, []uuid.UUID{open, done}, store.Resolution{Resolution: "true_positive"}, analyst.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != open {
		t.Fatalf("bulk resolved %v, want only the open incident", got)
	}
	if r := incidentByIDIn(t, testDB, tenant, done).Resolution; r == nil || *r != "accepted_risk" {
		t.Fatalf("the closed incident's verdict changed: %v", r)
	}
	counts, err := testDB.IncidentStatusCounts(ctx, tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	if counts["closed"] != 1 || counts["resolved"] != 1 || counts["triaged"] != 0 {
		t.Fatalf("counts = %v", counts)
	}
}
