package api_test

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// GET /api/v1/me/audit -- the self-scoped audit log. The fleet-wide /audit
// stays auditor-gated: the log records who viewed match evidence and who was
// refused it, so reading colleagues' rows is a governance function. But the
// person reading this page is only asking for their own rows -- "what did I do
// in this console, and what did it record about it" -- and an analyst, who
// has no /audit access at all, has no self-history surface today beyond the
// agent-telemetry events list. Self-scoped by construction, like /me/events:
// the actor is the caller's own email from the session, never a parameter.

// seedAuditRows appends one audit row per actor directly through the store,
// with controlled timestamps. The database is shared across the test suite,
// so the fleet log always contains other tenants' rows; only this tenant's
// chain under this tenant's own actors is what a self view must return.
func (f *fixture) seedAuditRows(t *testing.T, actors []struct {
	Actor  string
	Action string
	When   time.Time
}) {
	t.Helper()
	for _, a := range actors {
		detail, err := json.Marshal(map[string]any{"note": "seed"})
		if err != nil {
			t.Fatalf("seed detail: %v", err)
		}
		_, err = f.env.DB.AppendAudit(t.Context(), store.AuditEntry{
			TenantID:   f.tenantA.ID,
			ActorEmail: a.Actor,
			Action:     a.Action,
			TargetType: "policy",
			TargetID:   "myaudit-test",
			Detail:     detail,
			OccurredAt: a.When,
		})
		if err != nil {
			t.Fatalf("seed audit row for %s: %v", a.Actor, err)
		}
	}
}

func myAuditBody(t *testing.T, f *fixture, query, token string) map[string]any {
	t.Helper()
	path := "/api/v1/me/audit"
	if query != "" {
		path += "?" + query
	}
	rec := f.do(t, http.MethodGet, path, token)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s as %s: %d %s", path, token, rec.Code, rec.Body)
	}
	return decode(t, rec.Body)
}

// The action filter is an exact match, and the database is shared across test
// runs, so each run claims one action name no other run -- or re-run -- has.
// One row per actor, all under that name: the count the assertions check.
func uniqueAction(t *testing.T) string {
	t.Helper()
	return "myaudit." + uuid.NewString()
}

// The seed acts as exactly the caller, so every row in the response is the
// caller's own -- any leak of a foreign actor's rows fails this test.
func TestMyAuditReturnsOnlyTheCallersOwnRows(t *testing.T) {
	f := newFixture(t)
	action := uniqueAction(t)
	f.seedAuditRows(t, []struct {
		Actor  string
		Action string
		When   time.Time
	}{
		{"admin@alpha.example", action, time.Now()},
		{"admin@alpha.example", action, time.Now()},
		{"analyst@alpha.example", action, time.Now()},
	})

	admin := myAuditBody(t, f, "action="+action, "token-a")
	entries, _ := admin["entries"].([]any)
	if len(entries) != 2 {
		t.Fatalf("the admin's self view got %d rows, want exactly 2 (their own): %v",
			len(entries), entries)
	}
	for _, e := range entries {
		if e.(map[string]any)["actor"] != "admin@alpha.example" {
			t.Errorf("a row under actor %v leaked into the admin's self view",
				e.(map[string]any)["actor"])
		}
	}

	// As an actor with rows, it returns exactly theirs, newest first.
	analyst := myAuditBody(t, f, "action="+action, "token-a-analyst")
	aEntries := analyst["entries"].([]any)
	if len(aEntries) != 1 {
		t.Fatalf("the analyst's self view got %d rows, want exactly 1: %v",
			len(aEntries), aEntries)
	}
	if aEntries[0].(map[string]any)["actor"] != "analyst@alpha.example" {
		t.Errorf("analyst row = %v, want the analyst's own", aEntries[0].(map[string]any))
	}

	// As an actor with no audited rows: zero rows, 200 -- not an error, not
	// the fleet log.
	evidence := myAuditBody(t, f, "", "token-a-evidence")
	if n := len(evidence["entries"].([]any)); n != 0 {
		t.Errorf("an actor with no audited rows got %d entries: %v", n, evidence)
	}
	if _, present := evidence["next_before"]; present {
		t.Error("an empty self view carried a cursor")
	}
}

// Nothing about the request can widen whose rows come back, the same
// property /me/events pins: no actor parameter exists.
func TestMyAuditIgnoresAnImpersonationAttempt(t *testing.T) {
	f := newFixture(t)
	action := uniqueAction(t)
	f.seedAuditRows(t, []struct {
		Actor  string
		Action string
		When   time.Time
	}{
		{"admin@alpha.example", action, time.Now()},
		{"analyst@alpha.example", action, time.Now()},
	})

	// An ?actor= parameter does not exist on this endpoint; the handler must
	// ignore it (unknown params are simply never read) and still return only
	// the caller's own rows.
	q := url.Values{"actor": {"analyst@alpha.example"}, "action": {action}}
	rec := f.do(t, http.MethodGet, "/api/v1/me/audit?"+q.Encode(), "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}
	entries, _ := decode(t, rec.Body)["entries"].([]any)
	if len(entries) != 1 {
		t.Fatalf("got %d rows, want 1 (only the caller's own): %v", len(entries), entries)
	}
	if entries[0].(map[string]any)["actor"] != "admin@alpha.example" {
		t.Fatalf("an ?actor= query parameter changed whose rows came back: got %v",
			entries[0].(map[string]any)["actor"])
	}
}

func TestMyAuditPagesWithBefore(t *testing.T) {
	f := newFixture(t)
	action := uniqueAction(t)
	base := time.Now().Add(-time.Hour)
	for i := 0; i < 5; i++ {
		f.seedAuditRows(t, []struct {
			Actor  string
			Action string
			When   time.Time
		}{
			{"admin@alpha.example", action, base.Add(time.Duration(i) * time.Minute)},
		})
	}

	first := myAuditBody(t, f, "limit=3&action="+action, "token-a")
	page1 := myAuditSeqs(t, first)
	if len(page1) != 3 {
		t.Fatalf("first page has %d rows, want 3: %v", len(page1), page1)
	}
	// Newest first: seqs on the page are the three largest, and the cursor is
	// the smallest seq on the page -- the point the next page must not repeat.
	if page1[0] < page1[1] || page1[1] < page1[2] {
		t.Fatalf("page 1 is not newest-first: %v", page1)
	}
	if _, present := first["next_before"]; !present {
		t.Fatalf("a full page carried no next_before cursor: %v", first)
	}

	page2 := myAuditSeqs(t, myAuditBody(t, f,
		"limit=3&action="+action+"&before="+strconv.FormatInt(page1[2], 10), "token-a"))
	if len(page2) != 2 {
		t.Fatalf("second page has %d rows, want the 2 remaining: %v", len(page2), page2)
	}
	for _, seq := range page2 {
		if seq >= page1[2] {
			t.Errorf("seq %d on the second page is not below the cursor %d — paging is repeating rows", seq, page1[2])
		}
	}
}

// A malformed cursor must be refused: silently ignoring it would return the
// head of the log forever and paging would never terminate, the same
// property the fleet endpoint pins.
func TestMyAuditRefusesAMalformedCursor(t *testing.T) {
	f := newFixture(t)
	rec := f.do(t, http.MethodGet, "/api/v1/me/audit?before=the-beginning", "token-a")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
}

// The role gate is "authenticated", not "auditor" -- that is the whole point
// of the endpoint: an analyst, denied the fleet log (403 on /audit), can read
// their own rows. Minting an enrollment token is admin-only, so the analyst's
// own rows are seeded directly through the store under the analyst's email.
func TestAnAnalystCanReadTheirOwnAuditRows(t *testing.T) {
	f := newFixture(t)
	action := uniqueAction(t)
	f.seedAuditRows(t, []struct {
		Actor  string
		Action string
		When   time.Time
	}{
		{"analyst@alpha.example", action, time.Now()},
		{"admin@alpha.example", action, time.Now()},
	})

	// The fleet log is still forbidden to the analyst; the self view is not.
	if rec := f.do(t, http.MethodGet, "/api/v1/audit", "token-a-analyst"); rec.Code != http.StatusForbidden {
		t.Errorf("GET /api/v1/audit as an analyst = %d, want 403 (unchanged)", rec.Code)
	}

	entries := myAuditBody(t, f, "action="+action, "token-a-analyst")["entries"].([]any)
	if len(entries) != 1 {
		t.Fatalf("the analyst's self view got %d rows, want exactly 1: %v", len(entries), entries)
	}
	row := entries[0].(map[string]any)
	if row["actor"] != "analyst@alpha.example" {
		t.Errorf("the analyst's self view: got %v, want only their own row", row)
	}
}

func TestMyAuditRequiresCredentials(t *testing.T) {
	f := newFixture(t)
	if rec := f.do(t, http.MethodGet, "/api/v1/me/audit", ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", rec.Code)
	}
}

// The self view is still tenant-scoped: tenant B's self view is a self view
// for tenant B, and reaching tenant A's rows through it would be an
// aggregate-level RLS failure.
func TestOneTenantCannotReadAnotherSelfAuditView(t *testing.T) {
	f := newFixture(t)
	id := f.seedAuditTrail(t)

	// Tenant B's own log contains no rows about tenant A's policy, whatever
	// tenant B's actors did.
	q := url.Values{"target_type": {"policy"}, "target_id": {id}}
	if entries := myAuditBody(t, f, q.Encode(), "token-b")["entries"].([]any); len(entries) != 0 {
		t.Fatalf("tenant B's self view reached tenant A's rows: %v", entries)
	}
}

func myAuditSeqs(t *testing.T, body map[string]any) []int64 {
	t.Helper()
	list, _ := body["entries"].([]any)
	out := make([]int64, 0, len(list))
	for _, e := range list {
		out = append(out, int64(e.(map[string]any)["seq"].(float64)))
	}
	return out
}
