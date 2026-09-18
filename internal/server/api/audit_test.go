package api_test

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"testing"
	"time"
)

// Reading the audit log.
//
// The table has been written since 0001 and read by nothing. AppendAudit puts
// rows in from twenty-seven distinct actions; VerifyAuditChain confirms the
// chain is intact. Neither shows anybody what the rows say -- so the product
// could prove its audit trail had not been tampered with and could not show it
// to the person asking.
//
// Under the RBI's cyber-security direction and the DPDP Act that trail is the
// thing an auditor asks to see, and "our DBA can run a query" is not an answer:
// the people who need it are exactly the people without database credentials,
// which is why the table exists at all.

func (f *fixture) auditLog(t *testing.T, query string, token string) map[string]any {
	t.Helper()
	path := "/api/v1/audit"
	if query != "" {
		path += "?" + query
	}
	rec := f.do(t, http.MethodGet, path, token)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s as %s: %d %s", path, token, rec.Code, rec.Body)
	}
	return decode(t, rec.Body)
}

func auditActions(t *testing.T, body map[string]any) []string {
	t.Helper()
	list, ok := body["entries"].([]any)
	if !ok {
		t.Fatalf("no entries array in %v", body)
	}
	out := make([]string, 0, len(list))
	for _, e := range list {
		out = append(out, e.(map[string]any)["action"].(string))
	}
	return out
}

// seedAuditTrail performs a handful of real, audited operations. Driven through
// the API rather than by inserting rows, so what this reads back is what the
// product actually records.
func (f *fixture) seedAuditTrail(t *testing.T) (policyID string) {
	t.Helper()
	id, _ := f.policy(t, "Block Aadhaar", true)
	f.setEnabled(t, id, map[string]any{"enabled": false}, "token-a")
	f.setEnabled(t, id, map[string]any{"enabled": true}, "token-a")
	return id
}

// --- Reading it -------------------------------------------------------------

func TestTheAuditLogCanBeRead(t *testing.T) {
	f := newFixture(t)
	f.seedAuditTrail(t)

	got := auditActions(t, f.auditLog(t, "", "token-a"))
	if len(got) == 0 {
		t.Fatal("the audit log came back empty after three audited operations")
	}

	seen := map[string]bool{}
	for _, a := range got {
		seen[a] = true
	}
	for _, want := range []string{"policy.create", "policy.disable", "policy.enable"} {
		if !seen[want] {
			t.Errorf("no %q in the log: %v", want, got)
		}
	}
}

// Newest first. An auditor opens this page to see what just happened, not what
// happened when the tenant was provisioned.
func TestTheNewestEntryIsFirst(t *testing.T) {
	f := newFixture(t)
	f.seedAuditTrail(t)

	got := auditActions(t, f.auditLog(t, "", "token-a"))
	if got[0] != "policy.enable" {
		t.Fatalf("the first entry is %q, want policy.enable — the last thing that "+
			"happened", got[0])
	}
}

// Every field an auditor needs to act on one entry.
func TestAnEntryCarriesWhoWhatAndWhen(t *testing.T) {
	f := newFixture(t)
	id := f.seedAuditTrail(t)

	entries := f.auditLog(t, "action=policy.disable", "token-a")["entries"].([]any)
	if len(entries) != 1 {
		t.Fatalf("got %d entries, want 1", len(entries))
	}
	e := entries[0].(map[string]any)

	if e["actor"] != "admin@alpha.example" {
		t.Errorf("actor = %v, want the administrator who did it", e["actor"])
	}
	if e["target_id"] != id {
		t.Errorf("target_id = %v, want the policy %s", e["target_id"], id)
	}
	if e["target_type"] != "policy" {
		t.Errorf("target_type = %v", e["target_type"])
	}
	if _, err := time.Parse(time.RFC3339Nano, e["occurred_at"].(string)); err != nil {
		t.Errorf("occurred_at is not a timestamp: %v", e["occurred_at"])
	}
	if seq, _ := e["seq"].(float64); seq <= 0 {
		t.Errorf("seq = %v, want the chain position — it is what makes an entry "+
			"citable and it is the paging cursor", e["seq"])
	}
	// So a reader can re-derive the chain with nothing but SHA-256, which is the
	// property the text `detail` column exists to preserve.
	if hash, _ := e["row_hash"].(string); len(hash) != 64 {
		t.Errorf("row_hash = %q, want 64 hex characters", hash)
	}
}

// The detail is an object, not a string holding one. It is stored as text so
// the exact hashed bytes survive, and handing that text straight out would make
// every client parse JSON twice.
func TestTheDetailComesBackAsJSON(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "Block Aadhaar", true)

	entries := f.auditLog(t, "action=policy.create", "token-a")["entries"].([]any)
	e := entries[0].(map[string]any)
	detail, ok := e["detail"].(map[string]any)
	if !ok {
		t.Fatalf("detail is %T, want an object: %v", e["detail"], e["detail"])
	}
	if detail["name"] != "Block Aadhaar" {
		t.Errorf("detail.name = %v", detail["name"])
	}
}

// --- Filters ----------------------------------------------------------------

// "Everything this person did" and "every time anyone did this" are the two
// questions an investigation opens with.
func TestTheLogCanBeNarrowedToOneAction(t *testing.T) {
	f := newFixture(t)
	f.seedAuditTrail(t)

	got := auditActions(t, f.auditLog(t, "action=policy.disable", "token-a"))
	if len(got) != 1 || got[0] != "policy.disable" {
		t.Fatalf("got %v, want exactly the one disable", got)
	}
}

func TestTheLogCanBeNarrowedToOneActor(t *testing.T) {
	f := newFixture(t)
	f.seedAuditTrail(t)

	q := url.Values{"actor": {"admin@alpha.example"}}
	if len(auditActions(t, f.auditLog(t, q.Encode(), "token-a"))) == 0 {
		t.Fatal("filtering to the actor who did everything returned nothing")
	}

	q = url.Values{"actor": {"nobody@alpha.example"}}
	if got := auditActions(t, f.auditLog(t, q.Encode(), "token-a")); len(got) != 0 {
		t.Fatalf("got %v for an actor who did nothing", got)
	}
}

func TestTheLogCanBeNarrowedToOneObject(t *testing.T) {
	f := newFixture(t)
	id := f.seedAuditTrail(t)
	// A second policy, so target filtering has something to exclude.
	f.policy(t, "Warn on PAN", true)

	q := url.Values{"target_type": {"policy"}, "target_id": {id}}
	got := auditActions(t, f.auditLog(t, q.Encode(), "token-a"))
	if len(got) != 3 {
		t.Fatalf("got %v, want the three entries about this one policy", got)
	}
}

func TestAMalformedSinceIsRefused(t *testing.T) {
	f := newFixture(t)
	rec := f.do(t, http.MethodGet, "/api/v1/audit?since=yesterday", "token-a")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
}

func TestAMalformedCursorIsRefused(t *testing.T) {
	f := newFixture(t)
	rec := f.do(t, http.MethodGet, "/api/v1/audit?before=the-beginning", "token-a")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400: a cursor silently ignored returns the head "+
			"of the log forever, so paging never terminates", rec.Code)
	}
}

// --- Paging -----------------------------------------------------------------

// Keyset on seq, not an offset. Two entries can share a millisecond, so a
// timestamp cursor would skip one or repeat it.
func TestPagingWalksBackwardsWithoutSkippingOrRepeating(t *testing.T) {
	f := newFixture(t)
	for i := range 5 {
		f.policy(t, "Policy "+strconv.Itoa(i), true)
	}

	first := f.auditLog(t, "limit=3", "token-a")
	page1 := auditSeqs(t, first)
	if len(page1) != 3 {
		t.Fatalf("first page has %d entries, want 3", len(page1))
	}
	cursor, ok := first["next_before"].(float64)
	if !ok {
		t.Fatalf("a full page carried no cursor: %v", first)
	}
	if int64(cursor) != page1[len(page1)-1] {
		t.Errorf("cursor = %v, want the last seq on the page (%d)", cursor, page1[2])
	}

	q := url.Values{"limit": {"3"}, "before": {strconv.FormatInt(int64(cursor), 10)}}
	page2 := auditSeqs(t, f.auditLog(t, q.Encode(), "token-a"))

	for _, seq := range page2 {
		if seq >= int64(cursor) {
			t.Errorf("seq %d on the second page is not below the cursor %v — paging "+
				"is repeating entries", seq, cursor)
		}
	}
}

// Absent means the reader has reached the beginning, which they cannot
// otherwise work out without asking for one more page.
func TestThereIsNoCursorOnTheLastPage(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "Block Aadhaar", true)

	body := f.auditLog(t, "limit=500", "token-a")
	if _, present := body["next_before"]; present {
		t.Error("a short page carried a cursor, so a client will keep asking for " +
			"pages that do not exist")
	}
}

func auditSeqs(t *testing.T, body map[string]any) []int64 {
	t.Helper()
	list, _ := body["entries"].([]any)
	out := make([]int64, 0, len(list))
	for _, e := range list {
		out = append(out, int64(e.(map[string]any)["seq"].(float64)))
	}
	return out
}

// --- The action list --------------------------------------------------------

// Read from the data rather than a list in the source. An action missing from a
// hardcoded list is one an auditor cannot search for and will conclude never
// happened.
func TestTheActionFilterOffersWhatTheLogActuallyContains(t *testing.T) {
	f := newFixture(t)
	f.seedAuditTrail(t)

	rec := f.do(t, http.MethodGet, "/api/v1/audit/actions", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body)
	}
	var body struct {
		Actions []string `json:"actions"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}

	seen := map[string]bool{}
	for _, a := range body.Actions {
		seen[a] = true
	}
	for _, want := range []string{"policy.create", "policy.disable", "policy.enable"} {
		if !seen[want] {
			t.Errorf("%q is in the log and not in the filter list: %v", want, body.Actions)
		}
	}
}

// --- Who may read it --------------------------------------------------------

// The auditor role exists for this page.
func TestAnAuditorCanReadTheLog(t *testing.T) {
	f := newFixture(t)
	f.seedAuditTrail(t)

	if len(auditActions(t, f.auditLog(t, "", "token-a-auditor"))) == 0 {
		t.Fatal("the auditor role cannot read the audit log, which is its purpose")
	}
}

// An analyst is deliberately outside it: the log records who viewed match
// evidence and who was refused it, and reading what colleagues looked at is a
// governance function rather than part of triaging an incident.
func TestAnAnalystCannotReadTheLog(t *testing.T) {
	f := newFixture(t)
	f.seedAuditTrail(t)

	for _, path := range []string{"/api/v1/audit", "/api/v1/audit/actions"} {
		rec := f.do(t, http.MethodGet, path, "token-a-analyst")
		if rec.Code != http.StatusForbidden {
			t.Errorf("GET %s as an analyst = %d, want 403", path, rec.Code)
		}
	}
}

func TestTheLogNeedsCredentials(t *testing.T) {
	f := newFixture(t)
	if rec := f.do(t, http.MethodGet, "/api/v1/audit", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
}

// The aggregate case for row-level security. An audit log that leaked across
// tenants would disclose one customer's staff and their actions to another.
func TestOneTenantCannotReadAnothersAuditLog(t *testing.T) {
	f := newFixture(t)
	id := f.seedAuditTrail(t)

	// Filtered to tenant A's exact policy rather than reading the head of the
	// log. Every test in this package shares one database, so an unfiltered
	// first page may simply not reach these rows -- and a test that passes
	// because the evidence was off the end of the page is not a test. Found by
	// mutating InTenant to InSystem and watching this one keep passing.
	q := url.Values{"target_type": {"policy"}, "target_id": {id}}
	if got := auditActions(t, f.auditLog(t, q.Encode(), "token-b")); len(got) != 0 {
		t.Fatalf("tenant B can see %v on tenant A's policy %s", got, id)
	}
}

// "No detail" had two representations in the same column.
//
// A nil map marshals to `null`, not `{}`, and fourteen call sites pass nil.
// canonicalJSON treats an empty detail as `{}` and so does the column default,
// so the intended shape was always an object -- but what got stored for those
// calls was the JSON literal null. Invisible while nothing could read the log;
// the moment it could, a client had to handle a field that is sometimes an
// object and sometimes not.
func TestAnEntryWithNoDetailStoresAnObjectRatherThanNull(t *testing.T) {
	f := newFixture(t)
	id, _ := f.policy(t, "Block Aadhaar", true)
	// policy.delete is one of the calls that passes nil.
	if rec := f.do(t, http.MethodDelete, "/api/v1/policies/"+id, "token-a"); rec.Code != http.StatusOK {
		t.Fatalf("delete policy: %d %s", rec.Code, rec.Body)
	}

	entries := f.auditLog(t, "action=policy.delete", "token-a")["entries"].([]any)
	if len(entries) == 0 {
		t.Fatal("no policy.delete entry")
	}
	e := entries[0].(map[string]any)

	raw, present := e["detail"]
	if !present {
		return // Omitted entirely is also an object-or-nothing answer.
	}
	if _, ok := raw.(map[string]any); !ok {
		t.Fatalf("detail is %#v, want an object: a client cannot be asked to "+
			"handle a field that is sometimes JSON null and sometimes a map", raw)
	}
}

// An enrolment token is minted by a person, and the log must say which person.
//
// Found by building the page that reads the log: this entry showed up
// attributed to "system". The token row has carried CreatedBy since 0003 --
// the audit entry carried neither an id nor an email, so the product recorded
// that a token was created and not by whom. An enrolment token is the
// credential that lets a new machine join the fleet, and "who issued the token
// this unknown laptop used" is exactly what the log exists to answer.
//
// The enrolment actions that genuinely have no actor -- an agent enrolling
// itself -- are deliberately left without one. Inventing a name there would put
// somebody against an act they did not perform.
func TestMintingAnEnrolmentTokenRecordsWhoDidIt(t *testing.T) {
	f := newFixture(t)

	rec := f.postJSON(t, "/api/v1/enrollment-tokens", "token-a", map[string]any{
		"label": "branch rollout", "max_uses": 5, "expires_in_days": 7,
	})
	if rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
		t.Fatalf("create enrollment token: %d %s", rec.Code, rec.Body)
	}

	entries := f.auditLog(t, "action=enrollment_token.create", "token-a")["entries"].([]any)
	if len(entries) == 0 {
		t.Fatal("minting a token wrote no audit entry")
	}
	if actor := entries[0].(map[string]any)["actor"]; actor != "admin@alpha.example" {
		t.Fatalf("actor = %v, want the administrator who minted it. An entry with no "+
			"actor reads as the system having done it, and this is the credential "+
			"that lets a new machine join the fleet", actor)
	}
}
