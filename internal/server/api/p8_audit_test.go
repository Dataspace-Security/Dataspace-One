package api_test

import (
	"encoding/csv"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/dataspace-security/dssone/internal/server/store"
)

// gaps-p8, GC2: enrichment on new entries, stats, export and the recorded
// chain check, with the auditor gate and tenant isolation.

func TestNewAuditEntriesCarryRoleAddressClientAndResult(t *testing.T) {
	f := newFixture(t)
	f.seedAuditTrail(t)

	body := f.auditLog(t, "action=policy.disable", "token-a")
	entries := body["entries"].([]any)
	if len(entries) == 0 {
		t.Fatal("no policy.disable entry")
	}
	e := entries[0].(map[string]any)
	if e["actor_role"] != "admin" {
		t.Errorf("actor_role = %v, want admin", e["actor_role"])
	}
	if ip, _ := e["ip"].(string); ip == "" {
		t.Errorf("no ip on a new entry: %v", e)
	}
	if e["result"] != "success" || e["sensitive"] != true {
		t.Errorf("result/sensitive = %v/%v, want success/true", e["result"], e["sensitive"])
	}
	if v, _ := e["hash_version"].(float64); v != 2 {
		t.Errorf("hash_version = %v, want 2", e["hash_version"])
	}
	if p, _ := e["prev_hash"].(string); len(p) != 64 {
		t.Errorf("prev_hash = %q, want 64 hex characters", p)
	}

	// The chain still verifies, and the check is recorded.
	rec := f.do(t, http.MethodPost, "/api/v1/audit/verify", "token-a-auditor")
	if rec.Code != http.StatusOK {
		t.Fatalf("verify: %d %s", rec.Code, rec.Body)
	}
	v := decode(t, rec.Body)
	if v["verified"] != true {
		t.Fatalf("chain does not verify: %v", v)
	}
	st := decode(t, f.do(t, http.MethodGet, "/api/v1/audit/stats", "token-a").Body)
	last, _ := st["last_verification"].(map[string]any)
	if last == nil || last["verified_by"] != "auditor@alpha.example" {
		t.Errorf("stats do not show the recorded check: %v", st)
	}
	if n, _ := st["entries"].(float64); n < 3 {
		t.Errorf("entries = %v, want at least 3", st["entries"])
	}
	if n, _ := st["actors"].(float64); n != 1 {
		t.Errorf("actors = %v, want 1 (admin@alpha)", st["actors"])
	}
	if n, _ := st["sensitive"].(float64); n < 3 {
		t.Errorf("sensitive = %v, want at least 3 policy changes", st["sensitive"])
	}
}

func TestAuditStatsAndExportAreForAdminsAndAuditorsOnly(t *testing.T) {
	f := newFixture(t)
	f.seedAuditTrail(t)
	for _, path := range []string{"/api/v1/audit/stats", "/api/v1/audit/export.csv"} {
		if rec := f.do(t, http.MethodGet, path, "token-a-analyst"); rec.Code != http.StatusForbidden {
			t.Errorf("analyst GET %s: %d, want 403", path, rec.Code)
		}
		if rec := f.do(t, http.MethodGet, path, "token-a-auditor"); rec.Code != http.StatusOK {
			t.Errorf("auditor GET %s: %d, want 200", path, rec.Code)
		}
	}
	if rec := f.do(t, http.MethodPost, "/api/v1/audit/verify", "token-a-analyst"); rec.Code != http.StatusForbidden {
		t.Errorf("analyst verify: %d, want 403", rec.Code)
	}
}

func TestAuditExportCarriesHashesIsFilteredIsolatedAndAudited(t *testing.T) {
	f := newFixture(t)
	f.seedAuditTrail(t)

	rec := f.do(t, http.MethodGet, "/api/v1/audit/export.csv?action=policy.enable&action=policy.disable", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("export: %d %s", rec.Code, rec.Body)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/csv") {
		t.Errorf("content type %q", ct)
	}
	rows, err := csv.NewReader(rec.Body).ReadAll()
	if err != nil {
		t.Fatalf("parse csv: %v", err)
	}
	head := strings.Join(rows[0], ",")
	for _, col := range []string{"seq", "prev_hash", "row_hash", "actor_role", "ip", "result", "before", "after"} {
		if !strings.Contains(head, col) {
			t.Errorf("header lacks %s: %s", col, head)
		}
	}
	if len(rows) != 3 {
		t.Fatalf("got %d data rows, want 2 (one enable, one disable): %v", len(rows)-1, rows)
	}
	for _, r := range rows[1:] {
		if r[4] != "policy.enable" && r[4] != "policy.disable" {
			t.Errorf("unfiltered row %v", r)
		}
	}

	// The export is itself on the record.
	got := auditActions(t, f.auditLog(t, "action=audit.export", "token-a"))
	if len(got) != 1 {
		t.Errorf("audit.export entries = %v, want one", got)
	}

	// Beta exports only beta's log: nothing of alpha's policies.
	rec = f.do(t, http.MethodGet, "/api/v1/audit/export.csv?action=policy.enable", "token-b")
	rows, _ = csv.NewReader(rec.Body).ReadAll()
	if len(rows) != 1 {
		t.Errorf("beta's export holds %d of alpha's rows", len(rows)-1)
	}
	st := decode(t, f.do(t, http.MethodGet, "/api/v1/audit/stats", "token-b").Body)
	if n, _ := st["sensitive"].(float64); n != 0 {
		t.Errorf("beta's stats count alpha's changes: %v", st)
	}
}

func TestAuditListTakesSeveralActionsAndReadsOldestFirst(t *testing.T) {
	f := newFixture(t)
	f.seedAuditTrail(t)

	got := auditActions(t, f.auditLog(t, "action=policy.enable&action=policy.disable", "token-a"))
	if len(got) != 2 {
		t.Errorf("two actions gave %v", got)
	}
	asc := f.auditLog(t, "order=asc&limit=1", "token-a")
	entries := asc["entries"].([]any)
	if s := entries[0].(map[string]any)["seq"].(float64); s != 1 {
		t.Errorf("oldest first starts at seq %v", s)
	}
	if asc["next_after"] == nil {
		t.Errorf("a full ascending page has no next_after cursor: %v", asc)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/audit?result=maybe", "token-a"); rec.Code != http.StatusBadRequest {
		t.Errorf("bad result filter: %d", rec.Code)
	}
}

func TestAuditExportIsNamedByTheViewersDate(t *testing.T) {
	f := newFixture(t)
	// Govern/Admin live test D4 (L5): the file is named by the viewer's own
	// date when the console sends ?tz=, as the Events export is; a browser
	// saves it under this name, not the link's.
	for _, tz := range []string{"Pacific/Kiritimati", "Pacific/Pago_Pago"} {
		loc, _ := time.LoadLocation(tz)
		r := f.do(t, http.MethodGet, "/api/v1/audit/export.csv?tz="+tz, "token-a")
		want := `attachment; filename="audit-log-` + time.Now().In(loc).Format("2006-01-02") + `.csv"`
		if cd := r.Header().Get("Content-Disposition"); cd != want {
			t.Errorf("tz %s: Content-Disposition = %q, want %q", tz, cd, want)
		}
	}
}

// AUD-1: the search finds what the Audit log shows -- the names in the
// detail and before/after state, the target's own name (a device's
// hostname, a person), the reason -- and the actions whose console
// sentence the console says matches (q_actions), not only the raw codes.
func TestAuditSearchFindsWhatTheLogShows(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	devices, err := f.env.DB.ListDevices(ctx, f.tenantA.ID)
	if err != nil || len(devices) == 0 {
		t.Fatalf("list devices: %v (%d)", err, len(devices))
	}
	dev := devices[0]
	add := func(e store.AuditEntry) {
		t.Helper()
		e.TenantID = f.tenantA.ID
		if _, err := f.env.DB.AppendAudit(ctx, e); err != nil {
			t.Fatalf("append audit: %v", err)
		}
	}
	add(store.AuditEntry{Action: "compliance.evidence_upload", TargetType: "compliance_control",
		TargetID: "rbi-csf/Annex II.2", Detail: json.RawMessage(`{"ref":"Annex II.2"}`),
		After: json.RawMessage(`{"name":"QA test board policy ✓ Ω.txt"}`)})
	add(store.AuditEntry{Action: "mfa.totp_remove", TargetType: "user",
		TargetID: uuid.NewString(), Detail: json.RawMessage(`{}`)})
	add(store.AuditEntry{Action: "device.query", TargetType: "device",
		TargetID: dev.ID.String(), Detail: json.RawMessage(`{}`)})
	add(store.AuditEntry{Action: "enforcement.disable", TargetType: "tenant",
		TargetID: f.tenantA.ID.String(), Detail: json.RawMessage(`{"reason":"Excel add-in crashes"}`)})

	search := func(qs string) []string {
		t.Helper()
		return auditActions(t, f.auditLog(t, qs, "token-a"))
	}
	if got := search("q=" + url.QueryEscape("qa TEST board")); len(got) != 1 || got[0] != "compliance.evidence_upload" {
		t.Errorf("a file name in the after state: got %v", got)
	}
	if got := search("q=" + url.QueryEscape(strings.ToLower(dev.Hostname))); len(got) != 1 || got[0] != "device.query" {
		t.Errorf("the device's hostname (%s): got %v", dev.Hostname, got)
	}
	if got := search("q=" + url.QueryEscape("add-in crashes")); len(got) != 1 || got[0] != "enforcement.disable" {
		t.Errorf("the reason: got %v", got)
	}
	// "Removed MFA" is the console's sentence, not in the row: the console
	// sends the actions it words that way.
	if got := search("q=" + url.QueryEscape("Removed MFA")); len(got) != 0 {
		t.Errorf("without q_actions the sentence is not in the row, got %v", got)
	}
	if got := search("q=" + url.QueryEscape("Removed MFA") + "&q_actions=mfa.totp_remove"); len(got) != 1 || got[0] != "mfa.totp_remove" {
		t.Errorf("q_actions: got %v", got)
	}
	// q_actions alone is not a filter.
	if got := search("q_actions=mfa.totp_remove"); len(got) < 4 {
		t.Errorf("q_actions without q narrowed the log to %v", got)
	}
	// The export honours the same search.
	rec := f.do(t, http.MethodGet, "/api/v1/audit/export.csv?q="+url.QueryEscape("QA test"), "token-a")
	rows, _ := csv.NewReader(rec.Body).ReadAll()
	if len(rows) != 2 {
		t.Errorf("export of q=QA test has %d rows, want 1", len(rows)-1)
	}
	// Beta finds none of alpha's.
	if got := auditActions(t, f.auditLog(t, "q="+url.QueryEscape("QA test"), "token-b")); len(got) != 0 {
		t.Errorf("beta's search found alpha's rows: %v", got)
	}
}

// AUD-2, AUD-3, AUD-4: a page names its targets, the Actor filter offers
// every actor in the log, a first page can carry the filter's total, and
// the export can follow the view's newest-first order.
func TestAuditPageNamesActorsTotalAndExportOrder(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	devA, err := f.env.DB.ListDevices(ctx, f.tenantA.ID)
	if err != nil || len(devA) == 0 {
		t.Fatalf("list devices A: %v", err)
	}
	devB, err := f.env.DB.ListDevices(ctx, f.tenantB.ID)
	if err != nil || len(devB) == 0 {
		t.Fatalf("list devices B: %v", err)
	}
	add := func(tenant store.Tenant, e store.AuditEntry) {
		t.Helper()
		e.TenantID = tenant.ID
		if _, err := f.env.DB.AppendAudit(ctx, e); err != nil {
			t.Fatalf("append audit: %v", err)
		}
	}
	add(f.tenantA, store.AuditEntry{Action: "device.query", ActorEmail: "zed.reviewer@alpha.example",
		TargetType: "device", TargetID: devA[0].ID.String(),
		Detail: json.RawMessage(`{"other":"` + devB[0].ID.String() + `"}`)})
	for i := 0; i < 3; i++ {
		add(f.tenantA, store.AuditEntry{Action: "qa.count_me", ActorEmail: "admin@alpha.example",
			Detail: json.RawMessage(`{}`)})
	}
	add(f.tenantB, store.AuditEntry{Action: "qa.count_me", ActorEmail: "someone@beta.example",
		Detail: json.RawMessage(`{}`)})

	// Names: tenant A's device resolves; tenant B's id in the detail does not.
	body := f.auditLog(t, "action=device.query", "token-a")
	names, _ := body["names"].(map[string]any)
	if names[devA[0].ID.String()] != devA[0].Hostname {
		t.Errorf("names = %v, want the device's hostname %q", names, devA[0].Hostname)
	}
	if _, leaked := names[devB[0].ID.String()]; leaked {
		t.Error("another tenant's device was named")
	}

	// Total: only with count=1, and only for the filter.
	if _, has := f.auditLog(t, "action=qa.count_me", "token-a")["total"]; has {
		t.Error("total sent without count=1")
	}
	body = f.auditLog(t, "action=qa.count_me&count=1&limit=1", "token-a")
	if body["total"] != float64(3) || body["total_capped"] != false {
		t.Errorf("total = %v (capped %v), want 3 for tenant A only", body["total"], body["total_capped"])
	}

	// Actors: everyone in A's log, nobody from B.
	rec := f.do(t, http.MethodGet, "/api/v1/audit/actors", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("actors: %d %s", rec.Code, rec.Body)
	}
	var got struct{ Actors []string }
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(got.Actors, ",")
	if !strings.Contains(joined, "zed.reviewer@alpha.example") || strings.Contains(joined, "beta.example") {
		t.Errorf("actors = %v", got.Actors)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/audit/actors", "token-a-analyst"); rec.Code != http.StatusForbidden {
		t.Errorf("an analyst read the actors: %d", rec.Code)
	}

	// Export order: oldest first by default, newest first with order=desc.
	seqs := func(order string) []string {
		t.Helper()
		rec := f.do(t, http.MethodGet, "/api/v1/audit/export.csv?action=qa.count_me"+order, "token-a")
		if rec.Code != http.StatusOK {
			t.Fatalf("export: %d %s", rec.Code, rec.Body)
		}
		rows, err := csv.NewReader(rec.Body).ReadAll()
		if err != nil {
			t.Fatal(err)
		}
		out := []string{}
		for _, r := range rows[1:] {
			out = append(out, r[0])
		}
		return out
	}
	asc, desc := seqs(""), seqs("&order=desc")
	if len(asc) != 3 || len(desc) != 3 || asc[0] != desc[2] || asc[2] != desc[0] {
		t.Errorf("export order: default %v, order=desc %v", asc, desc)
	}
}
