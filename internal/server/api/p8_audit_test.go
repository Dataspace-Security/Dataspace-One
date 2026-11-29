package api_test

import (
	"encoding/csv"
	"net/http"
	"strings"
	"testing"
	"time"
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
