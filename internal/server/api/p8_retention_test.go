package api_test

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/dataspace-security/dssone/internal/server/store"
)

// gaps-p8, GC10: retention extras through the API -- role gates, tenant
// isolation, an audit entry for every write, and the scoped legal hold.

func TestRetentionExtrasRoleGatesAndIsolation(t *testing.T) {
	f := adaptiveFixture(t)
	ctx := t.Context()
	if err := f.env.DB.RecordRetentionRun(ctx, f.tenantA.ID, store.RetentionRun{RanAt: time.Now().Add(-time.Hour), Events: 7}); err != nil {
		t.Fatal(err)
	}

	// Extras: every console role reads them; the sweep's next run is the
	// last pass plus the interval.
	for _, tok := range []string{"token-a-owner", "token-a", "token-a-auditor", "token-a-analyst"} {
		rec := f.do(t, http.MethodGet, "/api/v1/retention/extras", tok)
		if rec.Code != http.StatusOK {
			t.Fatalf("extras as %s: %d %s", tok, rec.Code, rec.Body)
		}
	}
	body := decode(t, f.do(t, http.MethodGet, "/api/v1/retention/extras", "token-a").Body)
	sweep := body["sweep"].(map[string]any)
	if sweep["interval_hours"] != float64(6) || sweep["next_run_at"] == nil || sweep["last_run_at"] == nil {
		t.Errorf("sweep = %v, want a 6-hour interval with last and next run", sweep)
	}
	if rec := body["recordings"].(map[string]any); rec["available"] != false {
		t.Errorf("recordings = %v: nothing records a session, so available must be false", rec)
	}
	if other := decode(t, f.do(t, http.MethodGet, "/api/v1/retention/extras", "token-b").Body); other["sweep"].(map[string]any)["last_run_at"] != nil {
		t.Error("tenant B sees tenant A's sweep runs")
	}

	// Deletion log: owner, admin, auditor; not an analyst; never another tenant.
	for tok, want := range map[string]int{"token-a-owner": 200, "token-a": 200, "token-a-auditor": 200, "token-a-analyst": 403} {
		if rec := f.do(t, http.MethodGet, "/api/v1/retention/deletion-log", tok); rec.Code != want {
			t.Errorf("deletion log as %s: %d, want %d", tok, rec.Code, want)
		}
	}
	runs := decode(t, f.do(t, http.MethodGet, "/api/v1/retention/deletion-log", "token-a").Body)["runs"].([]any)
	if len(runs) != 1 || runs[0].(map[string]any)["events"] != float64(7) {
		t.Errorf("deletion log = %v", runs)
	}
	if runs := decode(t, f.do(t, http.MethodGet, "/api/v1/retention/deletion-log", "token-b").Body)["runs"].([]any); len(runs) != 0 {
		t.Errorf("tenant B sees %d of tenant A's runs", len(runs))
	}

	// Request log and ZIP: admin only.
	for tok, want := range map[string]int{"token-a": 200, "token-a-auditor": 403, "token-a-analyst": 403} {
		if rec := f.do(t, http.MethodGet, "/api/v1/dsar/requests", tok); rec.Code != want {
			t.Errorf("dsar requests as %s: %d, want %d", tok, rec.Code, want)
		}
		if rec := f.postJSON(t, "/api/v1/dsar/export.zip", tok, map[string]any{"identifier": "x@alpha.example"}); want == 403 && rec.Code != 403 {
			t.Errorf("dsar zip as %s: %d, want 403", tok, rec.Code)
		}
	}
}

func TestDSARZipCarriesTheExportAndIsLoggedAndAudited(t *testing.T) {
	f := newFixture(t)
	identifier := "zip-" + uuid.NewString() + "@alpha.example"
	seedSubjectEvent(t, f, f.tenantA, identifier)

	rec := f.postJSON(t, "/api/v1/dsar/export.zip", "token-a", map[string]any{"identifier": identifier})
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/zip" {
		t.Fatalf("zip: %d %s", rec.Code, rec.Header().Get("Content-Type"))
	}
	zr, err := zip.NewReader(bytes.NewReader(rec.Body.Bytes()), int64(rec.Body.Len()))
	if err != nil {
		t.Fatalf("not a zip: %v", err)
	}
	names := map[string][]byte{}
	for _, zf := range zr.File {
		r, _ := zf.Open()
		b, _ := io.ReadAll(r)
		r.Close()
		names[zf.Name] = b
	}
	for _, want := range []string{"subject-export.json", "summary.txt", "manifest.json"} {
		if _, ok := names[want]; !ok {
			t.Errorf("zip lacks %s: %v", want, names)
		}
	}
	var export struct {
		Identifier string            `json:"identifier"`
		Events     []json.RawMessage `json:"events"`
	}
	if err := json.Unmarshal(names["subject-export.json"], &export); err != nil || export.Identifier != identifier || len(export.Events) != 1 {
		t.Errorf("export in the zip = %+v (%v)", export, err)
	}
	var manifest struct {
		Files []struct {
			Name   string `json:"name"`
			SHA256 string `json:"sha256"`
		} `json:"files"`
	}
	if err := json.Unmarshal(names["manifest.json"], &manifest); err != nil || len(manifest.Files) != 2 {
		t.Errorf("manifest = %s", names["manifest.json"])
	}
	if f.countAudit(t, "dsar.export_zip") != 1 {
		t.Error("the ZIP export was not audited")
	}

	f.postJSON(t, "/api/v1/dsar/export", "token-a", map[string]any{"identifier": identifier})
	list := decode(t, f.do(t, http.MethodGet, "/api/v1/dsar/requests", "token-a").Body)
	if list["total"] != float64(2) {
		t.Fatalf("request log total = %v, want 2: %v", list["total"], list)
	}
	kinds := map[string]bool{}
	for _, r := range list["requests"].([]any) {
		m := r.(map[string]any)
		kinds[m["kind"].(string)] = true
		if m["subject"] != identifier {
			t.Errorf("request names %v, want %s", m["subject"], identifier)
		}
	}
	if !kinds["export"] || !kinds["export_zip"] {
		t.Errorf("request kinds = %v", kinds)
	}
	if other := decode(t, f.do(t, http.MethodGet, "/api/v1/dsar/requests", "token-b").Body); other["total"] != float64(0) {
		t.Errorf("tenant B sees %v of tenant A's requests", other["total"])
	}

	// A completed erasure takes the name off the log.
	if rec := f.postJSON(t, "/api/v1/dsar/erase", "token-a", map[string]any{"identifier": identifier}); rec.Code != 200 {
		t.Fatalf("erase: %d %s", rec.Code, rec.Body)
	}
	if strings.Contains(f.do(t, http.MethodGet, "/api/v1/dsar/requests", "token-a").Body.String(), identifier) {
		t.Error("the request log still names the erased person")
	}
}

func TestAScopedLegalHoldThroughTheAPI(t *testing.T) {
	f := adaptiveFixture(t)
	ctx := t.Context()
	held := "held-" + uuid.NewString() + "@alpha.example"
	free := "free-" + uuid.NewString() + "@alpha.example"
	seedSubjectEvent(t, f, f.tenantA, held)
	seedSubjectEvent(t, f, f.tenantA, free)
	devB, err := f.env.DB.ListDevices(ctx, f.tenantB.ID)
	if err != nil {
		t.Fatal(err)
	}

	bad := []map[string]any{
		{"reason": "r", "scope": "scoped"},
		{"reason": "r", "scope": "scoped", "people": []string{"not-an-email"}},
		{"reason": "r", "scope": "everyone"},
		{"reason": "r", "people": []string{held}},
	}
	if len(devB) > 0 {
		bad = append(bad, map[string]any{"reason": "r", "scope": "scoped", "device_ids": []string{devB[0].ID.String()}})
	}
	for _, b := range bad {
		if rec := f.sendJSON(t, http.MethodPut, "/api/v1/retention/legal-hold", "token-a-owner", b); rec.Code != http.StatusBadRequest {
			t.Errorf("PUT %v: %d, want 400: %s", b, rec.Code, rec.Body)
		}
	}
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/retention/legal-hold", "token-a",
		map[string]any{"reason": "r", "scope": "scoped", "people": []string{held}}); rec.Code != http.StatusForbidden {
		t.Errorf("an admin placed a scoped hold: %d", rec.Code)
	}

	rec := f.sendJSON(t, http.MethodPut, "/api/v1/retention/legal-hold", "token-a-owner",
		map[string]any{"reason": "docket 12", "scope": "scoped", "people": []string{strings.ToUpper(held)}})
	if rec.Code != http.StatusOK {
		t.Fatalf("scoped hold: %d %s", rec.Code, rec.Body)
	}
	hold := decode(t, rec.Body)["legal_hold"].(map[string]any)
	if hold["scope"] != "scoped" || len(hold["people"].([]any)) != 1 || hold["people"].([]any)[0] != held {
		t.Fatalf("hold = %v", hold)
	}

	// The audit entry carries the before and after state.
	var before, after string
	if err := f.env.AdminConn(t).QueryRow(ctx, `
		select coalesce(before_state, ''), coalesce(after_state, '') from audit_log
		where tenant_id = $1 and action = 'retention.legal_hold' order by seq desc limit 1`,
		f.tenantA.ID).Scan(&before, &after); err != nil {
		t.Fatalf("read audit: %v", err)
	}
	if !strings.Contains(before, `"off"`) || !strings.Contains(after, `"scoped"`) {
		t.Errorf("audit before %s after %s", before, after)
	}

	// Erasure: the named person keeps everything; the other is erased.
	heldRec := f.postJSON(t, "/api/v1/dsar/erase", "token-a", map[string]any{"identifier": held})
	if !strings.Contains(heldRec.Body.String(), `"withheld"`) {
		t.Errorf("erasing a held person was not withheld: %s", heldRec.Body)
	}
	freeRec := f.postJSON(t, "/api/v1/dsar/erase", "token-a", map[string]any{"identifier": free})
	if strings.Contains(freeRec.Body.String(), `"withheld"`) {
		t.Errorf("erasing a person the hold does not name was withheld: %s", freeRec.Body)
	}
	list := decode(t, f.do(t, http.MethodGet, "/api/v1/dsar/requests", "token-a").Body)["requests"].([]any)
	outcomes := map[string]bool{}
	for _, r := range list {
		outcomes[r.(map[string]any)["outcome"].(string)] = true
	}
	if !outcomes["withheld"] || !outcomes["erased"] {
		t.Errorf("request log outcomes = %v, want withheld and erased", outcomes)
	}
}

func TestRetentionChangeIsAuditedWithBeforeAndAfter(t *testing.T) {
	f := newFixture(t)
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/retention", "token-a", map[string]any{"event_days": 180, "reason": "test: shorten the window"}); rec.Code != 200 {
		t.Fatalf("put retention: %d %s", rec.Code, rec.Body)
	}
	var before, after string
	if err := f.env.AdminConn(t).QueryRow(t.Context(), `
		select coalesce(before_state, ''), coalesce(after_state, '') from audit_log
		where tenant_id = $1 and action = 'retention.configure' order by seq desc limit 1`,
		f.tenantA.ID).Scan(&before, &after); err != nil {
		t.Fatalf("read audit: %v", err)
	}
	if !strings.Contains(before, `"event_days":400`) || !strings.Contains(after, `"event_days":180`) {
		t.Errorf("retention.configure before %s after %s", before, after)
	}
}

func TestPublishingTheNoticeMakesAVersion(t *testing.T) {
	f := newFixture(t)
	put := func(text string, published bool) {
		t.Helper()
		if rec := f.sendJSON(t, http.MethodPut, "/api/v1/notice", "token-a",
			map[string]any{"published": published, "extra_text": text}); rec.Code != 200 {
			t.Fatalf("put notice: %d %s", rec.Code, rec.Body)
		}
	}
	put("first", true)
	put("first", true)
	put("second", false)
	put("second", true)
	for tok, want := range map[string]int{"token-a": 200, "token-a-auditor": 200, "token-a-analyst": 200} {
		if rec := f.do(t, http.MethodGet, "/api/v1/notice/versions", tok); rec.Code != want {
			t.Errorf("versions as %s: %d", tok, rec.Code)
		}
	}
	versions := decode(t, f.do(t, http.MethodGet, "/api/v1/notice/versions", "token-a").Body)["versions"].([]any)
	if len(versions) != 2 || versions[0].(map[string]any)["version"] != float64(2) {
		t.Fatalf("versions = %v, want v2 then v1", versions)
	}
	if f.countAudit(t, "notice.publish") != 2 {
		t.Errorf("notice.publish audited %d times, want 2", f.countAudit(t, "notice.publish"))
	}
	if other := decode(t, f.do(t, http.MethodGet, "/api/v1/notice/versions", "token-b").Body)["versions"].([]any); len(other) != 0 {
		t.Errorf("tenant B sees %d of tenant A's versions", len(other))
	}
	extras := decode(t, f.do(t, http.MethodGet, "/api/v1/retention/extras", "token-a").Body)
	if n, ok := extras["notice"].(map[string]any); !ok || n["version"] != float64(2) {
		t.Errorf("extras notice = %v, want version 2", extras["notice"])
	}
}
