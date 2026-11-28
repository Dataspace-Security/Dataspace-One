package api_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/compliance"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// gaps-p8, GB9: compliance control owners and outside evidence.

// p8ManualControl picks a control the product cannot check (no probes) and
// records an automated one in p8AutoRef, from the catalogue.
func p8ManualControl(t *testing.T, _ *fixture) (string, string) {
	t.Helper()
	var manual [2]string
	for _, fw := range compliance.Frameworks() {
		for _, c := range fw.Controls {
			if len(c.Probes) == 0 && manual[0] == "" {
				manual = [2]string{fw.ID, c.Ref}
			}
			if len(c.Probes) > 0 && p8AutoRef[0] == "" {
				p8AutoRef = [2]string{fw.ID, c.Ref}
			}
		}
	}
	if manual[0] == "" || p8AutoRef[0] == "" {
		t.Fatalf("catalogue has no manual or no automated control")
	}
	return manual[0], manual[1]
}

var p8AutoRef [2]string

func (f *fixture) uploadEvidence(t *testing.T, token, framework, ref, filename string, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	q := url.Values{"framework": {framework}, "ref": {ref}, "filename": {filename}}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/compliance/evidence?"+q.Encode(), bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/octet-stream")
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)
	return rec
}

func p8MinimalPDF() []byte {
	return []byte("%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\ntrailer << /Root 1 0 R >>\n%%EOF\n")
}

func TestComplianceControlOwnerRoleGatesAndIsolation(t *testing.T) {
	f := newFixture(t)
	fw, ref := p8ManualControl(t, f)
	ctx := context.Background()

	users, err := f.env.DB.ListUsers(ctx, f.tenantA.ID)
	if err != nil {
		t.Fatal(err)
	}
	var auditorID, adminB string
	for _, u := range users {
		if u.Email == "auditor@alpha.example" {
			auditorID = u.ID.String()
		}
	}
	usersB, _ := f.env.DB.ListUsers(ctx, f.tenantB.ID)
	adminB = usersB[0].ID.String()

	set := func(token, owner string) *httptest.ResponseRecorder {
		var o any
		if owner != "" {
			o = owner
		}
		return f.send(t, http.MethodPut, "/api/v1/compliance/control-owner", token,
			map[string]any{"framework_id": fw, "ref": ref, "owner_id": o})
	}

	if rec := set("token-a-auditor", auditorID); rec.Code != http.StatusForbidden {
		t.Errorf("auditor assigning an owner: %d, want 403", rec.Code)
	}
	if rec := set("token-a-analyst", auditorID); rec.Code != http.StatusForbidden {
		t.Errorf("analyst assigning an owner: %d, want 403", rec.Code)
	}
	// Someone from another workspace cannot be made an owner here.
	if rec := set("token-a", adminB); rec.Code != http.StatusBadRequest {
		t.Errorf("owner from another tenant: %d, want 400", rec.Code)
	}
	if rec := f.send(t, http.MethodPut, "/api/v1/compliance/control-owner", "token-a",
		map[string]any{"framework_id": fw, "ref": "no-such-ref", "owner_id": auditorID}); rec.Code != http.StatusBadRequest {
		t.Errorf("unknown control: %d, want 400", rec.Code)
	}
	rec := set("token-a", auditorID)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin assigning an owner: %d %s", rec.Code, rec.Body)
	}

	// The auditor reads it; the analyst cannot; tenant B sees nothing.
	rec = f.do(t, http.MethodGet, "/api/v1/compliance/extras", "token-a-auditor")
	if rec.Code != http.StatusOK {
		t.Fatalf("auditor extras: %d", rec.Code)
	}
	owners := decode(t, rec.Body)["owners"].([]any)
	if len(owners) != 1 || owners[0].(map[string]any)["owner_email"] != "auditor@alpha.example" {
		t.Errorf("owners = %v", owners)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/compliance/extras", "token-a-analyst"); rec.Code != http.StatusForbidden {
		t.Errorf("analyst extras: %d, want 403", rec.Code)
	}
	rec = f.do(t, http.MethodGet, "/api/v1/compliance/extras", "token-b")
	if got := decode(t, rec.Body)["owners"].([]any); len(got) != 0 {
		t.Errorf("tenant B sees tenant A's owners: %v", got)
	}

	// Audited, with before/after.
	entries := f.auditActions(t, f.tenantA.ID, "compliance.owner_set")
	if len(entries) != 1 || !strings.Contains(string(entries[0].After), "auditor@alpha.example") {
		t.Errorf("owner_set audit = %+v", entries)
	}

	// Clearing it.
	if rec := set("token-a", ""); rec.Code != http.StatusOK {
		t.Fatalf("clear owner: %d", rec.Code)
	}
	rec = f.do(t, http.MethodGet, "/api/v1/compliance/extras", "token-a")
	if got := decode(t, rec.Body)["owners"].([]any); len(got) != 0 {
		t.Errorf("owner not cleared: %v", got)
	}
}

func TestComplianceOutsideEvidenceUploadLimitsAndIsolation(t *testing.T) {
	f := newFixture(t)
	fw, ref := p8ManualControl(t, f)

	if rec := f.uploadEvidence(t, "token-a-auditor", fw, ref, "policy.pdf", p8MinimalPDF()); rec.Code != http.StatusForbidden {
		t.Errorf("auditor upload: %d, want 403", rec.Code)
	}
	// Type allow-list: extension and content.
	if rec := f.uploadEvidence(t, "token-a", fw, ref, "tool.exe", []byte("MZ\x90\x00")); rec.Code != http.StatusUnsupportedMediaType {
		t.Errorf(".exe upload: %d, want 415", rec.Code)
	}
	if rec := f.uploadEvidence(t, "token-a", fw, ref, "fake.pdf", []byte("MZ\x90\x00 not a pdf")); rec.Code != http.StatusUnsupportedMediaType {
		t.Errorf("mismatched content: %d, want 415", rec.Code)
	}
	// Size cap.
	big := append(p8MinimalPDF(), bytes.Repeat([]byte("A"), 10<<20)...)
	if rec := f.uploadEvidence(t, "token-a", fw, ref, "big.pdf", big); rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("oversize upload: %d, want 413", rec.Code)
	}
	// Only for controls the product cannot check.
	if rec := f.uploadEvidence(t, "token-a", p8AutoRef[0], p8AutoRef[1], "x.pdf", p8MinimalPDF()); rec.Code != http.StatusBadRequest {
		t.Errorf("upload to an automated control: %d, want 400", rec.Code)
	}

	rec := f.uploadEvidence(t, "token-a", fw, ref, "../Board policy.pdf", p8MinimalPDF())
	if rec.Code != http.StatusCreated {
		t.Fatalf("upload: %d %s", rec.Code, rec.Body)
	}
	doc := decode(t, rec.Body)
	id := doc["id"].(string)
	if doc["filename"] != "Board policy.pdf" || doc["content_type"] != "application/pdf" || doc["sha256"] == "" {
		t.Errorf("stored document = %v", doc)
	}

	// Tenant B can neither list nor fetch nor delete it.
	rec = f.do(t, http.MethodGet, "/api/v1/compliance/extras", "token-b")
	if got := decode(t, rec.Body)["evidence"].([]any); len(got) != 0 {
		t.Errorf("tenant B lists tenant A's evidence: %v", got)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/compliance/evidence/"+id, "token-b"); rec.Code != http.StatusNotFound {
		t.Errorf("tenant B download: %d, want 404", rec.Code)
	}
	if rec := f.do(t, http.MethodDelete, "/api/v1/compliance/evidence/"+id, "token-b"); rec.Code != http.StatusNotFound {
		t.Errorf("tenant B delete: %d, want 404", rec.Code)
	}

	// The auditor downloads it, and the download is audited.
	rec = f.do(t, http.MethodGet, "/api/v1/compliance/evidence/"+id, "token-a-auditor")
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), p8MinimalPDF()) {
		t.Fatalf("download: %d", rec.Code)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" ||
		!strings.HasPrefix(rec.Header().Get("Content-Disposition"), "attachment") {
		t.Errorf("download headers = %v", rec.Header())
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/compliance/evidence/"+id, "token-a-analyst"); rec.Code != http.StatusForbidden {
		t.Errorf("analyst download: %d, want 403", rec.Code)
	}

	// A legal hold freezes deletion.
	conn := f.env.AdminConn(t)
	if _, err := conn.Exec(context.Background(),
		`insert into legal_holds (tenant_id, reason) values ($1, 'regulator')`, f.tenantA.ID); err != nil {
		t.Fatal(err)
	}
	if rec := f.do(t, http.MethodDelete, "/api/v1/compliance/evidence/"+id, "token-a"); rec.Code != http.StatusConflict {
		t.Errorf("delete under a legal hold: %d, want 409", rec.Code)
	}
	if _, err := conn.Exec(context.Background(), `delete from legal_holds where tenant_id = $1`, f.tenantA.ID); err != nil {
		t.Fatal(err)
	}
	if rec := f.do(t, http.MethodDelete, "/api/v1/compliance/evidence/"+id, "token-a-auditor"); rec.Code != http.StatusForbidden {
		t.Errorf("auditor delete: %d, want 403", rec.Code)
	}
	if rec := f.do(t, http.MethodDelete, "/api/v1/compliance/evidence/"+id, "token-a"); rec.Code != http.StatusNoContent {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body)
	}

	for _, action := range []string{"compliance.evidence_upload", "compliance.evidence_download", "compliance.evidence_delete"} {
		if got := f.auditActions(t, f.tenantA.ID, action); len(got) != 1 {
			t.Errorf("%s audited %d times, want 1", action, len(got))
		}
	}
	if got := f.auditActions(t, f.tenantB.ID, "compliance.evidence_download"); len(got) != 0 {
		t.Errorf("tenant B's audit log has A's download")
	}
	var _ store.ControlEvidence
}
