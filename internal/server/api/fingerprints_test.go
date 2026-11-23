package api_test

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	fingerprintsvc "github.com/dataspace-security/dssone/internal/server/fingerprint"
)

// mergerMemo is a synthetic reference document, long enough to produce a
// real number of shingles.
const mergerMemo = `This confidential internal memorandum describes the proposed merger terms
between Acme Corporation and Globex Industries scheduled for the third
quarter of next year. The board of directors has approved a preliminary
valuation of four hundred million dollars subject to due diligence review by
outside counsel and the audit committee before any public announcement is
made to shareholders or regulatory authorities in either jurisdiction.`

// uploadFingerprint posts a document to the fingerprint endpoint.
func (f *fixture) uploadFingerprint(t *testing.T, token, name, body string) *httptest.ResponseRecorder {
	t.Helper()
	target := "/api/v1/fingerprints?name=" + url.QueryEscape(name)
	req := httptest.NewRequest(http.MethodPost, target, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)
	return rec
}

// --- The privacy property, end to end ---------------------------------------

// TestTheUploadedDocumentNeverReachesTheDatabase mirrors
// TestTheUploadedDataNeverReachesTheDatabase: a reference document handed to
// this feature to detect its own leak is frequently as sensitive as the leak
// itself, so this reads the raw table bytes back and looks for the document's
// own words.
func TestTheUploadedDocumentNeverReachesTheDatabase(t *testing.T) {
	f := newFixture(t)

	rec := f.uploadFingerprint(t, "token-a", "merger-memo", mergerMemo)
	if rec.Code != http.StatusCreated {
		t.Fatalf("upload = %d, body %s", rec.Code, rec.Body)
	}

	conn := f.env.AdminConn(t)
	var bits []byte
	if err := conn.QueryRow(context.Background(), `
		select bits from fingerprints where tenant_id = $1 and name = 'merger-memo'`,
		f.tenantA.ID).Scan(&bits); err != nil {
		t.Fatalf("read the stored fingerprint: %v", err)
	}

	for _, word := range []string{"confidential", "merger", "Globex", "million", "counsel"} {
		if strings.Contains(strings.ToLower(string(bits)), strings.ToLower(word)) {
			t.Fatalf("the word %q is present in the stored index bits", word)
		}
	}
}

// TestTheFingerprintResponseCarriesCountsNotContent mirrors the dataset
// test of the analogous name.
func TestTheFingerprintResponseCarriesCountsNotContent(t *testing.T) {
	f := newFixture(t)

	rec := f.uploadFingerprint(t, "token-a", "merger-memo", mergerMemo)
	if rec.Code != http.StatusCreated {
		t.Fatalf("upload = %d", rec.Code)
	}

	body := rec.Body.String()
	for _, word := range []string{"confidential", "Globex", "jurisdiction"} {
		if strings.Contains(body, word) {
			t.Fatalf("the response echoed %q", word)
		}
	}

	var summary fingerprintsvc.Summary
	if err := json.Unmarshal(rec.Body.Bytes(), &summary); err != nil {
		t.Fatal(err)
	}
	if summary.Shingles == 0 {
		t.Errorf("summary = %+v, want at least one shingle indexed", summary)
	}
}

// TestTheFingerprintAuditEntryCarriesCountsNotContent mirrors
// TestTheAuditEntryCarriesCountsNotContent.
func TestTheFingerprintAuditEntryCarriesCountsNotContent(t *testing.T) {
	f := newFixture(t)

	if rec := f.uploadFingerprint(t, "token-a", "merger-memo", mergerMemo); rec.Code != http.StatusCreated {
		t.Fatalf("upload = %d", rec.Code)
	}

	conn := f.env.AdminConn(t)
	var detail string
	if err := conn.QueryRow(context.Background(), `
		select detail from audit_log where tenant_id = $1 and action = 'fingerprint.upload'`,
		f.tenantA.ID).Scan(&detail); err != nil {
		t.Fatalf("read the audit entry: %v", err)
	}
	for _, word := range []string{"confidential", "Globex", "jurisdiction"} {
		if strings.Contains(strings.ToLower(detail), strings.ToLower(word)) {
			t.Fatalf("the audit entry contains %q", word)
		}
	}
	if !strings.Contains(detail, "shingles") {
		t.Errorf("audit detail %q does not record the shingle count", detail)
	}
}

// --- Access -------------------------------------------------------------------

func TestUploadingAFingerprintRequiresAdmin(t *testing.T) {
	f := newFixture(t)

	if rec := f.uploadFingerprint(t, "", "merger-memo", mergerMemo); rec.Code != http.StatusUnauthorized {
		t.Errorf("anonymous upload = %d, want 401", rec.Code)
	}
	if rec := f.uploadFingerprint(t, "token-a-analyst", "merger-memo", mergerMemo); rec.Code != http.StatusForbidden {
		t.Errorf("analyst upload = %d, want 403", rec.Code)
	}
}

func TestFingerprintsDoNotCrossTenants(t *testing.T) {
	f := newFixture(t)

	if rec := f.uploadFingerprint(t, "token-a", "merger-memo", mergerMemo); rec.Code != http.StatusCreated {
		t.Fatalf("upload = %d", rec.Code)
	}

	rec := f.do(t, http.MethodGet, "/api/v1/fingerprints", "token-b")
	if rec.Code != http.StatusOK {
		t.Fatalf("tenant B list = %d", rec.Code)
	}
	var body struct {
		Fingerprints []json.RawMessage `json:"fingerprints"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Fingerprints) != 0 {
		t.Errorf("tenant B sees %d of tenant A's fingerprints", len(body.Fingerprints))
	}
}

// --- Upload handling ------------------------------------------------------------

func TestBadFingerprintNamesAreRejected(t *testing.T) {
	f := newFixture(t)

	for _, name := range []string{"", "A", "has space", "../escape", strings.Repeat("x", 80)} {
		if rec := f.uploadFingerprint(t, "token-a", name, mergerMemo); rec.Code != http.StatusBadRequest {
			t.Errorf("name %q = %d, want 400", name, rec.Code)
		}
	}
}

func TestAnEmptyFingerprintUploadIsRejected(t *testing.T) {
	f := newFixture(t)

	if rec := f.uploadFingerprint(t, "token-a", "merger-memo", ""); rec.Code != http.StatusBadRequest {
		t.Errorf("empty upload = %d, want 400", rec.Code)
	}
}

func TestATooShortFingerprintUploadIsRejected(t *testing.T) {
	f := newFixture(t)

	if rec := f.uploadFingerprint(t, "token-a", "too-short", "only three words"); rec.Code != http.StatusBadRequest {
		t.Errorf("too-short upload = %d, want 400", rec.Code)
	}
}

// --- List and delete --------------------------------------------------------------

func TestListedFingerprintsCarryNoFilterBytes(t *testing.T) {
	f := newFixture(t)

	if rec := f.uploadFingerprint(t, "token-a", "merger-memo", mergerMemo); rec.Code != http.StatusCreated {
		t.Fatalf("upload = %d", rec.Code)
	}

	rec := f.do(t, http.MethodGet, "/api/v1/fingerprints", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("list = %d", rec.Code)
	}
	var body struct {
		Fingerprints []map[string]any `json:"fingerprints"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Fingerprints) != 1 {
		t.Fatalf("got %d fingerprints, want 1", len(body.Fingerprints))
	}
	if body.Fingerprints[0]["name"] != "merger-memo" {
		t.Errorf("name = %v, want merger-memo", body.Fingerprints[0]["name"])
	}
	if _, ok := body.Fingerprints[0]["shingles"]; !ok {
		t.Error("shingles count missing from list response")
	}
}

func TestDeletingAFingerprintRequiresAdmin(t *testing.T) {
	f := newFixture(t)

	if rec := f.uploadFingerprint(t, "token-a", "merger-memo", mergerMemo); rec.Code != http.StatusCreated {
		t.Fatalf("upload = %d", rec.Code)
	}

	if rec := f.do(t, http.MethodDelete, "/api/v1/fingerprints/merger-memo", "token-a-analyst"); rec.Code != http.StatusForbidden {
		t.Errorf("analyst delete = %d, want 403", rec.Code)
	}
}

func TestDeletingAFingerprintRemovesIt(t *testing.T) {
	f := newFixture(t)

	if rec := f.uploadFingerprint(t, "token-a", "merger-memo", mergerMemo); rec.Code != http.StatusCreated {
		t.Fatalf("upload = %d", rec.Code)
	}

	if rec := f.do(t, http.MethodDelete, "/api/v1/fingerprints/merger-memo", "token-a"); rec.Code != http.StatusOK {
		t.Fatalf("delete = %d, body %s", rec.Code, rec.Body)
	}

	rec := f.do(t, http.MethodGet, "/api/v1/fingerprints", "token-a")
	var body struct {
		Fingerprints []json.RawMessage `json:"fingerprints"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Fingerprints) != 0 {
		t.Errorf("fingerprint still listed after delete: %d remain", len(body.Fingerprints))
	}
}

func TestDeletingAnUnknownFingerprintIs404(t *testing.T) {
	f := newFixture(t)

	if rec := f.do(t, http.MethodDelete, "/api/v1/fingerprints/nope", "token-a"); rec.Code != http.StatusNotFound {
		t.Errorf("delete unknown = %d, want 404", rec.Code)
	}
}

// docx builds a minimal Word document holding text.
func docx(t *testing.T, text string) string {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	ct, err := zw.Create("[Content_Types].xml")
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprint(ct, `<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>`)
	w, err := zw.Create("word/document.xml")
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>%s</w:t></w:r></w:p></w:body></w:document>`, text)
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

// A Word document is fingerprinted on its words, as the agent reads them --
// the same shingles as the same text pasted plain -- not on its zipped XML.
func TestAWordDocumentIsFingerprintedOnItsText(t *testing.T) {
	f := newFixture(t)

	plain := f.uploadFingerprint(t, "token-a", "memo-plain", mergerMemo)
	word := f.uploadFingerprint(t, "token-a", "memo-docx", docx(t, mergerMemo))
	if plain.Code != http.StatusCreated || word.Code != http.StatusCreated {
		t.Fatalf("uploads = %d, %d: %s %s", plain.Code, word.Code, plain.Body, word.Body)
	}
	var p, d fingerprintsvc.Summary
	_ = json.Unmarshal(plain.Body.Bytes(), &p)
	_ = json.Unmarshal(word.Body.Bytes(), &d)
	if d.Kind != "docx" || p.Kind != "" {
		t.Errorf("kinds = %q (docx) and %q (plain), want docx and empty", d.Kind, p.Kind)
	}
	if d.Shingles != p.Shingles || d.Shingles == 0 {
		t.Errorf("shingles: docx %d, plain %d -- want the same text to give the same count", d.Shingles, p.Shingles)
	}
}

func TestAPasswordProtectedDocumentIsRefused(t *testing.T) {
	f := newFixture(t)
	ole := string([]byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}) + strings.Repeat("\x00", 64) +
		"E\x00n\x00c\x00r\x00y\x00p\x00t\x00e\x00d\x00P\x00a\x00c\x00k\x00a\x00g\x00e\x00"
	rec := f.uploadFingerprint(t, "token-a", "locked", ole)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "password") {
		t.Errorf("encrypted upload = %d %s, want 400 naming the password", rec.Code, rec.Body)
	}
}
