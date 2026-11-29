package api_test

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/dataspace-security/dssone/internal/server/compliance"
	"github.com/dataspace-security/dssone/internal/server/reportpack"
	"github.com/dataspace-security/dssone/internal/server/storetest"
)

// gaps-p8, GC3: CSV/ZIP packs, preview, contents, link delivery, retention.

type p8Mailer struct {
	mu   sync.Mutex
	sent []sentMail
}

func (m *p8Mailer) Send(_ context.Context, to, subject, body string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent = append(m.sent, sentMail{To: to, Subject: subject, Body: body})
	return nil
}

func p8PackFixture(t *testing.T, now func() time.Time, mail *p8Mailer) (*fixture, *reportpack.Service) {
	t.Helper()
	var svc *reportpack.Service
	f := newFixtureWithOptions(t, func(o *api.Options) {
		o.ConsoleURL = "https://dlp.example.in"
		eval := compliance.New(compliance.NewRegistry(), nil)
		o.Compliance = eval
		opt := reportpack.Options{Now: now, ConsoleURL: "https://dlp.example.in"}
		if mail != nil {
			opt.Mail = mail
		}
		svc = reportpack.New(storetest.Start(t).DB, eval, opt)
		o.ReportPacks = svc
	})
	return f, svc
}

func TestReportPackCSVZipCarriesTheEvidenceAndAManifest(t *testing.T) {
	f, _ := p8PackFixture(t, nil, nil)
	from, to := lastWeek()

	rec := f.postJSON(t, "/api/v1/report-packs", "token-a-auditor",
		map[string]any{"framework_ids": []string{"dpdp"}, "from": from, "to": to, "format": "xml"})
	if rec.Code != http.StatusBadRequest {
		t.Errorf("unknown format: %d, want 400", rec.Code)
	}
	rec = f.postJSON(t, "/api/v1/report-packs", "token-a-auditor",
		map[string]any{"framework_ids": []string{"dpdp"}, "from": from, "to": to, "format": "csv_zip"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("generate csv: %d %s", rec.Code, rec.Body)
	}
	var created struct {
		Packs []map[string]any `json:"packs"`
	}
	_ = json.NewDecoder(rec.Body).Decode(&created)
	pack := created.Packs[0]
	if pack["format"] != "csv_zip" {
		t.Fatalf("pack format = %v", pack["format"])
	}
	id := pack["id"].(string)

	rec = f.do(t, http.MethodGet, "/api/v1/report-packs/"+id+"/file", "token-a-auditor")
	if rec.Code != http.StatusOK {
		t.Fatalf("download: %d", rec.Code)
	}
	if rec.Header().Get("Content-Type") != "application/zip" ||
		!strings.Contains(rec.Header().Get("Content-Disposition"), ".zip") {
		t.Errorf("headers = %v", rec.Header())
	}
	raw := rec.Body.Bytes()
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != pack["sha256"] {
		t.Errorf("the stored SHA-256 is not the file's")
	}
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{}
	for _, zf := range zr.File {
		rc, _ := zf.Open()
		b, _ := io.ReadAll(rc)
		rc.Close()
		files[zf.Name] = b
	}
	for _, name := range compliance.PackZipFiles {
		if _, ok := files[name]; !ok {
			t.Errorf("zip has no %s", name)
		}
	}
	var manifest struct {
		FrameworkID string `json:"framework_id"`
		Files       []struct {
			Name   string `json:"name"`
			SHA256 string `json:"sha256"`
		} `json:"files"`
	}
	if err := json.Unmarshal(files["manifest.json"], &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.FrameworkID != "dpdp" || len(manifest.Files) != len(compliance.PackZipFiles)-1 {
		t.Errorf("manifest = %+v", manifest)
	}
	for _, mf := range manifest.Files {
		s := sha256.Sum256(files[mf.Name])
		if hex.EncodeToString(s[:]) != mf.SHA256 {
			t.Errorf("manifest hash for %s does not match", mf.Name)
		}
	}
	if !strings.HasPrefix(string(files["controls.csv"]), "ref,title,requirement") {
		t.Errorf("controls.csv header = %q", strings.SplitN(string(files["controls.csv"]), "\n", 2)[0])
	}

	// History says the format, and the download was audited with it.
	rec = f.do(t, http.MethodGet, "/api/v1/report-packs", "token-a-auditor")
	var listed struct {
		Packs []map[string]any `json:"packs"`
	}
	_ = json.NewDecoder(rec.Body).Decode(&listed)
	if listed.Packs[0]["format"] != "csv_zip" {
		t.Errorf("history format = %v", listed.Packs[0]["format"])
	}
	if got := f.auditActions(t, f.tenantA.ID, "report_pack.download"); len(got) != 1 ||
		!strings.Contains(string(got[0].Detail), "csv_zip") {
		t.Errorf("download audit = %+v", got)
	}
	// Tenant B cannot fetch it.
	if rec := f.do(t, http.MethodGet, "/api/v1/report-packs/"+id+"/file", "token-b"); rec.Code != http.StatusNotFound {
		t.Errorf("tenant B download: %d, want 404", rec.Code)
	}
}

func TestReportPackPreviewAndContents(t *testing.T) {
	f, _ := p8PackFixture(t, nil, nil)

	rec := f.do(t, http.MethodGet, "/api/v1/report-packs/preview?framework=dpdp", "token-a-analyst")
	if rec.Code != http.StatusForbidden {
		t.Errorf("analyst preview: %d, want 403", rec.Code)
	}
	rec = f.do(t, http.MethodGet, "/api/v1/report-packs/preview?framework=nope", "token-a-auditor")
	if rec.Code != http.StatusBadRequest {
		t.Errorf("unknown framework preview: %d, want 400", rec.Code)
	}
	rec = f.do(t, http.MethodGet, "/api/v1/report-packs/preview?framework=dpdp", "token-a-auditor")
	if rec.Code != http.StatusOK {
		t.Fatalf("preview: %d %s", rec.Code, rec.Body)
	}
	pv := decode(t, rec.Body)
	pages := pv["pages"].([]any)
	if len(pages) != 3 || len(pv["contents"].([]any)) == 0 {
		t.Errorf("preview = %v", pv)
	}
	// Preview stores and audits nothing.
	if got := f.auditActions(t, f.tenantA.ID, "report_pack.generate"); len(got) != 0 {
		t.Errorf("preview generated a pack")
	}

	rec = f.do(t, http.MethodGet, "/api/v1/report-packs/frameworks", "token-a-auditor")
	body := decode(t, rec.Body)
	withContents := 0
	for _, fw := range body["frameworks"].([]any) {
		if c, ok := fw.(map[string]any)["contents"].([]any); ok && len(c) > 0 {
			withContents++
		}
	}
	if withContents == 0 {
		t.Errorf("no framework carries contents[]: %v", body["frameworks"])
	}
	if body["formats"] == nil || body["deliveries"] == nil {
		t.Errorf("frameworks response lacks formats/deliveries: %v", body)
	}
}

func TestReportPackSettingsRoleGatesAndAudit(t *testing.T) {
	f, _ := p8PackFixture(t, nil, nil)

	rec := f.do(t, http.MethodGet, "/api/v1/report-packs/settings", "token-a-auditor")
	if rec.Code != http.StatusOK {
		t.Fatalf("auditor settings: %d", rec.Code)
	}
	if got := decode(t, rec.Body); got["keep_days"] != float64(1095) || got["link_days"] != float64(7) {
		t.Errorf("defaults = %v", got)
	}
	if rec := f.send(t, http.MethodPut, "/api/v1/report-packs/settings", "token-a-auditor",
		map[string]any{"keep_days": 365, "link_days": 7}); rec.Code != http.StatusForbidden {
		t.Errorf("auditor PUT: %d, want 403", rec.Code)
	}
	if rec := f.send(t, http.MethodPut, "/api/v1/report-packs/settings", "token-a",
		map[string]any{"keep_days": 12, "link_days": 7}); rec.Code != http.StatusBadRequest {
		t.Errorf("bad keep_days: %d, want 400", rec.Code)
	}
	if rec := f.send(t, http.MethodPut, "/api/v1/report-packs/settings", "token-a",
		map[string]any{"keep_days": 365, "link_days": 3}); rec.Code != http.StatusOK {
		t.Fatalf("admin PUT: %d %s", rec.Code, rec.Body)
	}
	rec = f.do(t, http.MethodGet, "/api/v1/report-packs/settings", "token-b")
	if got := decode(t, rec.Body); got["keep_days"] != float64(1095) {
		t.Errorf("tenant B sees tenant A's settings: %v", got)
	}
	entries := f.auditActions(t, f.tenantA.ID, "report_pack.settings")
	if len(entries) != 1 || !strings.Contains(string(entries[0].Before), "1095") ||
		!strings.Contains(string(entries[0].After), "365") {
		t.Errorf("settings audit = %+v", entries)
	}
}

var p8LinkRE = regexp.MustCompile(`https://dlp\.example\.in/public/report-packs/([A-Za-z0-9_-]+)`)

func TestReportPackLinkDeliveryExpiresAndIsAudited(t *testing.T) {
	mail := &p8Mailer{}
	later := func() time.Time { return time.Now().AddDate(0, 0, 100) }
	f, svc := p8PackFixture(t, later, mail)

	rec := f.postJSON(t, "/api/v1/report-schedules", "token-a", map[string]any{
		"name": "Monthly DPDP link", "framework_ids": []string{"dpdp"}, "cadence": "monthly",
		"delivery": "link", "format": "csv_zip", "recipients": []string{"auditor@firm.example"},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create link schedule: %d %s", rec.Code, rec.Body)
	}
	if rec := f.postJSON(t, "/api/v1/report-schedules", "token-a", map[string]any{
		"name": "No one", "framework_ids": []string{"dpdp"}, "cadence": "monthly", "delivery": "link",
	}); rec.Code != http.StatusBadRequest {
		t.Errorf("link schedule without recipients: %d, want 400", rec.Code)
	}

	if err := svc.RunDue(context.Background()); err != nil {
		t.Fatalf("run due: %v", err)
	}
	mail.mu.Lock()
	sent := append([]sentMail(nil), mail.sent...)
	mail.mu.Unlock()
	if len(sent) != 1 || sent[0].To != "auditor@firm.example" {
		t.Fatalf("mail sent = %+v", sent)
	}
	m := p8LinkRE.FindStringSubmatch(sent[0].Body)
	if m == nil {
		t.Fatalf("no link in the email: %q", sent[0].Body)
	}
	if strings.Contains(sent[0].Body, "attached") {
		t.Errorf("a link email claims an attachment")
	}

	// The link works without signing in, serves the ZIP, and is audited in
	// the sending workspace.
	rec = f.do(t, http.MethodGet, "/public/report-packs/"+m[1], "")
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/zip" {
		t.Fatalf("redeem: %d %v", rec.Code, rec.Header())
	}
	if got := f.auditActions(t, f.tenantA.ID, "report_pack.link_download"); len(got) != 1 ||
		!strings.Contains(string(got[0].Detail), "auditor@firm.example") {
		t.Errorf("link download audit = %+v", got)
	}
	if got := f.auditActions(t, f.tenantA.ID, "report_pack.link_issue"); len(got) != 1 {
		t.Errorf("link issue audited %d times, want 1", len(got))
	}
	if rec := f.do(t, http.MethodGet, "/public/report-packs/"+strings.Repeat("x", 43), ""); rec.Code != http.StatusNotFound {
		t.Errorf("unknown token: %d, want 404", rec.Code)
	}

	rec = f.do(t, http.MethodGet, "/api/v1/report-packs/links", "token-a-auditor")
	links := decode(t, rec.Body)["links"].([]any)
	if len(links) != 1 || links[0].(map[string]any)["downloads"] != float64(1) {
		t.Errorf("links = %v", links)
	}
	rec = f.do(t, http.MethodGet, "/api/v1/report-packs/links", "token-b")
	if got := decode(t, rec.Body)["links"].([]any); len(got) != 0 {
		t.Errorf("tenant B sees tenant A's links: %v", got)
	}

	// An expired link is refused.
	conn := f.env.AdminConn(t)
	if _, err := conn.Exec(context.Background(),
		`update report_pack_links set created_at = now() - interval '9 days', expires_at = now() - interval '1 day'`); err != nil {
		t.Fatal(err)
	}
	if rec := f.do(t, http.MethodGet, "/public/report-packs/"+m[1], ""); rec.Code != http.StatusGone {
		t.Errorf("expired link: %d, want 410", rec.Code)
	}
}

func TestReportPackRetentionKeepsFilesUnderALegalHold(t *testing.T) {
	f, _ := p8PackFixture(t, nil, nil)
	from, to := lastWeek()
	for _, tok := range []string{"token-a", "token-b"} {
		if rec := f.postJSON(t, "/api/v1/report-packs", tok,
			map[string]any{"framework_ids": []string{"dpdp"}, "from": from, "to": to}); rec.Code != http.StatusCreated {
			t.Fatalf("generate: %d", rec.Code)
		}
	}
	ctx := context.Background()
	conn := f.env.AdminConn(t)
	if _, err := conn.Exec(ctx, `update report_packs set generated_at = now() - interval '400 days'
		where tenant_id = any($1)`, []any{f.tenantA.ID, f.tenantB.ID}); err != nil {
		t.Fatal(err)
	}
	// A keeps 365 days but is under a hold; B keeps the default three years.
	if rec := f.send(t, http.MethodPut, "/api/v1/report-packs/settings", "token-a",
		map[string]any{"keep_days": 365, "link_days": 7}); rec.Code != http.StatusOK {
		t.Fatal(rec.Code)
	}
	if _, err := conn.Exec(ctx, `insert into legal_holds (tenant_id, reason) values ($1, 'court')`, f.tenantA.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.env.DB.PurgeExpiredReportPacks(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	count := func(tok string) int {
		rec := f.do(t, http.MethodGet, "/api/v1/report-packs", tok)
		return len(decode(t, rec.Body)["packs"].([]any))
	}
	if count("token-a") != 1 || count("token-b") != 1 {
		t.Fatalf("a hold or the default keep period did not keep the files")
	}
	if _, err := conn.Exec(ctx, `delete from legal_holds where tenant_id = $1`, f.tenantA.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.env.DB.PurgeExpiredReportPacks(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	if count("token-a") != 0 {
		t.Errorf("A's 400-day-old pack outlived its 365-day keep period")
	}
	if count("token-b") != 1 {
		t.Errorf("B's pack was deleted inside the default three years")
	}
}

// An emailed link must reach the API, not the console's page shell, when the
// console shares the origin.
func TestReportPackLinksReachTheAPIBesideTheConsole(t *testing.T) {
	console, err := api.ConsoleHandler(consoleDir(t))
	if err != nil {
		t.Fatal(err)
	}
	apiHit := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) })
	rec := httptest.NewRecorder()
	api.WithConsole(apiHit, console).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/public/report-packs/abc", nil))
	if rec.Code != http.StatusTeapot {
		t.Errorf("a report-pack link went to the console (%d), not the API", rec.Code)
	}
}

// gaps security L4: a link sent to the wrong person can be revoked, at once,
// by an owner or admin; the revocation is audited and the link stops working.
func TestReportPackLinksCanBeRevoked(t *testing.T) {
	mail := &p8Mailer{}
	later := func() time.Time { return time.Now().AddDate(0, 0, 100) }
	f, svc := p8PackFixture(t, later, mail)
	if rec := f.postJSON(t, "/api/v1/report-schedules", "token-a", map[string]any{
		"name": "Monthly DPDP link", "framework_ids": []string{"dpdp"}, "cadence": "monthly",
		"delivery": "link", "format": "csv_zip", "recipients": []string{"wrong@elsewhere.example"},
	}); rec.Code != http.StatusCreated {
		t.Fatalf("create link schedule: %d %s", rec.Code, rec.Body)
	}
	if err := svc.RunDue(context.Background()); err != nil {
		t.Fatalf("run due: %v", err)
	}
	mail.mu.Lock()
	sent := append([]sentMail(nil), mail.sent...)
	mail.mu.Unlock()
	m := p8LinkRE.FindStringSubmatch(sent[0].Body)
	if m == nil {
		t.Fatalf("no link in the email: %q", sent[0].Body)
	}
	links := decode(t, f.do(t, http.MethodGet, "/api/v1/report-packs/links", "token-a").Body)["links"].([]any)
	if len(links) != 1 {
		t.Fatalf("links = %v", links)
	}
	id := links[0].(map[string]any)["id"].(string)
	path := "/api/v1/report-packs/links/" + id + "/revoke"

	for _, tc := range []struct {
		token string
		want  int
	}{
		{"token-a-auditor", http.StatusForbidden},
		{"token-b", http.StatusNotFound},
	} {
		if rec := f.postJSON(t, path, tc.token, nil); rec.Code != tc.want {
			t.Errorf("revoke as %s = %d, want %d", tc.token, rec.Code, tc.want)
		}
	}
	if rec := f.do(t, http.MethodGet, "/public/report-packs/"+m[1], ""); rec.Code != http.StatusOK {
		t.Fatalf("before revoking, redeem = %d", rec.Code)
	}

	rec := f.postJSON(t, path, "token-a", nil)
	if rec.Code != http.StatusOK || decode(t, rec.Body)["revoked_at"] == nil {
		t.Fatalf("revoke = %d %s", rec.Code, rec.Body)
	}
	if rec := f.do(t, http.MethodGet, "/public/report-packs/"+m[1], ""); rec.Code != http.StatusGone {
		t.Errorf("revoked link = %d, want 410", rec.Code)
	}
	if rec := f.postJSON(t, path, "token-a", nil); rec.Code != http.StatusConflict {
		t.Errorf("revoke twice = %d, want 409", rec.Code)
	}
	if got := f.auditActions(t, f.tenantA.ID, "report_pack.link_revoke"); len(got) != 1 ||
		!strings.Contains(string(got[0].Detail), "wrong@elsewhere.example") {
		t.Errorf("revoke audit = %+v", got)
	}
	if got := f.auditActions(t, f.tenantA.ID, "report_pack.link_download"); len(got) != 1 {
		t.Errorf("downloads audited = %d, want only the one before revoking", len(got))
	}
	links = decode(t, f.do(t, http.MethodGet, "/api/v1/report-packs/links", "token-a-auditor").Body)["links"].([]any)
	if l := links[0].(map[string]any); l["revoked_at"] == nil || l["downloads"] != float64(1) {
		t.Errorf("listed link after revoking = %v", l)
	}
}

// RP-2: an owner or admin shares an existing pack on demand -- no mail relay,
// no schedule -- with an expiring link that is unguessable, works for that
// pack only, is listed with its expiry, and stops working the moment it is
// revoked. Creating and revoking are audited.
func TestAReportPackCanBeSharedOnDemandAndRevoked(t *testing.T) {
	f, _ := p8PackFixture(t, nil, nil) // no mailer at all
	from, to := lastWeek()
	gen := func(fw string) string {
		rec := f.postJSON(t, "/api/v1/report-packs", "token-a",
			map[string]any{"framework_ids": []string{fw}, "from": from, "to": to, "format": "csv_zip"})
		if rec.Code != http.StatusCreated {
			t.Fatalf("generate %s: %d %s", fw, rec.Code, rec.Body)
		}
		var created struct {
			Packs []map[string]any `json:"packs"`
		}
		_ = json.NewDecoder(rec.Body).Decode(&created)
		return created.Packs[0]["id"].(string)
	}
	dpdp := gen("dpdp")
	share := "/api/v1/report-packs/" + dpdp + "/links"

	// Owners and admins only; another workspace cannot see the pack.
	for _, tc := range []struct {
		token string
		want  int
	}{
		{"token-a-auditor", http.StatusForbidden},
		{"token-a-analyst", http.StatusForbidden},
		{"token-b", http.StatusNotFound},
	} {
		if rec := f.postJSON(t, share, tc.token, map[string]any{"days": 7}); rec.Code != tc.want {
			t.Errorf("share as %s = %d, want %d", tc.token, rec.Code, tc.want)
		}
	}
	for _, bad := range []map[string]any{{"days": 31}, {"days": -1}, {"days": 7, "label": "ab"}} {
		if rec := f.postJSON(t, share, "token-a", bad); rec.Code != http.StatusBadRequest {
			t.Errorf("share %v = %d, want 400", bad, rec.Code)
		}
	}

	rec := f.postJSON(t, share, "token-a", map[string]any{"days": 1, "label": "  Statutory   auditor "})
	if rec.Code != http.StatusCreated {
		t.Fatalf("share: %d %s", rec.Code, rec.Body)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", cc)
	}
	body := decode(t, rec.Body)
	url, _ := body["url"].(string)
	if !strings.HasPrefix(url, "https://dlp.example.in/public/report-packs/") {
		t.Fatalf("url = %q", url)
	}
	token := strings.TrimPrefix(url, "https://dlp.example.in/public/report-packs/")
	if len(token) < 40 {
		t.Errorf("token %q is too short to be unguessable", token)
	}
	link := body["link"].(map[string]any)
	if link["kind"] != "shared" || link["recipient"] != "Statutory auditor" ||
		link["created_by_email"] != "admin@alpha.example" {
		t.Errorf("link = %v", link)
	}
	exp, _ := time.Parse(time.RFC3339Nano, link["expires_at"].(string))
	if d := time.Until(exp); d < 23*time.Hour || d > 25*time.Hour {
		t.Errorf("a one-day link expires in %v", d)
	}

	// It downloads that pack, and only that pack.
	got := f.do(t, http.MethodGet, "/public/report-packs/"+token, "")
	if got.Code != http.StatusOK {
		t.Fatalf("redeem = %d", got.Code)
	}
	file := f.do(t, http.MethodGet, "/api/v1/report-packs/"+dpdp+"/file", "token-a")
	if !bytes.Equal(got.Body.Bytes(), file.Body.Bytes()) {
		t.Error("the shared link served a different file from the pack it was made for")
	}

	// Listed with its expiry and who made it.
	links := decode(t, f.do(t, http.MethodGet, "/api/v1/report-packs/links", "token-a-auditor").Body)["links"].([]any)
	if len(links) != 1 {
		t.Fatalf("links = %v", links)
	}
	l := links[0].(map[string]any)
	if l["pack_id"] != dpdp || l["kind"] != "shared" || l["expires_at"] == nil || l["downloads"] != float64(1) ||
		l["created_by_email"] != "admin@alpha.example" {
		t.Errorf("listed link = %v", l)
	}

	// Revoked: it stops working at once.
	if rec := f.postJSON(t, "/api/v1/report-packs/links/"+l["id"].(string)+"/revoke", "token-a", nil); rec.Code != http.StatusOK {
		t.Fatalf("revoke = %d %s", rec.Code, rec.Body)
	}
	if rec := f.do(t, http.MethodGet, "/public/report-packs/"+token, ""); rec.Code != http.StatusGone {
		t.Errorf("revoked shared link = %d, want 410", rec.Code)
	}
	created := f.auditActions(t, f.tenantA.ID, "report_pack.link_create")
	if len(created) != 1 || !strings.Contains(string(created[0].Detail), "Statutory auditor") ||
		created[0].TargetID != dpdp {
		t.Errorf("create audit = %+v", created)
	}
	if strings.Contains(string(created[0].Detail), token) {
		t.Error("the audit row holds the link's token")
	}
	if got := f.auditActions(t, f.tenantA.ID, "report_pack.link_revoke"); len(got) != 1 {
		t.Errorf("revoke audit = %d rows, want 1", len(got))
	}
}
