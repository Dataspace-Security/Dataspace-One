package connectors

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

var (
	testKeyOnce sync.Once
	testKey     *rsa.PrivateKey
)

func rsaKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	testKeyOnce.Do(func() {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		testKey = k
	})
	return testKey
}

func serviceAccountJSON(t *testing.T) []byte {
	der, err := x509.MarshalPKCS8PrivateKey(rsaKey(t))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(map[string]string{
		"type": "service_account", "client_email": "dss@proj.iam.gserviceaccount.com",
		"private_key_id": "k1", "private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
	})
	return b
}

// jwtClaims reads a JWT's claims without checking it (the fake trusts it).
func jwtClaims(t *testing.T, tok string) map[string]any {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var c map[string]any
	_ = json.Unmarshal(raw, &c)
	return c
}

// fakeDrive: a domain of two users. asha owns payroll.csv (shared with
// anyone with the link and an outside address) and a Google Doc; ravi owns
// nothing. The changes feed then reports payroll.csv removed and a file
// someone else owns (which asha's feed must ignore).
type fakeDrive struct {
	t       *testing.T
	srv     *httptest.Server
	mu      sync.Mutex
	deleted []string
	labels  []string
}

func newFakeDrive(t *testing.T) *fakeDrive {
	f := &fakeDrive{t: t}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeDrive) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if r.URL.Path == "/token" {
		_ = r.ParseForm()
		c := jwtClaims(f.t, r.Form.Get("assertion"))
		scope, _ := c["scope"].(string)
		fmt.Fprintf(w, `{"access_token":"tok|%s|%s","token_type":"Bearer","expires_in":3600}`, c["sub"], scope)
		return
	}
	auth := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	parts := strings.Split(auth, "|")
	if len(parts) != 3 {
		f.t.Errorf("%s: bad token %q", r.URL.Path, auth)
		return
	}
	subject, scope := parts[1], parts[2]
	write := r.Method != http.MethodGet
	if write && scope != googleScopeWrite {
		f.t.Errorf("%s %s with scope %s", r.Method, r.URL.Path, scope)
	}
	switch {
	case r.URL.Path == "/admin/directory/v1/users":
		if subject != "admin@alpha.example" || scope != googleScopeUsers {
			f.t.Errorf("users listed as %s with %s", subject, scope)
		}
		fmt.Fprint(w, `{"users":[{"primaryEmail":"asha@alpha.example"},{"primaryEmail":"old@alpha.example","suspended":true},{"primaryEmail":"ravi@alpha.example"}]}`)
	case r.URL.Path == "/drive/v3/changes/startPageToken":
		fmt.Fprint(w, `{"startPageToken":"s-`+subject+`"}`)
	case r.URL.Path == "/drive/v3/files":
		q := r.URL.Query().Get("q")
		if !strings.Contains(q, "'"+subject+"' in owners") {
			f.t.Errorf("listing for %s without the owner filter: %s", subject, q)
		}
		if subject != "asha@alpha.example" {
			fmt.Fprint(w, `{"files":[]}`)
			return
		}
		if r.URL.Query().Get("pageToken") == "" {
			fmt.Fprint(w, `{"files":[{"id":"f1","name":"payroll.csv","mimeType":"text/csv","size":"300","md5Checksum":"m1","modifiedTime":"2021-05-01T00:00:00Z","owners":[{"emailAddress":"asha@alpha.example"}],"webViewLink":"https://drive.example/f1"}],"nextPageToken":"pg2"}`)
			return
		}
		fmt.Fprint(w, `{"files":[{"id":"doc1","name":"Plan","mimeType":"application/vnd.google-apps.document","modifiedTime":"2026-01-01T00:00:00Z","owners":[{"emailAddress":"asha@alpha.example"}]}]}`)
	case r.URL.Path == "/drive/v3/changes":
		if r.URL.Query().Get("pageToken") != "s-asha@alpha.example" {
			fmt.Fprintf(w, `{"changes":[],"newStartPageToken":"%s"}`, r.URL.Query().Get("pageToken"))
			return
		}
		fmt.Fprint(w, `{"changes":[{"fileId":"f1","removed":true},{"fileId":"x9","file":{"id":"x9","name":"theirs.csv","mimeType":"text/csv","size":"5","owners":[{"emailAddress":"ravi@alpha.example"}]}}],"newStartPageToken":"s2"}`)
	case r.URL.Path == "/drive/v3/files/f1" && r.URL.Query().Get("alt") == "media":
		if subject != "asha@alpha.example" {
			f.t.Errorf("download as %s", subject)
		}
		fmt.Fprint(w, sensitiveSample)
	case r.URL.Path == "/drive/v3/files/doc1/export":
		if r.URL.Query().Get("mimeType") != "text/plain" {
			f.t.Errorf("export as %s", r.URL.Query().Get("mimeType"))
		}
		fmt.Fprint(w, "the plan")
	case r.URL.Path == "/drive/v3/files/f1/permissions" && !write:
		fmt.Fprint(w, `{"permissions":[
			{"id":"o","type":"user","role":"owner","emailAddress":"asha@alpha.example"},
			{"id":"anyoneWithLink","type":"anyone","role":"reader"},
			{"id":"p2","type":"user","role":"writer","emailAddress":"auditor@outside.example"},
			{"id":"p3","type":"domain","role":"reader","domain":"alpha.example"}]}`)
	case strings.HasPrefix(r.URL.Path, "/drive/v3/files/f1/permissions/") && r.Method == http.MethodDelete:
		f.deleted = append(f.deleted, strings.TrimPrefix(r.URL.Path, "/drive/v3/files/f1/permissions/"))
		w.WriteHeader(http.StatusNoContent)
	case r.URL.Path == "/drive/v3/files/f1/modifyLabels":
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.labels = append(f.labels, fmt.Sprint(body["labelModifications"]))
		fmt.Fprint(w, `{}`)
	default:
		f.t.Logf("unexpected %s %s", r.Method, r.URL)
		http.NotFound(w, r)
	}
}

func TestGoogleListingChangesSharesAndRemediation(t *testing.T) {
	f := newFakeDrive(t)
	cfg := Config{AdminEmail: "admin@alpha.example"}
	if err := cfg.Validate(KindGoogle); err != nil {
		t.Fatal(err)
	}
	env := testEnv(map[string]string{"oauth2": f.srv.URL, "drive": f.srv.URL, "admin": f.srv.URL}, nil)
	p, err := New(KindGoogle, cfg, serviceAccountJSON(t), env)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(KindGoogle, cfg, []byte(`{"type":"user"}`), env); err == nil {
		t.Fatal("a non-service-account key was accepted")
	}
	ctx := context.Background()
	if err := p.Test(ctx); err != nil {
		t.Fatalf("test: %v", err)
	}

	items, cur, prog := collect(t, p, nil)
	if !prog.Full || len(items) != 2 {
		t.Fatalf("items %+v prog %+v", items, prog)
	}
	payroll, doc := items[0], items[1]
	if payroll.Ref != "asha@alpha.example|f1" || payroll.Owner != "asha@alpha.example" || payroll.Version != "m1" ||
		payroll.Path != "My Drive asha@alpha.example/payroll.csv" {
		t.Fatalf("payroll %+v", payroll)
	}
	if !doc.SizeUnknown || doc.mime != "application/vnd.google-apps.document" {
		t.Fatalf("doc %+v", doc)
	}
	if cur["user:asha@alpha.example"] != "c:s-asha@alpha.example" || cur["user:ravi@alpha.example"] != "c:s-ravi@alpha.example" {
		t.Fatalf("cursor %v", cur)
	}
	if _, ok := cur["user:old@alpha.example"]; ok {
		t.Fatal("a suspended user was read")
	}

	data, _, err := p.Download(ctx, payroll, 1<<20)
	if err != nil || !strings.Contains(string(data), "4556") {
		t.Fatalf("download %q %v", data, err)
	}
	if data, _, err := p.Download(ctx, doc, 1<<20); err != nil || string(data) != "the plan" {
		t.Fatalf("export %q %v", data, err)
	}

	shares, err := p.Shares(ctx, payroll.Ref, payroll.Owner)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, s := range shares {
		got[s.ID] = s.Scope
	}
	if len(shares) != 3 || got["anyoneWithLink"] != ExposurePublic || got["p2"] != ExposureExternal || got["p3"] != ExposureInternal {
		t.Fatalf("shares %+v", shares)
	}

	// Changes: the removal is reported; ravi's file in asha's feed is not.
	items, cur, prog = collect(t, p, cur)
	if prog.Full || len(items) != 1 || !items[0].Deleted || items[0].Ref != "asha@alpha.example|f1" {
		t.Fatalf("changes %+v", items)
	}
	if cur["user:asha@alpha.example"] != "c:s2" {
		t.Fatalf("cursor after changes %v", cur)
	}

	rem := p.(Remediator)
	if err := rem.RemoveShares(ctx, payroll.Ref, []Share{{ID: "anyoneWithLink"}}); err != nil {
		t.Fatal(err)
	}
	if err := rem.ApplyLabel(ctx, payroll.Ref, "label-restricted"); err != nil {
		t.Fatal(err)
	}
	if len(f.deleted) != 1 || f.deleted[0] != "anyoneWithLink" || len(f.labels) != 1 || !strings.Contains(f.labels[0], "label-restricted") {
		t.Fatalf("deleted %v labels %v", f.deleted, f.labels)
	}
}

func TestGoogleFirstListingResumesFromItsPage(t *testing.T) {
	f := newFakeDrive(t)
	cfg := Config{AdminEmail: "admin@alpha.example", Users: []string{"asha@alpha.example"}}
	_ = cfg.Validate(KindGoogle)
	p, _ := New(KindGoogle, cfg, serviceAccountJSON(t), testEnv(map[string]string{"oauth2": f.srv.URL, "drive": f.srv.URL, "admin": f.srv.URL}, nil))
	cur, _, err := p.Sync(context.Background(), nil, func(it Item) error {
		if strings.HasSuffix(it.Ref, "doc1") {
			return ErrBudget
		}
		return nil
	})
	if err == nil || cur["user:asha@alpha.example"] != "l:s-asha@alpha.example|pg2" {
		t.Fatalf("cursor %v err %v", cur, err)
	}
	items, cur, _ := collect(t, p, cur)
	if len(items) != 1 || !strings.HasSuffix(items[0].Ref, "doc1") || cur["user:asha@alpha.example"] != "c:s-asha@alpha.example" {
		t.Fatalf("resumed %+v %v", items, cur)
	}
}
