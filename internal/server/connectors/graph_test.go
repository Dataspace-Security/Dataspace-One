package connectors

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/siem"
)

// testEnv is an Env aimed at a fake provider on loopback (allowed by
// ReachPrivate), with Retry-After sleeps recorded instead of waited.
func testEnv(hosts map[string]string, slept *[]time.Duration) *Env {
	e := Env{Reach: siem.ReachPrivate}.WithHosts(hosts)
	e.sleep = func(_ context.Context, d time.Duration) error {
		if slept != nil {
			*slept = append(*slept, d)
		}
		return nil
	}
	return e
}

func m365Config() Config {
	return Config{DirectoryID: "11111111-2222-3333-4444-555555555555", ClientID: "66666666-7777-8888-9999-000000000000",
		InternalDomains: []string{"alpha.example"}}
}

// fakeGraph is a Graph with one OneDrive (asha) holding report.csv
// (sensitive, publicly linked and shared with an outsider), a SharePoint
// site with one library holding notes.txt, and a delta feed that on the
// second round deletes report.csv.
type fakeGraph struct {
	t       *testing.T
	mu      sync.Mutex
	srv     *httptest.Server
	round   int
	deleted []string
	labels  []string
	throttl int // 429s to send before answering /users
}

func newFakeGraph(t *testing.T) *fakeGraph {
	f := &fakeGraph{t: t}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeGraph) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	u := f.srv.URL
	if strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token") {
		_ = r.ParseForm()
		if r.Form.Get("client_secret") != "app-secret" {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"error":"invalid_client"}`)
			return
		}
		fmt.Fprint(w, `{"access_token":"tok","token_type":"Bearer","expires_in":3600}`)
		return
	}
	if r.Header.Get("Authorization") != "Bearer tok" && !strings.HasPrefix(r.URL.Path, "/download/") {
		f.t.Errorf("%s without the bearer token", r.URL.Path)
	}
	if strings.HasPrefix(r.URL.Path, "/download/") && r.Header.Get("Authorization") != "" {
		f.t.Errorf("the bearer token travelled to the download URL")
	}
	switch {
	case r.URL.Path == "/v1.0/users":
		if f.throttl > 0 {
			f.throttl--
			w.Header().Set("Retry-After", "2")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		fmt.Fprint(w, `{"value":[{"userPrincipalName":"asha@alpha.example","accountEnabled":true},{"userPrincipalName":"gone@alpha.example","accountEnabled":false}]}`)
	case r.URL.Path == "/v1.0/users/asha@alpha.example/drive":
		fmt.Fprint(w, `{"id":"d-asha","name":"OneDrive"}`)
	case r.URL.Path == "/v1.0/sites/getAllSites":
		fmt.Fprint(w, `{"value":[{"id":"site-1","displayName":"Finance"}]}`)
	case r.URL.Path == "/v1.0/sites/site-1/drives":
		fmt.Fprint(w, `{"value":[{"id":"d-fin","name":"Documents","owner":{"group":{"email":"finance@alpha.example"}}}]}`)
	case r.URL.Path == "/v1.0/drives/d-asha/root/delta":
		if r.Header.Get("Prefer") == "" {
			f.t.Errorf("delta without Prefer")
		}
		switch r.URL.Query().Get("token") {
		case "":
			fmt.Fprintf(w, `{"value":[{"id":"root","root":{}},{"id":"fold","name":"Reports","folder":{}}],"@odata.nextLink":"%s/v1.0/drives/d-asha/root/delta?token=p2"}`, u)
		case "p2":
			fmt.Fprintf(w, `{"value":[{"id":"i1","name":"report.csv","size":200,"cTag":"c1","file":{},"webUrl":"https://alpha-my.sharepoint.com/report.csv","parentReference":{"path":"/drive/root:/Reports"},"lastModifiedDateTime":"2020-01-02T03:04:05Z"}],"@odata.deltaLink":"%s/v1.0/drives/d-asha/root/delta?token=d1"}`, u)
		case "d1":
			fmt.Fprintf(w, `{"value":[{"id":"i1","deleted":{"state":"deleted"}}],"@odata.deltaLink":"%s/v1.0/drives/d-asha/root/delta?token=d2"}`, u)
		default:
			fmt.Fprintf(w, `{"value":[],"@odata.deltaLink":"%s/v1.0/drives/d-asha/root/delta?token=d2"}`, u)
		}
	case r.URL.Path == "/v1.0/drives/d-fin/root/delta":
		fmt.Fprintf(w, `{"value":[{"id":"n1","name":"notes.txt","size":40,"cTag":"n","file":{},"parentReference":{"path":"/drive/root:"},"createdBy":{"user":{"email":"ravi@alpha.example"}}}],"@odata.deltaLink":"%s/v1.0/drives/d-fin/root/delta?token=x"}`, u)
	case r.URL.Path == "/v1.0/drives/d-asha/items/i1":
		fmt.Fprintf(w, `{"id":"i1","@microsoft.graph.downloadUrl":"%s/download/i1"}`, u)
	case r.URL.Path == "/v1.0/drives/d-fin/items/n1":
		fmt.Fprintf(w, `{"id":"n1","@microsoft.graph.downloadUrl":"%s/download/n1"}`, u)
	case r.URL.Path == "/download/i1":
		w.Header().Set("Content-Type", "text/csv")
		fmt.Fprint(w, sensitiveSample)
	case r.URL.Path == "/download/n1":
		fmt.Fprint(w, "lunch is at one")
	case r.URL.Path == "/v1.0/drives/d-asha/items/i1/permissions" && r.Method == http.MethodGet:
		fmt.Fprint(w, `{"value":[
			{"id":"p-own","roles":["owner"],"grantedToV2":{"user":{"email":"asha@alpha.example"}}},
			{"id":"p-anon","roles":["read"],"link":{"scope":"anonymous","type":"view"}},
			{"id":"p-org","roles":["read"],"link":{"scope":"organization","type":"view"}},
			{"id":"p-ext","roles":["write"],"grantedToV2":{"siteUser":{"email":"vendor@partner.example","loginName":"i:0#.f|membership|vendor_partner.example#ext#@alpha.onmicrosoft.com"}}},
			{"id":"p-col","roles":["read"],"grantedToV2":{"user":{"email":"ravi@alpha.example"}}}]}`)
	case r.URL.Path == "/v1.0/drives/d-fin/items/n1/permissions":
		fmt.Fprint(w, `{"value":[]}`)
	case strings.HasPrefix(r.URL.Path, "/v1.0/drives/d-asha/items/i1/permissions/") && r.Method == http.MethodDelete:
		f.deleted = append(f.deleted, strings.TrimPrefix(r.URL.Path, "/v1.0/drives/d-asha/items/i1/permissions/"))
		w.WriteHeader(http.StatusNoContent)
	case r.URL.Path == "/v1.0/drives/d-asha/items/i1/assignSensitivityLabel":
		f.labels = append(f.labels, "label")
		w.WriteHeader(http.StatusAccepted)
	case r.URL.Path == "/v1.0/sites/root":
		fmt.Fprint(w, `{"id":"root"}`)
	default:
		f.t.Logf("unexpected %s %s", r.Method, r.URL)
		http.NotFound(w, r)
	}
}

func (f *fakeGraph) provider(t *testing.T, secret string, slept *[]time.Duration) Provider {
	t.Helper()
	cfg := m365Config()
	if err := cfg.Validate(KindM365); err != nil {
		t.Fatal(err)
	}
	p, err := New(KindM365, cfg, []byte(secret), testEnv(map[string]string{"login": f.srv.URL, "graph": f.srv.URL}, slept))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func collect(t *testing.T, p Provider, cur Cursor) ([]Item, Cursor, Progress) {
	t.Helper()
	var items []Item
	next, prog, err := p.Sync(context.Background(), cur, func(it Item) error {
		items = append(items, it)
		return nil
	})
	if err != nil {
		t.Fatalf("sync: %v", err)
	}
	return items, next, prog
}

func TestGraphDeltaSyncSharesAndRemediation(t *testing.T) {
	f := newFakeGraph(t)
	p := f.provider(t, "app-secret", nil)
	ctx := context.Background()
	if err := p.Test(ctx); err != nil {
		t.Fatalf("test: %v", err)
	}

	items, cur, prog := collect(t, p, nil)
	if !prog.Full || !prog.Complete {
		t.Fatalf("first sync progress %+v", prog)
	}
	var report *Item
	files := 0
	for i := range items {
		if !items[i].Folder && !items[i].Deleted {
			files++
		}
		if items[i].Ref == "d-asha/i1" {
			report = &items[i]
		}
	}
	if files != 2 || report == nil {
		t.Fatalf("items %+v", items)
	}
	if report.Path != "OneDrive asha@alpha.example/Reports/report.csv" || report.Owner != "asha@alpha.example" ||
		report.Version != "c1" || report.Modified == nil {
		t.Fatalf("report item %+v", report)
	}
	if !strings.Contains(cur["d-asha"], "token=d1") || !strings.Contains(cur["d-fin"], "token=x") {
		t.Fatalf("cursor %v", cur)
	}

	data, trunc, err := p.Download(ctx, *report, 1<<20)
	if err != nil || trunc || !strings.Contains(string(data), "4556") {
		t.Fatalf("download %q %v %v", data, trunc, err)
	}
	if _, trunc, _ := p.Download(ctx, *report, 10); !trunc {
		t.Fatal("a capped download was not reported truncated")
	}

	shares, err := p.Shares(ctx, report.Ref, report.Owner)
	if err != nil {
		t.Fatal(err)
	}
	if Widest(shares) != ExposurePublic || len(shares) != 4 {
		t.Fatalf("shares %+v", shares)
	}
	scopes := map[string]string{}
	for _, s := range shares {
		scopes[s.ID] = s.Scope
	}
	if scopes["p-anon"] != ExposurePublic || scopes["p-org"] != ExposureInternal ||
		scopes["p-ext"] != ExposureExternal || scopes["p-col"] != ExposureInternal {
		t.Fatalf("scopes %v", scopes)
	}

	// The second sync reads the delta link and sees the deletion.
	items, _, prog = collect(t, p, cur)
	if prog.Full || len(items) != 2 || !items[0].Deleted || items[0].Ref != "d-asha/i1" {
		t.Fatalf("delta items %+v prog %+v", items, prog)
	}

	rem := p.(Remediator)
	if err := rem.RemoveShares(ctx, report.Ref, []Share{{ID: "p-anon"}}); err != nil {
		t.Fatal(err)
	}
	if err := rem.ApplyLabel(ctx, report.Ref, "9f2b3c4d-0000-1111-2222-333344445555"); err != nil {
		t.Fatal(err)
	}
	if len(f.deleted) != 1 || f.deleted[0] != "p-anon" || len(f.labels) != 1 {
		t.Fatalf("deleted %v labels %v", f.deleted, f.labels)
	}
}

func TestGraphWrongSecretAndRetryAfter(t *testing.T) {
	f := newFakeGraph(t)
	err := f.provider(t, "wrong", nil).Test(context.Background())
	if err == nil || !strings.Contains(PublicError(err), "refused the credential") || strings.Contains(err.Error(), "invalid_client") {
		t.Fatalf("wrong secret: %v", err)
	}

	// A short Retry-After is waited out inline (the sleeps are recorded).
	var slept []time.Duration
	f.throttl = 2
	p := f.provider(t, "app-secret", &slept)
	if _, _, err := p.Sync(context.Background(), nil, func(Item) error { return nil }); err != nil {
		t.Fatalf("sync after two 429s: %v", err)
	}
	if len(slept) != 2 || slept[0] != 2*time.Second {
		t.Fatalf("slept %v", slept)
	}

	// A long one stops the sync with RateLimited for the worker to honour.
	f.mu.Lock()
	f.throttl = 1
	f.mu.Unlock()
	env := testEnv(map[string]string{"login": f.srv.URL, "graph": f.srv.URL}, nil)
	env.MaxWait = time.Second
	cfg := m365Config()
	_ = cfg.Validate(KindM365)
	p2, _ := New(KindM365, cfg, []byte("app-secret"), env)
	_, _, err = p2.Sync(context.Background(), nil, func(Item) error { return nil })
	var rl *RateLimited
	if !errors.As(err, &rl) || rl.After != 2*time.Second {
		t.Fatalf("want RateLimited 2s, got %v", err)
	}
}

func TestGraphBudgetStopsAtAResumablePage(t *testing.T) {
	f := newFakeGraph(t)
	p := f.provider(t, "app-secret", nil)
	n := 0
	cur, _, err := p.Sync(context.Background(), nil, func(it Item) error {
		if it.Ref == "d-asha/i1" {
			return ErrBudget
		}
		n++
		return nil
	})
	if !errors.Is(err, ErrBudget) {
		t.Fatalf("err %v", err)
	}
	// Stopped on the page holding report.csv: the cursor is that page.
	if !strings.Contains(cur["d-asha"], "token=p2") {
		t.Fatalf("cursor %v", cur)
	}
	items, _, prog := collect(t, p, cur)
	if prog.Full {
		t.Fatal("a resumed sync counted as a full listing")
	}
	found := false
	for _, it := range items {
		found = found || it.Ref == "d-asha/i1"
	}
	if !found {
		t.Fatal("the resumed sync did not re-read the page")
	}
}

func TestConfigValidation(t *testing.T) {
	bad := []struct {
		kind string
		cfg  Config
	}{
		{KindM365, Config{DirectoryID: "x", ClientID: "y"}},
		{KindM365, Config{DirectoryID: m365Config().DirectoryID, ClientID: m365Config().ClientID, Sites: []string{"a/b"}}},
		{KindGoogle, Config{}},
		{KindDropbox, Config{AppKey: "a b"}},
		{KindPostgres, Config{Host: "db", Database: "app", Username: "ro", Tables: []string{"public.x; drop"}}},
		{KindPostgres, Config{Host: "db", Database: "app", Username: "ro"}},
		{KindMySQL, Config{Host: "db", Database: "app", Username: "ro", Tables: []string{"a.b"}}},
		{KindM365, Config{DirectoryID: m365Config().DirectoryID, ClientID: m365Config().ClientID, MaxFileMB: 500}},
		{KindM365, Config{DirectoryID: m365Config().DirectoryID, ClientID: m365Config().ClientID,
			AutoActions: []AutoAction{{Action: "delete_everything", MinLabel: "RESTRICTED"}}}},
		{KindPostgres, Config{Host: "db", Database: "app", Username: "ro", Tables: []string{"a.b"},
			AutoActions: []AutoAction{{Action: ActionNotifyOwner, MinLabel: "RESTRICTED"}}}},
		{"okta", Config{}},
	}
	for i, b := range bad {
		if err := b.cfg.Validate(b.kind); err == nil {
			t.Errorf("case %d (%s) accepted", i, b.kind)
		}
	}
	ok := Config{Host: "db.internal", Database: "app", Username: "ro", Tables: []string{"public.customers"}}
	if err := ok.Validate(KindPostgres); err != nil || ok.Port != 5432 || ok.RowCap != DefaultRowCap || ok.TLS != "require" {
		t.Fatalf("postgres defaults: %v %+v", err, ok)
	}
}

func TestAutoActionsMatchLabelAndExposure(t *testing.T) {
	cfg := Config{AutoActions: []AutoAction{
		{Action: ActionRemovePublicLink, MinLabel: "CONFIDENTIAL", Exposure: ExposurePublic},
		{Action: ActionNotifyOwner, MinLabel: "RESTRICTED"},
	}}
	if got := autoActionsFor(cfg, "RESTRICTED", ExposurePublic); len(got) != 2 {
		t.Fatalf("restricted public: %v", got)
	}
	if got := autoActionsFor(cfg, "CONFIDENTIAL", ExposureExternal); len(got) != 0 {
		t.Fatalf("confidential external: %v", got)
	}
	if got := autoActionsFor(cfg, "RESTRICTED", ExposureInternal); len(got) != 1 || got[0] != ActionNotifyOwner {
		t.Fatalf("restricted internal: %v", got)
	}
}
