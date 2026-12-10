package ticketing

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/siem"
)

// Fakes of Freshservice API v2 and Zendesk Support API v2, shaped after
// their documented requests and answers.

type itsmFake struct {
	srv  *httptest.Server
	mu   sync.Mutex
	seen []fakeRequest
	// status by ticket id: Freshservice's number or Zendesk's word.
	status map[string]any
	gone   map[string]bool
	auth   string // the Authorization header the fake accepts
}

func newITSMFake(t *testing.T, auth string) *itsmFake {
	f := &itsmFake{status: map[string]any{}, gone: map[string]bool{}, auth: auth}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *itsmFake) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	raw, _ := io.ReadAll(r.Body)
	req := fakeRequest{method: r.Method, path: r.URL.Path, query: r.URL.RawQuery, auth: r.Header.Get("Authorization")}
	_ = json.Unmarshal(raw, &req.body)
	f.seen = append(f.seen, req)
	if req.auth != f.auth {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"code":"access_denied","message":"You are not authorized to perform this action."}`)
		return
	}
	p := r.URL.Path
	switch {
	// Freshservice
	case r.Method == http.MethodPost && p == "/api/v2/tickets":
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"ticket": map[string]any{"id": 501, "status": 2}})
	case r.Method == http.MethodGet && p == "/api/v2/tickets":
		_ = json.NewEncoder(w).Encode(map[string]any{"tickets": []any{}})
	case strings.HasPrefix(p, "/api/v2/tickets/") && strings.HasSuffix(p, "/notes"):
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"conversation":{"id":9}}`)
	case r.Method == http.MethodPut && strings.HasPrefix(p, "/api/v2/tickets/") && !strings.HasSuffix(p, ".json"):
		id := strings.TrimPrefix(p, "/api/v2/tickets/")
		f.status[id] = 4
		_ = json.NewEncoder(w).Encode(map[string]any{"ticket": map[string]any{"id": id, "status": 4}})
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/api/v2/tickets/") && !strings.HasSuffix(p, ".json"):
		id := strings.TrimPrefix(p, "/api/v2/tickets/")
		if f.gone[id] {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"code":"access_denied","message":"not found"}`)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ticket": map[string]any{"id": id, "status": f.status[id]}})
	// Zendesk
	case r.Method == http.MethodPost && p == "/api/v2/tickets.json":
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"ticket": map[string]any{"id": 35436, "status": "new"}})
	case r.Method == http.MethodGet && p == "/api/v2/tickets/show_many.json":
		var out []any
		for _, id := range strings.Split(r.URL.Query().Get("ids"), ",") {
			if st, ok := f.status[id]; ok && !f.gone[id] {
				n := 0
				for _, c := range id {
					n = n*10 + int(c-'0')
				}
				out = append(out, map[string]any{"id": n, "status": st})
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"tickets": out})
	case r.Method == http.MethodPut && strings.HasSuffix(p, ".json"):
		_ = json.NewEncoder(w).Encode(map[string]any{"ticket": map[string]any{"status": "solved"}})
	case r.Method == http.MethodGet && p == "/api/v2/users/me.json":
		_ = json.NewEncoder(w).Encode(map[string]any{"user": map[string]any{"id": 77, "role": "agent"}})
	default:
		http.NotFound(w, r)
	}
}

func (f *itsmFake) dest(kind string, cfg any, secret string) Destination {
	raw, _ := json.Marshal(cfg)
	return Destination{Name: kind, Kind: kind, URL: f.srv.URL, Secret: []byte(secret), Reach: siem.ReachPrivate, Config: raw}
}

func basic(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

func TestFreshserviceCreatesReadsBackAndResolves(t *testing.T) {
	f := newITSMFake(t, basic("fs-api-key", "X"))
	d := f.dest(KindFreshservice, FreshserviceConfig{RequesterEmail: "soc@bank.example", GroupID: 12}, "fs-api-key")
	ctx := context.Background()

	ref, err := Open(ctx, d, sampleTicket())
	if err != nil {
		t.Fatal(err)
	}
	if ref.ID != "501" || ref.Key != "#501" || !strings.HasSuffix(ref.URL, "/a/tickets/501") || ref.Status != "Open" {
		t.Errorf("ref = %+v", ref)
	}
	body := f.seen[0].body
	if body["email"] != "soc@bank.example" || body["priority"].(float64) != 3 || body["group_id"].(float64) != 12 {
		t.Errorf("create body: %v", body)
	}
	desc := body["description"].(string)
	if !strings.Contains(desc, "aadhaar x12") || strings.Contains(desc, "<script") {
		t.Errorf("description: %s", desc)
	}

	f.status["501"] = 4
	f.status["502"] = 2
	f.gone["503"] = true
	states, err := Status(ctx, d, []Ref{{ID: "501"}, {ID: "502"}, {ID: "503"}})
	if err != nil {
		t.Fatal(err)
	}
	if !states["501"].Resolved || states["501"].Status != "Resolved" || states["502"].Resolved || !states["503"].Missing {
		t.Errorf("states = %+v", states)
	}

	if st, err := Close(ctx, d, Ref{ID: "502"}, "Resolved in DSS ONE as a true positive."); err != nil || st != "Resolved" {
		t.Fatalf("close: %q %v", st, err)
	}
	last := f.seen[len(f.seen)-1]
	if last.method != http.MethodPut || last.body["status"].(float64) != 4 {
		t.Errorf("close request: %+v", last)
	}

	msg, err := Test(ctx, d)
	if err != nil || !strings.Contains(msg, "soc@bank.example") {
		t.Errorf("test: %q %v", msg, err)
	}
}

func TestFreshserviceRefusalNamesNoKey(t *testing.T) {
	f := newITSMFake(t, basic("right", "X"))
	d := f.dest(KindFreshservice, FreshserviceConfig{RequesterEmail: "soc@bank.example"}, "wrong-secret-key")
	_, err := Open(context.Background(), d, sampleTicket())
	if err == nil || strings.Contains(err.Error(), "wrong-secret-key") || !strings.Contains(err.Error(), "401") {
		t.Fatalf("err = %v", err)
	}
	if _, err := Test(context.Background(), d); err == nil {
		t.Fatal("a refused key passed the test")
	}
}

func TestZendeskCreatesReadsBackAndSolves(t *testing.T) {
	f := newITSMFake(t, basic("agent@bank.example/token", "zd-token"))
	d := f.dest(KindZendesk, ZendeskConfig{Email: "agent@bank.example"}, "zd-token")
	ctx := context.Background()

	ref, err := Open(ctx, d, sampleTicket())
	if err != nil {
		t.Fatal(err)
	}
	if ref.ID != "35436" || !strings.HasSuffix(ref.URL, "/agent/tickets/35436") || ref.Status != "New" {
		t.Errorf("ref = %+v", ref)
	}
	tk := f.seen[0].body["ticket"].(map[string]any)
	if tk["priority"] != "high" || tk["type"] != "incident" || tk["comment"].(map[string]any)["public"] != false {
		t.Errorf("ticket: %v", tk)
	}

	f.status["35436"] = "solved"
	f.status["35437"] = "open"
	states, err := Status(ctx, d, []Ref{{ID: "35436"}, {ID: "35437"}, {ID: "35438"}})
	if err != nil {
		t.Fatal(err)
	}
	if !states["35436"].Resolved || states["35437"].Resolved || !states["35438"].Missing {
		t.Errorf("states = %+v", states)
	}
	if st, err := Close(ctx, d, Ref{ID: "35437"}, "done"); err != nil || st != "Solved" {
		t.Fatalf("close: %q %v", st, err)
	}
	msg, err := Test(ctx, d)
	if err != nil || !strings.Contains(msg, "agent") {
		t.Errorf("test: %q %v", msg, err)
	}
}

func TestITSMConfigValidation(t *testing.T) {
	if _, err := ParseConfig(KindFreshservice, json.RawMessage(`{}`)); err == nil {
		t.Error("Freshservice without a requester accepted")
	}
	if _, err := ParseConfig(KindZendesk, json.RawMessage(`{"email":"nope"}`)); err == nil {
		t.Error("Zendesk with a bad email accepted")
	}
	if !Native(KindFreshservice) || !Native(KindZendesk) || !ValidKind(KindZendesk) {
		t.Error("the new kinds are not native")
	}
}
