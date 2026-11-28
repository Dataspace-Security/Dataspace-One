package ticketing

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/siem"
)

func TestCloseJiraTakesTheDoneTransitionAndCommentsFirst(t *testing.T) {
	var mu sync.Mutex
	var calls []string
	var transitioned string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		calls = append(calls, r.Method+" "+r.URL.Path)
		mu.Unlock()
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/comment"):
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{}`))
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/transitions"):
			_, _ = w.Write([]byte(`{"transitions":[
				{"id":"11","to":{"name":"In Progress","statusCategory":{"key":"indeterminate"}}},
				{"id":"31","to":{"name":"Done","statusCategory":{"key":"done"}}}]}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/transitions"):
			var b struct {
				Transition struct {
					ID string `json:"id"`
				} `json:"transition"`
			}
			_ = json.Unmarshal(body, &b)
			transitioned = b.Transition.ID
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	cfg, _ := json.Marshal(JiraConfig{ProjectKey: "SEC", Email: "bot@bank.example"})
	dest := Destination{Name: "jira", Kind: KindJiraCloud, URL: srv.URL + "/", Secret: []byte("tok"), Reach: siem.ReachPrivate, Config: cfg}

	status, err := Close(context.Background(), dest, Ref{Key: "SEC-42", ID: "SEC-42"}, "Resolved in DSS ONE")
	if err != nil || status != "Done" || transitioned != "31" {
		t.Fatalf("Close = %q, %v (transition %q)", status, err, transitioned)
	}
	if len(calls) != 3 || !strings.HasSuffix(calls[0], "/rest/api/3/issue/SEC-42/comment") {
		t.Errorf("calls = %v", calls)
	}

	if _, err := Close(context.Background(), Destination{Kind: KindWebhook}, Ref{}, "x"); err == nil {
		t.Error("closing a webhook ticket did not fail")
	}
}
