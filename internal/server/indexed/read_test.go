package indexed_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/indexed"
	"github.com/dataspace-security/dssone/internal/server/siem"
)

func TestTheReadIsARepositoryNameList(t *testing.T) {
	got, err := indexed.ReadURL("https://index.example")
	if err != nil || got != "https://index.example/v1/indexed-repos?limit=100" {
		t.Fatalf("url = %s (%v)", got, err)
	}
	for _, raw := range []string{"ssh://index", "https://user@index.example", "https://index.example/files", "http://index.example"} {
		if _, err := indexed.ReadURL(raw); err == nil {
			t.Fatalf("%s was accepted", raw)
		}
	}
	if err := indexed.Allow("https://index.example/v1/indexed-repos/content?limit=100"); err == nil {
		t.Fatal("a content URL was allowed")
	}
}

func TestNamesOnly(t *testing.T) {
	got, err := indexed.ParseNames([]byte(`{"names":["payments","payments"," "],"embedding":[0.1,0.2]}`))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, ",") != "payments" {
		t.Fatalf("names = %v", got)
	}
	if _, err := indexed.ParseNames([]byte(`{"files":["main.go"]}`)); err == nil {
		t.Fatal("a file list was accepted")
	}
}

func TestGetRefusesAnythingButTheRead(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/indexed-repos" || r.Header.Get("Authorization") != "Bearer secret" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"names":["payments"],"embedding":[1]}`))
	}))
	defer srv.Close()
	c := &indexed.Client{HTTP: srv.Client(), Reach: siem.ReachPrivate}
	if _, err := c.Get(context.Background(), "https://index.example/v1/files", "secret"); err == nil {
		t.Fatal("a file URL was fetched")
	}
	body, err := c.Get(context.Background(), srv.URL+"/v1/indexed-repos?limit=100", "secret")
	if err != nil {
		t.Fatal(err)
	}
	got, err := indexed.ParseNames(body)
	if err != nil || len(got) != 1 || got[0] != "payments" {
		t.Fatalf("names = %v err %v", got, err)
	}
}
