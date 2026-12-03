package secrets_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/secrets"
	"github.com/dataspace-security/dssone/internal/server/siem"
)

func TestTheReadIsANameList(t *testing.T) {
	got, err := secrets.ReadURL("https://vault.example")
	if err != nil || got != "https://vault.example/v1/secret-names?limit=100" {
		t.Fatalf("url = %s (%v)", got, err)
	}
	for _, raw := range []string{"ssh://vault", "https://user@vault.example", "https://vault.example/rotate", "http://vault.example"} {
		if _, err := secrets.ReadURL(raw); err == nil {
			t.Fatalf("%s was accepted", raw)
		}
	}
	if err := secrets.Allow("https://vault.example/v1/secret-names/rotate?limit=100"); err == nil {
		t.Fatal("a rotate URL was allowed")
	}
}

func TestNamesOnly(t *testing.T) {
	got, err := secrets.ParseNames([]byte(`{"names":["aws/prod","aws/prod"," "],"value":"super-secret"}`))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, ",") != "aws/prod" {
		t.Fatalf("names = %v", got)
	}
	if _, err := secrets.ParseNames([]byte(`{"secrets":[{"value":"x"}]}`)); err == nil {
		t.Fatal("a page of values was accepted")
	}
}

func TestGetRefusesAnythingButTheRead(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/secret-names" || r.Header.Get("Authorization") != "Bearer secret" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"names":["aws/prod"],"value":"nope"}`))
	}))
	defer srv.Close()
	c := &secrets.Client{HTTP: srv.Client(), Reach: siem.ReachPrivate}
	if _, err := c.Get(context.Background(), "https://vault.example/v1/rotate", "secret"); err == nil {
		t.Fatal("rotate was fetched")
	}
	body, err := c.Get(context.Background(), srv.URL+"/v1/secret-names?limit=100", "secret")
	if err != nil {
		t.Fatal(err)
	}
	got, err := secrets.ParseNames(body)
	if err != nil || len(got) != 1 || got[0] != "aws/prod" {
		t.Fatalf("names = %v err %v", got, err)
	}
}
