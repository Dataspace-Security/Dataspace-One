package hr_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/hr"
	"github.com/dataspace-security/dssone/internal/server/siem"
)

func TestTheReadIsAnEmailList(t *testing.T) {
	got, err := hr.ReadURL("https://hr.example")
	if err != nil || got != "https://hr.example/v1/leavers?limit=100" {
		t.Fatalf("url = %s (%v)", got, err)
	}
	for _, raw := range []string{"ssh://hr", "https://user@hr.example", "https://hr.example/v1/users", "http://hr.example"} {
		if _, err := hr.ReadURL(raw); err == nil {
			t.Fatalf("%s was accepted", raw)
		}
	}
	if err := hr.Allow("https://hr.example/v1/users?limit=100"); err == nil {
		t.Fatal("a user list was allowed")
	}
}

func TestEmailsOnly(t *testing.T) {
	got, err := hr.ParseEmails([]byte(`{"emails":["Priya@Bank.Example","priya@bank.example","not-an-email"],"title":"PIP"}`))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, ",") != "priya@bank.example" {
		t.Fatalf("emails = %v", got)
	}
	if _, err := hr.ParseEmails([]byte(`{"names":[]}`)); err == nil {
		t.Fatal("a page without emails was accepted")
	}
}

func TestGetRefusesAnythingButTheRead(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/leavers" || r.Header.Get("Authorization") != "Bearer secret" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"emails":["a@b.co"]}`))
	}))
	defer srv.Close()
	c := &hr.Client{HTTP: srv.Client(), Reach: siem.ReachPrivate}
	if _, err := c.Get(context.Background(), "https://hr.example/v1/users", "secret"); err == nil {
		t.Fatal("a user list was fetched")
	}
	body, err := c.Get(context.Background(), srv.URL+"/v1/leavers?limit=100", "secret")
	if err != nil {
		t.Fatal(err)
	}
	got, err := hr.ParseEmails(body)
	if err != nil || len(got) != 1 || got[0] != "a@b.co" {
		t.Fatalf("emails = %v err %v", got, err)
	}
}
