package cloud_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/cloud"
	"github.com/dataspace-security/dssone/internal/server/siem"
)

func TestTheReadIsANameList(t *testing.T) {
	db, err := cloud.ReadURL("database", "https://cloud.example")
	if err != nil || db != "https://cloud.example/v1/managed-databases?limit=100" {
		t.Fatalf("database = %s (%v)", db, err)
	}
	k8s, err := cloud.ReadURL("kubernetes", "https://cloud.example")
	if err != nil || k8s != "https://cloud.example/v1/managed-clusters?limit=100" {
		t.Fatalf("kubernetes = %s (%v)", k8s, err)
	}
	for _, raw := range []string{"ssh://node", "https://user@cloud.example", "https://cloud.example/install", "http://cloud.example"} {
		if _, err := cloud.ReadURL("database", raw); err == nil {
			t.Fatalf("%s was accepted", raw)
		}
	}
	if err := cloud.Allow("https://cloud.example/v1/managed-databases/install?limit=100"); err == nil {
		t.Fatal("an install URL was allowed")
	}
}

func TestNamesOnly(t *testing.T) {
	names, err := cloud.ParseNames([]byte(`{"names":["orders","orders"," "],"password":"secret"}`))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(names, ",") != "orders" {
		t.Fatalf("names = %v", names)
	}
	if _, err := cloud.ParseNames([]byte(`{"items":[]}`)); err == nil {
		t.Fatal("a page without names was accepted")
	}
}

func TestGetRefusesAnythingButTheRead(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/managed-databases" || r.Header.Get("Authorization") != "Bearer secret" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"names":["orders"]}`))
	}))
	defer srv.Close()
	c := &cloud.Client{HTTP: srv.Client(), Reach: siem.ReachPrivate}
	if _, err := c.Get(context.Background(), "https://cloud.example/v1/install", "secret"); err == nil {
		t.Fatal("install was fetched")
	}
	body, err := c.Get(context.Background(), srv.URL+"/v1/managed-databases?limit=100", "secret")
	if err != nil {
		t.Fatal(err)
	}
	names, err := cloud.ParseNames(body)
	if err != nil || len(names) != 1 || names[0] != "orders" {
		t.Fatalf("names = %v err %v", names, err)
	}
}
