package images_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/images"
	"github.com/dataspace-security/dssone/internal/server/siem"
)

func TestTheReadIsTheCatalogueOrThePodList(t *testing.T) {
	reg, err := images.ReadURL("registry", "https://registry.example")
	if err != nil {
		t.Fatal(err)
	}
	if reg != "https://registry.example/v2/_catalog?n=100" {
		t.Fatalf("registry read = %s", reg)
	}
	k8s, err := images.ReadURL("kubernetes", "https://k8s.example:6443")
	if err != nil {
		t.Fatal(err)
	}
	if k8s != "https://k8s.example:6443/api/v1/pods?limit=100" {
		t.Fatalf("kubernetes read = %s", k8s)
	}
	for _, raw := range []string{
		"ssh://node.example",
		"git@github.com:org/repo.git",
		"https://user:token@registry.example",
		"https://registry.example/v2/_catalog",
		"https://k8s.example/api/v1/pods/ns/pod/exec",
		"https://registry.example:22",
		"http://registry.example",
	} {
		if _, err := images.ReadURL("registry", raw); err == nil {
			t.Fatalf("%s was accepted", raw)
		}
	}
	if err := images.Allow("https://k8s.example/api/v1/pods/x/exec?limit=100"); err == nil {
		t.Fatal("an exec URL was allowed")
	}
}

func TestACatalogueAndAPodListYieldNamesOnly(t *testing.T) {
	names, err := images.ParseCatalog([]byte(`{"repositories":["app","app"," ","library/db"]}`))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(names, ",") != "app,library/db" {
		t.Fatalf("catalogue = %v", names)
	}
	pods, err := images.ParsePods([]byte(`{"items":[{"spec":{"containers":[{"image":"app:1","command":["sh"]}],"initContainers":[{"image":"app:1"},{"image":"init:2"}]}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(pods, ",") != "app:1,init:2" {
		t.Fatalf("pods = %v", pods)
	}
	if _, err := images.ParseCatalog([]byte(`{"not":"a catalogue"}`)); err == nil {
		t.Fatal("a page without repositories was accepted")
	}
}

func TestGetRefusesAnythingButTheRead(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v2/_catalog" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer secret" {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"repositories":["app"]}`))
	}))
	defer srv.Close()

	c := &images.Client{HTTP: srv.Client(), Reach: siem.ReachPrivate}
	if _, err := c.Get(context.Background(), "https://registry.example/exec", "secret"); err == nil {
		t.Fatal("exec was fetched")
	}
	body, err := c.Get(context.Background(), srv.URL+"/v2/_catalog?n=100", "secret")
	if err != nil {
		t.Fatal(err)
	}
	names, err := images.ParseCatalog(body)
	if err != nil || len(names) != 1 || names[0] != "app" {
		t.Fatalf("names = %v, err = %v", names, err)
	}
}
