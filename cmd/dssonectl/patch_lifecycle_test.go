package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFetchLifecycleSendsThePackageAndToken(t *testing.T) {
	var gotPath, gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"package":{"package_id":"pkg-1"}}`))
	}))
	defer srv.Close()

	body, err := fetchLifecycle(srv.Client(), srv.URL, "tok-1", "pkg-1")
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != "/api/v1/patch/packages/pkg-1/lifecycle" {
		t.Fatalf("path %s", gotPath)
	}
	if gotAuth != "Bearer tok-1" {
		t.Fatalf("auth %s", gotAuth)
	}
	if !strings.Contains(string(body), `"package_id":"pkg-1"`) {
		t.Fatalf("body %s", body)
	}
}

func TestFetchLifecycleRefusesAPublicHTTPConsole(t *testing.T) {
	if _, err := fetchLifecycle(nil, "http://console.example", "tok", "p"); err == nil {
		t.Fatal("plain http to a public host must be refused")
	}
}
