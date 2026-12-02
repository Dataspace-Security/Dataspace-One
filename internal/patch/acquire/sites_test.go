package acquire

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestARateLimitPausesTheHost(t *testing.T) {
	resetSites()
	t.Cleanup(resetSites)
	oldWait := maxReadWait
	maxReadWait = 0
	t.Cleanup(func() { maxReadWait = oldWait })
	noBackoff(t)

	hits := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.Header().Set("Retry-After", "120")
		http.Error(w, "slow down", http.StatusTooManyRequests)
	}))
	defer srv.Close()

	req, err := http.NewRequest(http.MethodGet, srv.URL+"/idx", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = doRead(context.Background(), srv.Client(), req, 1024)
	if err == nil || !strings.Contains(err.Error(), "429") {
		t.Fatalf("first read: %v", err)
	}
	if hits != 3 {
		t.Fatalf("retries = %d, want 3", hits)
	}
	req, _ = http.NewRequest(http.MethodGet, srv.URL+"/idx", nil)
	_, err = doRead(context.Background(), srv.Client(), req, 1024)
	if err == nil || !strings.Contains(err.Error(), "rate-limited until") {
		t.Fatalf("second read: %v", err)
	}
	if hits != 3 {
		t.Fatalf("paused host was called again (%d)", hits)
	}
	rows := siteReports(time.Now())
	if len(rows) != 1 || rows[0].Status != "rate_limited" || rows[0].Until == "" {
		t.Fatalf("sites = %+v", rows)
	}
}

func TestWingetManifestComesFromMicrosoftFirst(t *testing.T) {
	resetSites()
	t.Cleanup(resetSites)
	var paths []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		if r.URL.Path == "/packageManifests/Google.Chrome" {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"Data":{"PackageIdentifier":"Google.Chrome","Versions":[{"PackageVersion":"155.0.8059.85","DefaultLocale":{"PackageName":"Chrome","Publisher":"Google"},"Installers":[{"Architecture":"x64","InstallerType":"msi","InstallerUrl":"https://dl.google/chrome.msi","InstallerSha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","ProductCode":"{ABC}"}]}]}}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	old := wingetRESTBase
	wingetRESTBase = srv.URL + "/packageManifests"
	t.Cleanup(func() { wingetRESTBase = old })

	m, u, err := FetchWingetManifest(context.Background(), srv.Client(), DefaultWingetManifestsURL, "Google.Chrome", "155.0.8059.85")
	if err != nil {
		t.Fatal(err)
	}
	if m.ID != "Google.Chrome" || m.Installers[0].SHA256 == "" || m.Installers[0].URL == "" {
		t.Fatalf("manifest = %+v", m)
	}
	if !strings.Contains(u, "/packageManifests/Google.Chrome") {
		t.Fatalf("url = %s", u)
	}
	for _, p := range paths {
		if strings.Contains(p, "githubusercontent") || strings.HasSuffix(p, ".yaml") {
			t.Fatalf("GitHub was used: %v", paths)
		}
	}
}
