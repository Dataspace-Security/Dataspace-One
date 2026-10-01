package api_test

import (
	"net/http"
	"testing"
)

// The "What changed" panel: the notes come out of the binary, and the only
// thing the database remembers is how far each person has read.

func TestReleasesAreServedFromTheEmbeddedNotes(t *testing.T) {
	f := newFixture(t)

	if rec := f.do(t, http.MethodGet, "/api/v1/releases", ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("without credentials = %d, want 401", rec.Code)
	}

	// Every role reads them: what changed is news for whoever uses the console.
	for _, token := range []string{"token-a", "token-a-analyst", "token-a-auditor"} {
		rec := f.do(t, http.MethodGet, "/api/v1/releases", token)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: %d: %s", token, rec.Code, rec.Body)
		}
		body := decode(t, rec.Body)
		releases, _ := body["releases"].([]any)
		if len(releases) == 0 {
			t.Fatal("no releases parsed from docs/RELEASES.md")
		}
		first := releases[0].(map[string]any)
		if body["current"] != first["version"] {
			t.Errorf("current = %v, want the newest entry's %v", body["current"], first["version"])
		}
		for _, key := range []string{"version", "date", "kind", "title", "body"} {
			if s, _ := first[key].(string); s == "" {
				t.Errorf("first release is missing %s: %v", key, first)
			}
		}
	}
}

func TestLastSeenReleaseIsPerPerson(t *testing.T) {
	f := newFixture(t)

	seen := decode(t, f.do(t, http.MethodGet, "/api/v1/me/releases/seen", "token-a").Body)
	if seen["last_seen_release"] != "" {
		t.Errorf("before marking = %v, want empty", seen["last_seen_release"])
	}

	rec := f.postJSON(t, "/api/v1/me/releases/seen", "token-a", map[string]any{"version": "2026.10.1"})
	if rec.Code != http.StatusOK {
		t.Fatalf("mark read = %d: %s", rec.Code, rec.Body)
	}
	seen = decode(t, f.do(t, http.MethodGet, "/api/v1/me/releases/seen", "token-a").Body)
	if seen["last_seen_release"] != "2026.10.1" {
		t.Errorf("after marking = %v, want 2026.10.1", seen["last_seen_release"])
	}

	// A colleague's reading position is their own.
	other := decode(t, f.do(t, http.MethodGet, "/api/v1/me/releases/seen", "token-a-analyst").Body)
	if other["last_seen_release"] != "" {
		t.Errorf("the analyst's marker = %v, want empty", other["last_seen_release"])
	}

	if rec := f.postJSON(t, "/api/v1/me/releases/seen", "token-a", map[string]any{"version": ""}); rec.Code != http.StatusBadRequest {
		t.Errorf("empty version = %d, want 400", rec.Code)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/me/releases/seen", ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("without credentials = %d, want 401", rec.Code)
	}
}
