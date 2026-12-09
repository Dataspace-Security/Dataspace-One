package patch

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func kevDoc(n int) string {
	var b strings.Builder
	b.WriteString(`{"catalogVersion":"2026.12.09","dateReleased":"2026-12-09","vulnerabilities":[`)
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `{"cveID":"CVE-2026-%05d"}`, 10000+i)
	}
	b.WriteString("]}")
	return b.String()
}

// The server fetches the catalogue itself, records it came from CISA, and
// refuses a catalogue that suddenly shrinks by more than half unless forced.
func TestKEVFetchRecordsSourceAndRefusesASuddenShrink(t *testing.T) {
	f := newLive(t)
	ctx := context.Background()
	body := kevDoc(200)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	oldURL, oldClient := KEVFeedURL, kevClient
	KEVFeedURL, kevClient = srv.URL, srv.Client()
	defer func() { KEVFeedURL, kevClient = oldURL, oldClient }()

	imp, err := f.s.FetchKEV(ctx, f.tenant, "user:x", false)
	if err != nil || imp.Entries != 200 || imp.Source != KEVSourceCISA {
		t.Fatalf("fetch = %+v %v", imp, err)
	}
	if last, _ := f.s.LatestKEVImport(ctx, f.tenant); last == nil || last.Source != KEVSourceCISA {
		t.Fatalf("latest = %+v", last)
	}

	if _, err := f.s.ImportKEV(ctx, f.tenant, "user:x", []byte(kevDoc(20))); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a catalogue a tenth the size was accepted: %v", err)
	}
	imp, err = f.s.ImportKEVFrom(ctx, f.tenant, "user:x", []byte(kevDoc(20)), KEVSourceUpload, true)
	if err != nil || imp.Entries != 20 || imp.Source != KEVSourceUpload {
		t.Fatalf("forced = %+v %v", imp, err)
	}

	body = "nope"
	if _, err := f.s.FetchKEV(ctx, f.tenant, "user:x", false); !errors.Is(err, ErrInvalid) {
		t.Fatalf("garbage from the feed = %v", err)
	}
	srv.Close()
	if _, err := f.s.FetchKEV(ctx, f.tenant, "user:x", false); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unreachable feed = %v", err)
	}
}
