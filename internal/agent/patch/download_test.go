package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// tpGrantSource is a DownloadSource with a fixed grant. PatchContent serves
// bytes itself (stream mode) honouring the requested start.
type tpGrantSource struct {
	grant    protocol.PatchDownloadGrant
	grants   atomic.Int32
	content  []byte
	contents atomic.Int32
	starts   []int64
}

func (s *tpGrantSource) PatchDownloadGrant(context.Context, string, string) (protocol.PatchDownloadGrant, error) {
	s.grants.Add(1)
	return s.grant, nil
}

func (s *tpGrantSource) PatchContent(_ context.Context, _, _ string, start int64) (*http.Response, error) {
	s.contents.Add(1)
	s.starts = append(s.starts, start)
	h := http.Header{}
	if start > 0 {
		h.Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, len(s.content)-1, len(s.content)))
		return &http.Response{StatusCode: http.StatusPartialContent, Status: "206 Partial Content", Header: h,
			Body: io.NopCloser(bytes.NewReader(s.content[start:]))}, nil
	}
	return &http.Response{StatusCode: http.StatusOK, Status: "200 OK", Header: h,
		Body: io.NopCloser(bytes.NewReader(s.content))}, nil
}

func tpDownloader(src DownloadSource) *Downloader {
	return &Downloader{
		Source:    src,
		AllowHTTP: true, // httptest servers are plain http
		Sleep:     func(context.Context, time.Duration) error { return nil },
	}
}

func tpStageItem(t *testing.T, payload []byte, mut func(*protocol.PatchTicket)) (*Staged, protocol.PatchTicket) {
	t.Helper()
	pub, priv := newTicketKey(t)
	s := newTPStore(t)
	tk := tpTicketFor(pub, "d-1", payload)
	if mut != nil {
		mut(&tk)
	}
	it := tpStaged(t, s, priv, tk, nil, StageState{State: TargetAssigned}, tkNow)
	return it, tk
}

func TestDownloadFallsBackWhenTheSiteMirrorFails(t *testing.T) {
	payload := []byte("package-bytes-for-the-mirror-fallback")
	var mirrorHits, originHits atomic.Int32
	mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mirrorHits.Add(1)
		http.Error(w, "site copy missing", http.StatusServiceUnavailable)
	}))
	defer mirror.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originHits.Add(1)
		w.Write(payload)
	}))
	defer origin.Close()

	it, tk := tpStageItem(t, payload, nil)
	src := &tpGrantSource{grant: protocol.PatchDownloadGrant{
		Mode: protocol.PatchGrantPresigned, URL: origin.URL + "/obj", MirrorURL: mirror.URL + "/obj",
	}}
	if err := tpDownloader(src).Fetch(context.Background(), it, tk, nil); err != nil {
		t.Fatal(err)
	}
	if mirrorHits.Load() != 1 || originHits.Load() != 1 {
		t.Fatalf("mirror hits %d, origin hits %d", mirrorHits.Load(), originHits.Load())
	}
}

func TestDownloadResumesWithRange(t *testing.T) {
	payload := tpPayload(20000)
	var gotRange atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotRange.Store(r.Header.Get("Range"))
		http.ServeContent(w, r, "p", time.Time{}, bytes.NewReader(payload))
	}))
	defer srv.Close()

	it, tk := tpStageItem(t, payload, nil)
	if err := os.WriteFile(it.PartPath(), payload[:7000], 0o600); err != nil {
		t.Fatal(err)
	}
	src := &tpGrantSource{grant: protocol.PatchDownloadGrant{Mode: protocol.PatchGrantPresigned, URL: srv.URL + "/obj"}}

	var last int64
	if err := tpDownloader(src).Fetch(context.Background(), it, tk, func(n int64) { last = n }); err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if gotRange.Load() != "bytes=7000-" {
		t.Errorf("Range = %v, want bytes=7000-", gotRange.Load())
	}
	got, err := os.ReadFile(it.PayloadPath())
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("payload.bin differs from the source (err %v)", err)
	}
	if _, err := os.Stat(it.PartPath()); !os.IsNotExist(err) {
		t.Error("the .part file survived the rename")
	}
	if last != int64(len(payload)) {
		t.Errorf("progress ended at %d, want %d", last, len(payload))
	}
	if err := it.Verify(tk); err != nil {
		t.Errorf("staged file does not verify: %v", err)
	}
}

func TestDownloadStreamModeUsesTheControlPlaneAndResumes(t *testing.T) {
	payload := tpPayload(9000)
	it, tk := tpStageItem(t, payload, nil)
	if err := os.WriteFile(it.PartPath(), payload[:4000], 0o600); err != nil {
		t.Fatal(err)
	}
	src := &tpGrantSource{content: payload, grant: protocol.PatchDownloadGrant{Mode: protocol.PatchGrantStream, URL: "/ignored"}}
	if err := tpDownloader(src).Fetch(context.Background(), it, tk, nil); err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if len(src.starts) != 1 || src.starts[0] != 4000 {
		t.Errorf("stream starts = %v, want [4000]", src.starts)
	}
	if err := it.Verify(tk); err != nil {
		t.Errorf("staged file does not verify: %v", err)
	}
}

func TestDownloadRejectsWrongContentAndDeletesIt(t *testing.T) {
	payload := tpPayload(5000)
	evil := append([]byte(nil), payload...)
	evil[2500] ^= 0xff // same length, different bytes
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeContent(w, r, "p", time.Time{}, bytes.NewReader(evil))
	}))
	defer srv.Close()

	it, tk := tpStageItem(t, payload, nil)
	// The grant claims the evil hash is right. The agent must not care.
	src := &tpGrantSource{grant: protocol.PatchDownloadGrant{
		Mode: protocol.PatchGrantPresigned, URL: srv.URL, SHA256: tpSum(evil), Size: int64(len(evil)),
	}}
	err := tpDownloader(src).Fetch(context.Background(), it, tk, nil)
	if !errors.Is(err, ErrDownloadMismatch) {
		t.Fatalf("Fetch = %v, want ErrDownloadMismatch", err)
	}
	if _, serr := os.Stat(it.PayloadPath()); !os.IsNotExist(serr) {
		t.Error("a mismatching payload was kept as payload.bin")
	}
	if _, serr := os.Stat(it.PartPath()); !os.IsNotExist(serr) {
		t.Error("a mismatching .part was kept")
	}
	if n := src.grants.Load(); n != int32(downloadGrantAttempts) {
		t.Errorf("grants requested = %d, want at most %d (no endless retry of one grant)", n, downloadGrantAttempts)
	}
}

func TestDownloadIgnoresServerSentHashFields(t *testing.T) {
	payload := tpPayload(3000)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeContent(w, r, "p", time.Time{}, bytes.NewReader(payload))
	}))
	defer srv.Close()

	it, tk := tpStageItem(t, payload, nil)
	// Wrong hash and size in the grant: the signed ticket is the authority.
	src := &tpGrantSource{grant: protocol.PatchDownloadGrant{
		Mode: protocol.PatchGrantPresigned, URL: srv.URL, SHA256: strings.Repeat("0", 64), Size: 1,
	}}
	if err := tpDownloader(src).Fetch(context.Background(), it, tk, nil); err != nil {
		t.Fatalf("a correct payload was refused because of a bad grant field: %v", err)
	}
}

func TestDownloadHonoursTheBandwidthLimit(t *testing.T) {
	payload := tpPayload(30000)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeContent(w, r, "p", time.Time{}, bytes.NewReader(payload))
	}))
	defer srv.Close()

	// 800 kbit/s = 100 kB/s, so 30 kB takes about 0.3 s.
	it, tk := tpStageItem(t, payload, func(tk *protocol.PatchTicket) { tk.Policy.BandwidthKbps = 800 })
	src := &tpGrantSource{grant: protocol.PatchDownloadGrant{Mode: protocol.PatchGrantPresigned, URL: srv.URL}}

	start := time.Now()
	if err := tpDownloader(src).Fetch(context.Background(), it, tk, nil); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took < 200*time.Millisecond {
		t.Errorf("30 kB at 800 kbit/s finished in %v; the limit was not applied", took)
	}
}

func TestDownloadRefusesRedirects(t *testing.T) {
	payload := tpPayload(1000)
	var elsewhereHits atomic.Int32
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		elsewhereHits.Add(1)
		_, _ = w.Write(payload)
	}))
	defer elsewhere.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.URL, http.StatusFound)
	}))
	defer redirector.Close()

	it, tk := tpStageItem(t, payload, nil)
	src := &tpGrantSource{grant: protocol.PatchDownloadGrant{Mode: protocol.PatchGrantPresigned, URL: redirector.URL}}
	err := tpDownloader(src).Fetch(context.Background(), it, tk, nil)
	if !errors.Is(err, errRedirectRefused) {
		t.Fatalf("Fetch = %v, want errRedirectRefused", err)
	}
	if elsewhereHits.Load() != 0 {
		t.Error("the downloader followed a redirect to another host")
	}
	if _, serr := os.Stat(it.PayloadPath()); !os.IsNotExist(serr) {
		t.Error("a payload appeared after a refused redirect")
	}
}

func TestDownloadRequiresHTTPSUnlessAllowed(t *testing.T) {
	payload := tpPayload(100)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	it, tk := tpStageItem(t, payload, nil)
	src := &tpGrantSource{grant: protocol.PatchDownloadGrant{Mode: protocol.PatchGrantPresigned, URL: srv.URL}}
	d := tpDownloader(src)
	d.AllowHTTP = false
	err := d.Fetch(context.Background(), it, tk, nil)
	if err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("Fetch over http = %v, want an https-required error", err)
	}
	if hits.Load() != 0 {
		t.Error("a request was made to a plain-http presigned URL")
	}
}

func TestAgentModeStoresTheApprovedFileOnTheDevice(t *testing.T) {
	payload := []byte("approved-package-bytes-for-the-agent")
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Write(payload)
	}))
	defer srv.Close()
	it, tk := tpStageItem(t, payload, nil)
	src := &tpGrantSource{grant: protocol.PatchDownloadGrant{Mode: protocol.PatchGrantAgent, URL: srv.URL + "/pkg"}}
	if err := tpDownloader(src).Fetch(context.Background(), it, tk, nil); err != nil {
		t.Fatal(err)
	}
	if src.contents.Load() != 0 {
		t.Fatal("the server was asked to stream a package the agent should fetch itself")
	}
	if hits.Load() != 1 {
		t.Fatalf("vendor hits = %d", hits.Load())
	}
	got, err := os.ReadFile(it.PayloadPath())
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("stored %q %v", got, err)
	}
}

func TestDownloadRefusesAnUnknownGrantModeAndARollbackTicket(t *testing.T) {
	payload := tpPayload(100)
	it, tk := tpStageItem(t, payload, nil)
	src := &tpGrantSource{grant: protocol.PatchDownloadGrant{Mode: "ftp", URL: "ftp://x"}}
	if err := tpDownloader(src).Fetch(context.Background(), it, tk, nil); err == nil {
		t.Error("an unknown grant mode was accepted")
	}
	tk.Operation = protocol.PatchOpRollback
	if err := tpDownloader(src).Fetch(context.Background(), it, tk, nil); err == nil {
		t.Error("a rollback ticket was downloaded")
	}
}

func TestRangeStartsAt(t *testing.T) {
	cases := []struct {
		h    string
		want int64
		ok   bool
	}{
		{"", 10, true},
		{"bytes 10-99/100", 10, true},
		{"bytes 0-99/100", 10, false},
		{"bytes */100", 10, false},
		{"items 10-99/100", 10, false},
		{"garbage", 10, false},
	}
	for _, c := range cases {
		if got := rangeStartsAt(c.h, c.want); got != c.ok {
			t.Errorf("rangeStartsAt(%q, %d) = %v, want %v", c.h, c.want, got, c.ok)
		}
	}
}

func TestFetchPresignedRejectsLinkLocalMetadata(t *testing.T) {
	d := &Downloader{AllowHTTP: true}
	for _, raw := range []string{
		"https://169.254.169.254/latest/meta-data",
		"http://[fe80::1]/obj",
		"https://0.0.0.0/obj",
		"https://metadata.google.internal/computeMetadata/v1/",
	} {
		if _, err := d.fetchPresigned(context.Background(), raw, 0); err == nil {
			t.Errorf("fetchPresigned(%q) succeeded, want error", raw)
		}
	}
}
