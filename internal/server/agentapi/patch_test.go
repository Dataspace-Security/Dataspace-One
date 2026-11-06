package agentapi

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/objstore"
	patchsvc "github.com/dataspace-security/dssone/internal/server/patch"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// fakePatchDist is a PatchDistributor that records what the handler passed it.
type fakePatchDist struct {
	grant     patchsvc.DownloadGrant
	err       error
	body      io.ReadCloser
	info      objstore.ObjectInfo
	sha       string
	gotTenant uuid.UUID
	gotDevice uuid.UUID
	gotDep    string
	gotPkg    string
}

func (f *fakePatchDist) AuthorizeDownload(_ context.Context, tenantID, deviceID uuid.UUID, dep, pkg string) (patchsvc.DownloadGrant, error) {
	f.gotTenant, f.gotDevice, f.gotDep, f.gotPkg = tenantID, deviceID, dep, pkg
	return f.grant, f.err
}

func (f *fakePatchDist) OpenContent(_ context.Context, tenantID, deviceID uuid.UUID, dep, pkg string) (io.ReadCloser, objstore.ObjectInfo, string, error) {
	f.gotTenant, f.gotDevice, f.gotDep, f.gotPkg = tenantID, deviceID, dep, pkg
	if f.err != nil {
		return nil, objstore.ObjectInfo{}, "", f.err
	}
	return f.body, f.info, f.sha, nil
}

func patchTestServer(p PatchDistributor) *Server {
	s := &Server{mux: http.NewServeMux(), log: slog.New(slog.DiscardHandler)}
	s.register()
	if p != nil {
		s.SetPatch(p)
	}
	return s
}

func asDevice(r *http.Request, d tenancy.Device) *http.Request {
	return r.WithContext(tenancy.WithDevice(r.Context(), d))
}

func testDevice() tenancy.Device {
	return tenancy.Device{TenantID: uuid.New(), DeviceID: uuid.New()}
}

func TestPatchRoutesRejectUnauthenticatedCallers(t *testing.T) {
	s := patchTestServer(&fakePatchDist{})
	for _, c := range []struct{ method, path, body string }{
		{"POST", patchDownloadPath, `{"deployment_id":"d","package_id":"p"}`},
		{"GET", "/api/agent/v1/patch/content/d/p", ""},
	} {
		req := httptest.NewRequest(c.method, c.path, strings.NewReader(c.body))
		req.TLS = &tls.ConnectionState{}
		rec := httptest.NewRecorder()
		s.mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s %s = %d, want 401", c.method, c.path, rec.Code)
		}
	}
}

func TestPatchHandlersAnswer503WhenNotConfigured(t *testing.T) {
	s := patchTestServer(nil)
	dev := testDevice()

	req := asDevice(httptest.NewRequest("POST", patchDownloadPath, strings.NewReader(`{}`)), dev)
	rec := httptest.NewRecorder()
	s.handlePatchDownload(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("download = %d, want 503", rec.Code)
	}

	req = asDevice(httptest.NewRequest("GET", "/x", nil), dev)
	req.SetPathValue("deployment", "d")
	req.SetPathValue("package", "p")
	rec = httptest.NewRecorder()
	s.handlePatchContent(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("content = %d, want 503", rec.Code)
	}
}

func TestPatchDownloadUsesCertificateIdentityAndMapsErrors(t *testing.T) {
	dev := testDevice()
	cases := []struct {
		name string
		err  error
		want int
	}{
		{"ok", nil, http.StatusOK},
		{"unrelated error", errors.New("boom"), http.StatusInternalServerError},
		{"wrong device or unknown", patchsvc.ErrNotFound, http.StatusNotFound},
		{"revoked package", patchsvc.ErrForbidden, http.StatusForbidden},
		{"no object store", patchsvc.ErrObjectsNotConfigured, http.StatusServiceUnavailable},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fake := &fakePatchDist{err: c.err, grant: patchsvc.DownloadGrant{Mode: patchsvc.GrantPresigned, URL: "https://o/k", SHA256: "abc", Size: 3, ExpiresAt: time.Now()}}
			s := patchTestServer(fake)
			// The body tries to impersonate: extra fields must be ignored.
			body := `{"deployment_id":"d-1","package_id":"pkg-1","device_id":"` + uuid.NewString() + `","sha256":"evil"}`
			rec := httptest.NewRecorder()
			s.handlePatchDownload(rec, asDevice(httptest.NewRequest("POST", patchDownloadPath, strings.NewReader(body)), dev))
			if rec.Code != c.want {
				t.Fatalf("status = %d, want %d (%s)", rec.Code, c.want, rec.Body.String())
			}
			if fake.gotTenant != dev.TenantID || fake.gotDevice != dev.DeviceID || fake.gotDep != "d-1" || fake.gotPkg != "pkg-1" {
				t.Fatalf("service saw tenant=%s device=%s dep=%s pkg=%s; identity must come from the certificate", fake.gotTenant, fake.gotDevice, fake.gotDep, fake.gotPkg)
			}
			if c.want == http.StatusOK {
				var g patchsvc.DownloadGrant
				if err := json.Unmarshal(rec.Body.Bytes(), &g); err != nil || g.Mode != patchsvc.GrantPresigned || g.URL != "https://o/k" {
					t.Fatalf("grant = %+v, err %v", g, err)
				}
			}
		})
	}
}

func TestPatchDownloadRejectsMissingIDs(t *testing.T) {
	s := patchTestServer(&fakePatchDist{})
	rec := httptest.NewRecorder()
	s.handlePatchDownload(rec, asDevice(httptest.NewRequest("POST", patchDownloadPath, strings.NewReader(`{"deployment_id":"d"}`)), testDevice()))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
}

func TestPatchContentStreamHeadersAndErrors(t *testing.T) {
	dev := testDevice()
	content := "0123456789"

	serve := func(fake *fakePatchDist, rangeHdr string) *httptest.ResponseRecorder {
		s := patchTestServer(fake)
		req := asDevice(httptest.NewRequest("GET", "/api/agent/v1/patch/content/d-1/pkg-1", nil), dev)
		req.SetPathValue("deployment", "d-1")
		req.SetPathValue("package", "pkg-1")
		if rangeHdr != "" {
			req.Header.Set("Range", rangeHdr)
		}
		rec := httptest.NewRecorder()
		s.handlePatchContent(rec, req)
		return rec
	}

	// io.NopCloser hides Seek, like an S3 body: whole-body path, locked-down headers.
	rec := serve(&fakePatchDist{body: io.NopCloser(strings.NewReader(content)), info: objstore.ObjectInfo{Size: int64(len(content))}, sha: "abc"}, "")
	if rec.Code != http.StatusOK || rec.Body.String() != content {
		t.Fatalf("stream = %d %q", rec.Code, rec.Body.String())
	}
	for k, want := range map[string]string{
		"Content-Type": "application/octet-stream", "X-Content-Type-Options": "nosniff",
		"Cache-Control": "no-store", "ETag": `"abc"`, "Content-Length": "10",
	} {
		if got := rec.Header().Get(k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}

	// A seekable backend (the fs *os.File) supports Range.
	seek := &seekCloser{Reader: strings.NewReader(content)}
	rec = serve(&fakePatchDist{body: seek, info: objstore.ObjectInfo{Size: int64(len(content))}, sha: "abc"}, "bytes=2-4")
	if rec.Code != http.StatusPartialContent || rec.Body.String() != "234" {
		t.Fatalf("range = %d %q, want 206 \"234\"", rec.Code, rec.Body.String())
	}

	for err, want := range map[error]int{
		patchsvc.ErrNotFound:  http.StatusNotFound,
		patchsvc.ErrForbidden: http.StatusForbidden,
	} {
		if rec := serve(&fakePatchDist{err: err}, ""); rec.Code != want {
			t.Errorf("%v = %d, want %d", err, rec.Code, want)
		}
	}
}

// seekCloser is a seekable body, like an *os.File from the fs backend.
type seekCloser struct{ *strings.Reader }

func (seekCloser) Close() error { return nil }
