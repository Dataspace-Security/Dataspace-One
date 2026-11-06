package client

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

func TestPatchSyncPostsAndDecodes(t *testing.T) {
	var got protocol.PatchSyncRequest
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/agent/v1/patch/sync" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Errorf("decode: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(protocol.PatchSyncResponse{Cancel: []string{"d-9"}})
	})

	resp, err := c.PatchSync(context.Background(), protocol.PatchSyncRequest{
		Hostname: "h1",
		Targets:  []protocol.PatchTargetReport{{DeploymentID: "d-1", PackageID: "p-1", State: "staged"}},
	})
	if err != nil {
		t.Fatalf("PatchSync: %v", err)
	}
	if len(resp.Cancel) != 1 || resp.Cancel[0] != "d-9" {
		t.Errorf("response = %+v", resp)
	}
	if got.Hostname != "h1" || len(got.Targets) != 1 || got.Targets[0].State != "staged" {
		t.Errorf("server saw %+v", got)
	}
}

func TestPatchSyncMapsUnauthorizedAndRateLimit(t *testing.T) {
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	})
	if _, err := c.PatchSync(context.Background(), protocol.PatchSyncRequest{}); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("401 = %v, want ErrUnauthorized", err)
	}

	c = testClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "9")
		w.WriteHeader(http.StatusTooManyRequests)
	})
	_, err := c.PatchSync(context.Background(), protocol.PatchSyncRequest{})
	var limited *RateLimitedError
	if !errors.As(err, &limited) || limited.RetryAfter != 9*time.Second {
		t.Fatalf("429 = %v, want RateLimitedError with 9s", err)
	}
}

func TestPatchDownloadGrant(t *testing.T) {
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		var req protocol.PatchDownloadRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if r.URL.Path != "/api/agent/v1/patch/download" || req.DeploymentID != "d-1" || req.PackageID != "p-1" {
			t.Errorf("unexpected request %s %+v", r.URL.Path, req)
		}
		_ = json.NewEncoder(w).Encode(protocol.PatchDownloadGrant{Mode: "stream", URL: "/x"})
	})
	g, err := c.PatchDownloadGrant(context.Background(), "d-1", "p-1")
	if err != nil || g.Mode != "stream" {
		t.Fatalf("grant = %+v, err = %v", g, err)
	}
}

func TestPatchDownloadGrantErrorTaxonomy(t *testing.T) {
	for _, tc := range []struct {
		status int
		want   error
	}{
		{http.StatusUnauthorized, ErrUnauthorized},
		{http.StatusForbidden, ErrPatchForbidden},
		{http.StatusNotFound, ErrPatchNotFound},
	} {
		c := testClient(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(tc.status) })
		_, err := c.PatchDownloadGrant(context.Background(), "d", "p")
		if !errors.Is(err, tc.want) {
			t.Errorf("status %d = %v, want %v", tc.status, err, tc.want)
		}
		// A refused grant is not a rejected certificate: the loop must keep going.
		if tc.status == http.StatusForbidden && errors.Is(err, ErrUnauthorized) {
			t.Error("403 on a grant must not look like ErrUnauthorized")
		}
	}
}

func TestPatchContentSendsRange(t *testing.T) {
	var gotRange, gotPath string
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotRange, gotPath = r.Header.Get("Range"), r.URL.Path
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write([]byte("tail"))
	})
	resp, err := c.PatchContent(context.Background(), "d-1", "p-1", 10)
	if err != nil {
		t.Fatalf("PatchContent: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "tail" || resp.StatusCode != http.StatusPartialContent {
		t.Errorf("status %d body %q", resp.StatusCode, body)
	}
	if gotRange != "bytes=10-" || gotPath != "/api/agent/v1/patch/content/d-1/p-1" {
		t.Errorf("range %q path %q", gotRange, gotPath)
	}
}

func TestPatchContentRefusalIsNotUnauthorized(t *testing.T) {
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusForbidden) })
	_, err := c.PatchContent(context.Background(), "d", "p", 0)
	if !errors.Is(err, ErrPatchForbidden) || errors.Is(err, ErrUnauthorized) {
		t.Fatalf("err = %v, want ErrPatchForbidden only", err)
	}
}
