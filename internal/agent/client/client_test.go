package client

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

func TestParseRetryAfter(t *testing.T) {
	now := time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC)
	tests := []struct {
		name string
		in   string
		want time.Duration
	}{
		{"empty", "", 0},
		{"seconds", "30", 30 * time.Second},
		{"seconds with spaces", "  7 ", 7 * time.Second},
		{"zero", "0", 0},
		{"negative seconds", "-5", 0},
		{"http date in the future", now.Add(90 * time.Second).Format(http.TimeFormat), 90 * time.Second},
		{"http date in the past", now.Add(-time.Hour).Format(http.TimeFormat), 0},
		{"garbage", "soon", 0},
		{"clamped seconds", "99999", 15 * time.Minute},
		{"clamped overflowing seconds", "9223372036854775807", 15 * time.Minute},
		{"clamped http date", now.Add(48 * time.Hour).Format(http.TimeFormat), 15 * time.Minute},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := parseRetryAfter(tt.in, now); got != tt.want {
				t.Errorf("parseRetryAfter(%q) = %s, want %s", tt.in, got, tt.want)
			}
		})
	}
}

// testClient points a Client at a plain-HTTP test server; the TLS layer is not
// what these tests are about.
func testClient(t *testing.T, h http.HandlerFunc) *Client {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	base, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return &Client{base: base, http: srv.Client()}
}

func TestUploadReportsARateLimitWithItsHint(t *testing.T) {
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "42")
		http.Error(w, "slow down", http.StatusTooManyRequests)
	})

	_, err := c.Upload(context.Background(), protocol.EventBatch{})
	var limited *RateLimitedError
	if !errors.As(err, &limited) {
		t.Fatalf("Upload error = %v, want *RateLimitedError", err)
	}
	if limited.RetryAfter != 42*time.Second {
		t.Errorf("RetryAfter = %s, want 42s", limited.RetryAfter)
	}
	if errors.Is(err, ErrUnauthorized) {
		t.Error("a 429 must not look like an authorization failure")
	}
}

func TestUploadTurnsARetryAfterOnA200IntoBackpressure(t *testing.T) {
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "12")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(protocol.BatchAck{Accepted: []string{"e1"}})
	})

	ack, err := c.Upload(context.Background(), protocol.EventBatch{})
	if err != nil {
		t.Fatalf("Upload: %v", err)
	}
	if !ack.Backpressure || ack.RetryAfter != 12*time.Second {
		t.Errorf("ack = %+v, want Backpressure with RetryAfter 12s", ack)
	}
	if len(ack.Accepted) != 1 {
		t.Errorf("Accepted = %v, want the one event the server took", ack.Accepted)
	}
}

func TestUploadWithoutRetryAfterIsNotBackpressure(t *testing.T) {
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(protocol.BatchAck{Accepted: []string{"e1"}})
	})

	ack, err := c.Upload(context.Background(), protocol.EventBatch{})
	if err != nil {
		t.Fatalf("Upload: %v", err)
	}
	if ack.Backpressure || ack.RetryAfter != 0 {
		t.Errorf("ack = %+v, want no backpressure", ack)
	}
}

func TestUploadStillMapsForbiddenToUnauthorized(t *testing.T) {
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	})

	if _, err := c.Upload(context.Background(), protocol.EventBatch{}); !errors.Is(err, ErrUnauthorized) {
		t.Errorf("Upload error = %v, want ErrUnauthorized", err)
	}
}

// M10: a 400 is told apart from other refusals, so a caller can change the
// request rather than retry it as it is.
func TestIsBadRequestTellsA400Apart(t *testing.T) {
	for code, want := range map[int]bool{http.StatusBadRequest: true, http.StatusInternalServerError: false, http.StatusNotFound: false} {
		c := testClient(t, func(w http.ResponseWriter, r *http.Request) { http.Error(w, "unknown change kind", code) })
		err := c.PostFIM(context.Background(), protocol.FIMReport{})
		if err == nil || IsBadRequest(err) != want {
			t.Errorf("%d: err %v, IsBadRequest %v, want %v", code, err, IsBadRequest(err), want)
		}
	}
}
