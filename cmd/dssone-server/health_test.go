package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHealthHandlerLiveness(t *testing.T) {
	h := healthHandler(func(context.Context) error { return nil })

	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /healthz = %d, want %d", rec.Code, http.StatusOK)
	}
}

func TestHealthHandlerReadiness(t *testing.T) {
	cases := []struct {
		name  string
		ready func(context.Context) error
		want  int
	}{
		{name: "db reachable", ready: func(context.Context) error { return nil }, want: http.StatusOK},
		{name: "db unreachable", ready: func(context.Context) error { return errors.New("pool closed") }, want: http.StatusServiceUnavailable},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := healthHandler(tc.ready)

			req := httptest.NewRequest(http.MethodGet, "/readyz", nil)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			if rec.Code != tc.want {
				t.Fatalf("GET /readyz = %d, want %d", rec.Code, tc.want)
			}
		})
	}
}
