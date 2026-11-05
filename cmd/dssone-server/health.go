package main

import (
	"context"
	"net/http"

	"github.com/dataspace-security/dssone/internal/server/store"
)

// healthHandler is the role-agnostic liveness/readiness probe. The console api
// package carries its own /healthz and /readyz (internal/server/api/handlers.go),
// but an ingest-only process never builds that mux, so it needs its own probe on
// its primary listener for the container healthcheck (-health-check=.../readyz)
// to work exactly as it does for api and combined.
//
// Liveness is always 200: the process is answering HTTP. Readiness is a Postgres
// ping, mirroring api.handleReadyz, so "ready" means the same thing everywhere --
// a database blip drains traffic rather than restarting the process.
func healthHandler(ready func(context.Context) error) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		if err := ready(r.Context()); err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	return mux
}

// dbReadyProbe is the readiness predicate for a process backed by the store:
// can the request-path pool reach Postgres right now. The same predicate the
// console probe uses (db.AppPool().Ping).
func dbReadyProbe(db *store.DB) func(context.Context) error {
	return func(ctx context.Context) error {
		return db.AppPool().Ping(ctx)
	}
}
