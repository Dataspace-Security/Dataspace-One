// Command dlp-server is the control plane: API, event ingest, and policy
// distribution.
//
// The API and ingest tiers are separate deployments of this binary, selected by
// -role, so they scale independently: a console outage must not stop ingestion,
// and an ingest backlog must not make the console unusable.
//
// M1 status: the API role serves health checks and the read endpoints in
// internal/server/api. Ingest and worker roles are not implemented.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/dataspace-security/dlp/internal/server/api"
	"github.com/dataspace-security/dlp/internal/server/auth"
	"github.com/dataspace-security/dlp/internal/server/store"
	"github.com/jackc/pgx/v5"
)

var version = "0.0.0-dev"

func main() {
	var (
		role         = flag.String("role", "api", "api | ingest | worker")
		tenancyMode  = flag.String("tenancy", "multi", "multi | single (single = private edition)")
		addr         = flag.String("addr", ":8443", "listen address")
		migrate      = flag.Bool("migrate", false, "apply migrations and exit")
		devPrincipal = flag.String("dev-principal", "",
			"DEVELOPMENT ONLY: authenticate every request as tenant-slug:email, using the token in DLP_DEV_TOKEN")
	)
	flag.Parse()

	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	if err := run(*role, *tenancyMode, *addr, *migrate, *devPrincipal, log); err != nil {
		log.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func run(role, tenancyMode, addr string, migrate bool, devPrincipal string, log *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if migrate {
		return runMigrations(ctx, log)
	}

	if role != "api" {
		return fmt.Errorf("role %q is not implemented yet; see docs/ROADMAP.md milestone M1", role)
	}

	db, err := store.Open(ctx, store.Config{
		AppURL:    os.Getenv("DLP_DATABASE_URL"),
		SystemURL: os.Getenv("DLP_SYSTEM_DATABASE_URL"),
	})
	if err != nil {
		return fmt.Errorf("open database (set DLP_DATABASE_URL): %w", err)
	}
	defer db.Close()

	verifier, err := buildVerifier(ctx, db, devPrincipal, log)
	if err != nil {
		return err
	}

	srv := &http.Server{
		Addr:              addr,
		Handler:           api.New(db, verifier, log),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}

	errc := make(chan error, 1)
	go func() {
		log.Info("listening", "addr", addr, "role", role, "tenancy", tenancyMode, "version", version)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errc <- err
		}
	}()

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		log.Info("shutting down")
		// Drain in-flight requests rather than cutting them off: an interrupted
		// write leaves an incident half-created.
		shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
		defer cancel()
		return srv.Shutdown(shutdownCtx)
	}
}

// buildVerifier defaults to rejecting everything. A control plane that starts
// with no identity provider configured must not serve tenant data to whoever
// asks; it serves health checks and 401s until it is configured properly.
func buildVerifier(ctx context.Context, db *store.DB, devPrincipal string, log *slog.Logger) (api.TokenVerifier, error) {
	if devPrincipal == "" {
		log.Warn("no identity provider configured; all authenticated endpoints will return 401")
		return auth.Disabled{}, nil
	}

	token := os.Getenv("DLP_DEV_TOKEN")
	if token == "" {
		return nil, errors.New("-dev-principal requires DLP_DEV_TOKEN to be set")
	}

	verifier, err := auth.NewDevVerifier(ctx, db, devPrincipal, token)
	if err != nil {
		return nil, err
	}
	log.Warn("DEVELOPMENT AUTHENTICATION ENABLED: every request with the dev token acts as this principal",
		"principal", devPrincipal)
	return verifier, nil
}

// runMigrations connects as the migration role, which is not the role the server
// runs as: the request path has no DDL rights.
func runMigrations(ctx context.Context, log *slog.Logger) error {
	url := os.Getenv("DLP_MIGRATE_DATABASE_URL")
	if url == "" {
		return errors.New("set DLP_MIGRATE_DATABASE_URL to the dlp_migrate connection string")
	}

	conn, err := pgx.Connect(ctx, url)
	if err != nil {
		return fmt.Errorf("connect: %w", err)
	}
	defer conn.Close(ctx)

	if err := store.Migrate(ctx, conn); err != nil {
		return err
	}
	log.Info("migrations applied")
	return nil
}
