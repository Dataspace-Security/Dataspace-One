// Command dlp-server is the control plane: API, event ingest, and policy
// distribution.
//
// The API and ingest tiers are separate deployments of this binary, selected by
// -role, so they scale independently: a console outage must not stop ingestion,
// and an ingest backlog must not make the console unusable.
//
// The api role serves two listeners. They are separate because they
// authenticate differently: the console port authenticates humans through an
// identity provider, and the agent port authenticates endpoints with client
// certificates. On one listener, one of those would have to be optional on
// every route.
//
// M1 status: read endpoints, enrollment token management, and agent enrollment,
// renewal, and heartbeat. Ingest and worker roles are not implemented.
package main

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/dataspace-security/dlp/internal/server/agentapi"
	"github.com/dataspace-security/dlp/internal/server/api"
	"github.com/dataspace-security/dlp/internal/server/auth"
	"github.com/dataspace-security/dlp/internal/server/bundle"
	"github.com/dataspace-security/dlp/internal/server/enrollment"
	"github.com/dataspace-security/dlp/internal/server/ingest"
	"github.com/dataspace-security/dlp/internal/server/maintenance"
	"github.com/dataspace-security/dlp/internal/server/oidc"
	"github.com/dataspace-security/dlp/internal/server/pki"
	"github.com/dataspace-security/dlp/internal/server/simulate"
	"github.com/dataspace-security/dlp/internal/server/store"
	"github.com/jackc/pgx/v5"
)

var version = "0.0.0-dev"

type config struct {
	role         string
	tenancy      string
	addr         string
	agentAddr    string
	agentCert    string
	agentKey     string
	migrate      bool
	devPrincipal string
	consoleDir   string
	baseURL      string
}

func main() {
	var cfg config
	flag.StringVar(&cfg.role, "role", "api", "api | ingest | worker")
	flag.StringVar(&cfg.tenancy, "tenancy", "multi", "multi | single (single = private edition)")
	flag.StringVar(&cfg.addr, "addr", ":8443", "console API listen address")
	flag.StringVar(&cfg.agentAddr, "agent-addr", "", "agent mTLS listen address (empty disables the agent listener)")
	flag.StringVar(&cfg.agentCert, "agent-cert", "", "PEM certificate for the agent listener")
	flag.StringVar(&cfg.agentKey, "agent-key", "", "PEM private key for the agent listener")
	flag.BoolVar(&cfg.migrate, "migrate", false, "apply migrations and exit")
	flag.StringVar(&cfg.consoleDir, "console-dir", "", "serve the built console from this directory")
	flag.StringVar(&cfg.baseURL, "base-url", "",
		"this deployment's public origin, e.g. https://dlp.example.com — required for single sign-on")
	flag.StringVar(&cfg.devPrincipal, "dev-principal", "",
		"DEVELOPMENT ONLY: authenticate every console request as tenant-slug:email, using DLP_DEV_TOKEN")
	flag.Parse()

	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	if err := run(cfg, log); err != nil {
		log.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func run(cfg config, log *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if cfg.migrate {
		return runMigrations(ctx, log)
	}
	if cfg.role != "api" {
		return fmt.Errorf("role %q is not implemented yet; see docs/ROADMAP.md milestone M1", cfg.role)
	}

	db, err := store.Open(ctx, store.Config{
		AppURL:    os.Getenv("DLP_DATABASE_URL"),
		SystemURL: os.Getenv("DLP_SYSTEM_DATABASE_URL"),
	})
	if err != nil {
		return fmt.Errorf("open database (set DLP_DATABASE_URL): %w", err)
	}
	defer db.Close()

	enrollSvc, bundleSvc, err := buildEnrollment(db, log)
	if err != nil {
		return err
	}

	verifier, err := buildVerifier(ctx, db, cfg.devPrincipal, log)
	if err != nil {
		return err
	}

	// Background workers. Both are safe to run on every replica: the bundle
	// poller only fans out to its own waiters, and the quarantine sweep is a
	// single idempotent UPDATE.
	if bundleSvc != nil {
		go bundleSvc.Run(ctx, log)
	}
	go maintenance.RunQuarantineSweep(ctx, db, log)

	sealer, err := buildSealer()
	if err != nil {
		return err
	}

	var oidcSvc *oidc.Service
	switch {
	case sealer == nil:
		log.Warn("DLP_CA_KEK is not set; single sign-on is unavailable")
	case cfg.baseURL == "":
		log.Warn("-base-url is not set; single sign-on is unavailable (the redirect URI cannot be built)")
	default:
		oidcSvc = oidc.New(db, sealer, cfg.baseURL, time.Now)
		log.Info("single sign-on available", "redirect_uri", cfg.baseURL+oidc.RedirectPath)
	}

	simulateSvc := simulate.New(db, time.Now)

	consoleAPI := api.New(db, api.Options{
		Auth:            verifier,
		Enrollment:      enrollSvc,
		Bundles:         bundleSvc,
		OIDC:            oidcSvc,
		Simulate:        simulateSvc,
		Sealer:          sealer,
		DevTokenEnabled: cfg.devPrincipal != "",
		Log:             log,
	})

	var handler http.Handler = consoleAPI
	if cfg.consoleDir != "" {
		console, err := api.ConsoleHandler(cfg.consoleDir)
		if err != nil {
			return fmt.Errorf("serve console from %s: %w", cfg.consoleDir, err)
		}
		// The API owns its prefixes; everything else is the console's, because
		// the console router needs deep links to resolve.
		mux := http.NewServeMux()
		mux.Handle("/api/", consoleAPI)
		mux.Handle("/healthz", consoleAPI)
		mux.Handle("/readyz", consoleAPI)
		mux.Handle("/", console)
		handler = mux
		log.Info("serving console", "dir", cfg.consoleDir)
	}

	servers := []*http.Server{{
		Addr:              cfg.addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}}

	ingestSvc := ingest.New(db, time.Now)

	agentSrv, err := buildAgentListener(cfg, db, enrollSvc, bundleSvc, ingestSvc, log)
	if err != nil {
		return err
	}
	if agentSrv != nil {
		servers = append(servers, agentSrv)
	}

	errc := make(chan error, len(servers))
	for _, srv := range servers {
		go func(srv *http.Server) {
			kind := "console"
			if srv.TLSConfig != nil {
				kind = "agent-mtls"
			}
			log.Info("listening", "addr", srv.Addr, "listener", kind,
				"role", cfg.role, "tenancy", cfg.tenancy, "version", version)

			var err error
			if srv.TLSConfig != nil {
				// Certificates come from TLSConfig, so the file arguments are empty.
				err = srv.ListenAndServeTLS("", "")
			} else {
				err = srv.ListenAndServe()
			}
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				errc <- err
			}
		}(srv)
	}

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		log.Info("shutting down")
		// Drain in-flight requests rather than cutting them off: an interrupted
		// write leaves an incident half-created, or a certificate signed and
		// unrecorded.
		shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
		defer cancel()

		var firstErr error
		for _, srv := range servers {
			if err := srv.Shutdown(shutdownCtx); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		return firstErr
	}
}

// buildEnrollment returns nil when no key encryption key is configured. Without
// one there is nowhere safe to keep a tenant's CA private key, so the honest
// outcome is no enrollment rather than a key sealed under a default.
// buildSealer opens the key encryption key, or returns nil when there is none.
//
// One key protects every secret the platform holds at rest: tenant CA private
// keys, bundle signing keys, and IdP client secrets. Without it those features
// are off rather than sealed under a default, which would be worse than not
// offering them.
func buildSealer() (pki.Sealer, error) {
	encoded := os.Getenv("DLP_CA_KEK")
	if encoded == "" {
		return nil, nil
	}
	key, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("DLP_CA_KEK must be base64: %w", err)
	}
	return pki.NewAESSealer(key)
}

func buildEnrollment(db *store.DB, log *slog.Logger) (*enrollment.Service, *bundle.Service, error) {
	sealer, err := buildSealer()
	if err != nil {
		return nil, nil, err
	}
	if sealer == nil {
		log.Warn("DLP_CA_KEK is not set; agent enrollment and policy distribution are disabled")
		return nil, nil, nil
	}

	enrollSvc := enrollment.New(db, sealer, time.Now)
	bundleSvc := bundle.New(db, sealer, time.Now)
	// So an enrolling agent receives the key it will pin for bundle
	// verification, over the connection the enrollment token authenticated.
	enrollSvc.SetSigningKeyProvider(bundleSvc)

	return enrollSvc, bundleSvc, nil
}

func buildAgentListener(cfg config, db *store.DB, svc *enrollment.Service,
	bundles *bundle.Service, events *ingest.Service, log *slog.Logger) (*http.Server, error) {
	if cfg.agentAddr == "" {
		return nil, nil
	}
	if svc == nil {
		return nil, errors.New("-agent-addr requires DLP_CA_KEK to be set")
	}
	if cfg.agentCert == "" || cfg.agentKey == "" {
		return nil, errors.New("-agent-addr requires -agent-cert and -agent-key")
	}

	serverCert, err := tls.LoadX509KeyPair(cfg.agentCert, cfg.agentKey)
	if err != nil {
		return nil, fmt.Errorf("load agent listener certificate: %w", err)
	}

	handler := agentapi.New(svc, bundles, events, db, log)
	return &http.Server{
		Addr:              cfg.agentAddr,
		Handler:           handler,
		TLSConfig:         handler.TLSConfig(serverCert),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		// Agents long-poll for policy, so this must exceed the poll timeout.
		IdleTimeout: 10 * time.Minute,
	}, nil
}

// buildVerifier defaults to rejecting everything. A control plane that starts
// with no identity provider configured must not serve tenant data to whoever
// asks; it serves health checks and 401s until it is configured properly.
func buildVerifier(ctx context.Context, db *store.DB, devPrincipal string, log *slog.Logger) (api.TokenVerifier, error) {
	if devPrincipal == "" {
		log.Warn("no identity provider configured; all authenticated console endpoints will return 401")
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
