package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/dataspace-security/dssone/internal/objstore"
	"github.com/dataspace-security/dssone/internal/server/lake"
	"github.com/dataspace-security/dssone/internal/server/metrics"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/supervise"
	"github.com/google/uuid"
)

// validateLakeConfig refuses configurations the log lake cannot run under.
//
// The mode is checked even when the lake is disabled: a typo in -lake-mode that
// is only discovered the day someone turns the lake on is a typo that has been
// sitting in a manifest for months.
//
// Why Postgres events stay authoritative in mirror mode (the default): the
// console, incident correlation, SIEM cursors and the compliance probes all
// read the events table, and the lake is a scan-only cold copy. Mirroring adds
// retention length and cheap export without changing what any of those see, and
// an object-store outage then costs lake records, never ingest. Tiered mode
// trades that away on purpose and is opt-in for that reason.
func validateLakeConfig(cfg config, objs objstore.Store, log *slog.Logger) error {
	switch cfg.lakeMode {
	case lake.ModeMirror, lake.ModeTiered:
	default:
		return fmt.Errorf("-lake-mode / DLP_LAKE_MODE %q is not valid (use %q or %q)",
			cfg.lakeMode, lake.ModeMirror, lake.ModeTiered)
	}
	if !cfg.lakeEnabled {
		return nil
	}
	if objs == nil {
		return fmt.Errorf("-lake-enabled / DLP_LAKE_ENABLED needs an object store: " +
			"set DLP_OBJECTSTORE_BACKEND (fs or s3) and its settings")
	}
	// buildObjectStore opens the filesystem when only S3 settings are present
	// and no backend is named. For evidence that is a surprise; for a lake it
	// would quietly write an S3 deployment's logs to local disk.
	if cfg.objectStoreBackend == "" && (cfg.objectStoreS3Bucket != "" || cfg.objectStoreS3Endpoint != "") {
		return fmt.Errorf("-lake-enabled with S3 settings but no backend: " +
			"set DLP_OBJECTSTORE_BACKEND=s3 so the lake does not fall back to the local filesystem")
	}
	if cfg.lakeMode == lake.ModeTiered && cfg.tenancy == "single" {
		log.Warn("lake tiered mode: allow and log events are stored only in the lake, "+
			"so the console's event counts exclude them", "tenancy", cfg.tenancy)
	}
	return nil
}

// resolveActivityArchive turns the activity archive on by default wherever
// an object store is configured, so the console's All activity page shows
// each day's records and not only its counts. Naming it, by flag or by
// DLP_ACTIVITY_ARCHIVE (true or false), always wins; with no object store
// there is nothing to write to and it stays off, as before. An S3 setting
// without a named backend is left to validateActivityConfig's own check only
// when the archive was asked for: it is not switched on behind the
// operator's back, because the object store would open on local disk.
func resolveActivityArchive(cfg *config, objs objstore.Store, log *slog.Logger) {
	named := false
	if _, ok := os.LookupEnv("DLP_ACTIVITY_ARCHIVE"); ok {
		named = true
	}
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "activity-archive" {
			named = true
		}
	})
	if named || cfg.activityArchive || objs == nil {
		return
	}
	if cfg.objectStoreBackend == "" && (cfg.objectStoreS3Bucket != "" || cfg.objectStoreS3Endpoint != "") {
		return
	}
	cfg.activityArchive = true
	log.Info("activity archive on: an object store is configured (set DLP_ACTIVITY_ARCHIVE=false to turn it off)")
}

// validateActivityConfig refuses -activity-archive without an object store,
// and an S3 deployment that would fall back to local disk, for the lake's
// reasons: the archive is the system of record for a year of activity.
func validateActivityConfig(cfg config, objs objstore.Store) error {
	if !cfg.activityArchive {
		return nil
	}
	if objs == nil {
		return fmt.Errorf("-activity-archive / DLP_ACTIVITY_ARCHIVE needs an object store: " +
			"set DLP_OBJECTSTORE_BACKEND (fs or s3) and its settings")
	}
	if cfg.objectStoreBackend == "" && (cfg.objectStoreS3Bucket != "" || cfg.objectStoreS3Endpoint != "") {
		return fmt.Errorf("-activity-archive with S3 settings but no backend: " +
			"set DLP_OBJECTSTORE_BACKEND=s3 so the archive does not fall back to the local filesystem")
	}
	return nil
}

// lakeNode is the node name embedded in object keys: the flag, else the host.
func lakeNode(cfg config) string {
	if cfg.lakeNodeID != "" {
		return cfg.lakeNodeID
	}
	if h, err := os.Hostname(); err == nil && h != "" {
		return h
	}
	return "node"
}

// startLakeSink builds the sink and runs it until the returned stop function is
// called. It runs under its own context, not the server's: the sink must keep
// accepting records until the listeners have drained, and only then flush, or a
// request still in flight at shutdown would be refused by an already-closed
// sink.
func startLakeSink(cfg config, objs objstore.Store, residencyPin func(context.Context, uuid.UUID) (string, error), log *slog.Logger, reg *metrics.Registry) (*lake.Sink, func()) {
	// F1: refuse lake writes for a tenant pinned to a region this deployment
	// does not serve.
	pins := objstore.NewPinGuard(cfg.region, residencyPin, 0)
	sink := lake.NewSink(objs, lakeNode(cfg), lake.Options{Registry: reg, Log: log, Residency: pins})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		supervise.Loop(ctx, log, reg, "lake_sink", sink.Run)
	}()
	stop := func() {
		cancel()
		select {
		case <-done:
		case <-time.After(30 * time.Second):
			log.Warn("lake sink did not finish its shutdown flush in time")
		}
	}
	return sink, stop
}

// lakeAudit adapts the store's audit append to the lake sweeper's callback.
func lakeAudit(db *store.DB) func(ctx context.Context, e store.AuditEntry) error {
	return func(ctx context.Context, e store.AuditEntry) error {
		_, err := db.AppendAudit(ctx, e)
		return err
	}
}
