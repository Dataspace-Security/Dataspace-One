package main

import (
	"io"
	"log/slog"
	"testing"

	"github.com/dataspace-security/dssone/internal/objstore"
)

// The activity archive is on whenever an object store is configured, so the
// console's All activity page shows records; naming it, either way, wins.
func TestActivityArchiveDefaultsOnWithAnObjectStore(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	store, err := objstore.NewFS(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	t.Run("a store and nothing said: on", func(t *testing.T) {
		cfg := config{}
		resolveActivityArchive(&cfg, store, log)
		if !cfg.activityArchive {
			t.Fatal("the archive should be on when an object store is configured")
		}
	})
	t.Run("no store: stays off, and is not an error", func(t *testing.T) {
		cfg := config{}
		resolveActivityArchive(&cfg, nil, log)
		if cfg.activityArchive {
			t.Fatal("there is nothing to archive to")
		}
		if err := validateActivityConfig(cfg, nil); err != nil {
			t.Fatalf("an unset archive without a store must not refuse to start: %v", err)
		}
	})
	t.Run("named false: off", func(t *testing.T) {
		t.Setenv("DLP_ACTIVITY_ARCHIVE", "false")
		cfg := config{}
		resolveActivityArchive(&cfg, store, log)
		if cfg.activityArchive {
			t.Fatal("DLP_ACTIVITY_ARCHIVE=false must keep it off")
		}
	})
	t.Run("S3 settings without a backend: left alone", func(t *testing.T) {
		cfg := config{objectStoreS3Bucket: "b"}
		resolveActivityArchive(&cfg, store, log)
		if cfg.activityArchive {
			t.Fatal("it must not switch on when the store would open on local disk by accident")
		}
	})
}
