package main

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/dataspace-security/dssone/internal/objstore"
)

// buildObjectStore opens the configured object store, or returns nil when none
// is configured. "None" means no backend, directory or S3 setting was given at
// all; in that case nothing is created on disk and nothing is logged beyond a
// debug line, so the default deployment is unchanged.
//
// S3 credentials come only from the environment, through secretFrom, so the
// DLP_*_FILE form works and inline plus _FILE together is refused. They are
// never flags (visible in `ps`) and never logged.
func buildObjectStore(cfg config, log *slog.Logger) (objstore.Store, error) {
	if cfg.objectStoreBackend == "" && cfg.objectStoreDir == "" &&
		cfg.objectStoreS3Endpoint == "" && cfg.objectStoreS3Bucket == "" {
		log.Debug("object store not configured")
		return nil, nil
	}

	oc := objstore.Config{
		Backend: cfg.objectStoreBackend,
		Dir:     cfg.objectStoreDir,
		S3: objstore.S3Config{
			Endpoint:  cfg.objectStoreS3Endpoint,
			Region:    cfg.objectStoreS3Region,
			Bucket:    cfg.objectStoreS3Bucket,
			Prefix:    cfg.objectStoreS3Prefix,
			PathStyle: cfg.objectStoreS3PathStyle,
		},
	}
	if cfg.objectStoreBackend == objstore.BackendS3 {
		var err error
		if oc.S3.AccessKeyID, err = secretFrom("DLP_OBJECTSTORE_S3_ACCESS_KEY_ID"); err != nil {
			return nil, err
		}
		if oc.S3.SecretAccessKey, err = secretFrom("DLP_OBJECTSTORE_S3_SECRET_ACCESS_KEY"); err != nil {
			return nil, err
		}
		applyLinkedS3(&oc.S3)
	}

	store, err := objstore.Open(oc)
	if err != nil {
		return nil, err
	}
	if cfg.objectStoreBackend == objstore.BackendS3 && os.Getenv("DLP_OBJECTSTORE_S3_CREATE_BUCKET") == "true" {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		err := objstore.EnsureBucket(ctx, store)
		cancel()
		if err != nil {
			return nil, fmt.Errorf("create object store bucket: %w", err)
		}
	}
	backend := cfg.objectStoreBackend
	if backend == "" {
		backend = objstore.BackendFS
	}
	log.Info("object store", "backend", backend)
	return store, nil
}

// applyLinkedS3 fills what the DLP_OBJECTSTORE_S3_* variables leave empty from
// the standard names a platform sets when it links an S3-compatible service
// (Temps: AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, S3_ENDPOINT or
// BLOB_ENDPOINT, BLOB_REGION or AWS_REGION), so the credentials never have to
// be copied by hand. The DLP_ names win. Credentials are taken only as a pair
// and only when neither DLP_ credential is set, so a DLP_ key id is never
// matched with someone else's secret.
func applyLinkedS3(c *objstore.S3Config) {
	if c.AccessKeyID == "" && c.SecretAccessKey == "" {
		id, secret := os.Getenv("AWS_ACCESS_KEY_ID"), os.Getenv("AWS_SECRET_ACCESS_KEY")
		if id != "" && secret != "" {
			c.AccessKeyID, c.SecretAccessKey = id, secret
		}
	}
	c.Endpoint = cmp.Or(c.Endpoint, os.Getenv("S3_ENDPOINT"), os.Getenv("BLOB_ENDPOINT"))
	c.Region = cmp.Or(c.Region, os.Getenv("BLOB_REGION"), os.Getenv("AWS_REGION"))
}
