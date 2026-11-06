package main

import (
	"log/slog"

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
	}

	store, err := objstore.Open(oc)
	if err != nil {
		return nil, err
	}
	backend := cfg.objectStoreBackend
	if backend == "" {
		backend = objstore.BackendFS
	}
	log.Info("object store", "backend", backend)
	return store, nil
}
