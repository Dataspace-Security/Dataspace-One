package objstore

import (
	"fmt"
)

// DefaultDir is where the filesystem backend stores objects when no directory
// is configured.
const DefaultDir = "/var/lib/dssone/objects"

// Backend names accepted by Config.Backend.
const (
	BackendFS = "fs"
	BackendS3 = "s3"
)

// Config selects and configures a backend.
type Config struct {
	// Backend is "", "fs" or "s3". Empty means fs.
	Backend string
	// Dir is the filesystem root; empty means DefaultDir.
	Dir string
	S3  S3Config
}

// Open builds the configured Store. Errors name the environment variable an
// operator has to set, because that is what they will grep for.
func Open(cfg Config) (Store, error) {
	switch cfg.Backend {
	case "", BackendFS:
		dir := cfg.Dir
		if dir == "" {
			dir = DefaultDir
		}
		return NewFS(dir)
	case BackendS3:
		switch {
		case cfg.S3.Bucket == "":
			return nil, fmt.Errorf("objstore: backend s3 needs a bucket (set DLP_OBJECTSTORE_S3_BUCKET)")
		case cfg.S3.Region == "":
			return nil, fmt.Errorf("objstore: backend s3 needs a region (set DLP_OBJECTSTORE_S3_REGION)")
		case cfg.S3.AccessKeyID == "":
			return nil, fmt.Errorf("objstore: backend s3 needs an access key id (set DLP_OBJECTSTORE_S3_ACCESS_KEY_ID or DLP_OBJECTSTORE_S3_ACCESS_KEY_ID_FILE)")
		case cfg.S3.SecretAccessKey == "":
			return nil, fmt.Errorf("objstore: backend s3 needs a secret access key (set DLP_OBJECTSTORE_S3_SECRET_ACCESS_KEY or DLP_OBJECTSTORE_S3_SECRET_ACCESS_KEY_FILE)")
		}
		return NewS3(cfg.S3)
	default:
		return nil, fmt.Errorf("objstore: unknown backend %q (valid: %s, %s)", cfg.Backend, BackendFS, BackendS3)
	}
}
