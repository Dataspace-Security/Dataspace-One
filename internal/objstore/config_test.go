package objstore

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOpenDefaultsToFS(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "objs")
	s, err := Open(Config{Dir: dir}) // Backend unset
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s.(*fsStore); !ok {
		t.Fatalf("got %T, want *fsStore", s)
	}
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("root not created: %v", err)
	}
}

func TestOpenS3MissingFields(t *testing.T) {
	full := S3Config{Bucket: "b", Region: "r", AccessKeyID: "id", SecretAccessKey: "sec"}
	cases := []struct {
		name   string
		mutate func(*S3Config)
		want   string
	}{
		{"bucket", func(c *S3Config) { c.Bucket = "" }, "DLP_OBJECTSTORE_S3_BUCKET"},
		{"region", func(c *S3Config) { c.Region = "" }, "DLP_OBJECTSTORE_S3_REGION"},
		// The original wording names the inline variable AND the _FILE form.
		{"key id", func(c *S3Config) { c.AccessKeyID = "" }, "(set DLP_OBJECTSTORE_S3_ACCESS_KEY_ID or DLP_OBJECTSTORE_S3_ACCESS_KEY_ID_FILE)"},
		{"secret", func(c *S3Config) { c.SecretAccessKey = "" }, "(set DLP_OBJECTSTORE_S3_SECRET_ACCESS_KEY or DLP_OBJECTSTORE_S3_SECRET_ACCESS_KEY_FILE)"},
	}
	for _, tc := range cases {
		c := full
		tc.mutate(&c)
		_, err := Open(Config{Backend: "s3", S3: c})
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want error naming %s", tc.name, err, tc.want)
		}
	}
	s, err := Open(Config{Backend: "s3", S3: full})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s.(*s3Store); !ok {
		t.Fatalf("got %T, want *s3Store", s)
	}
}

func TestOpenUnknownBackend(t *testing.T) {
	_, err := Open(Config{Backend: "gcs"})
	if err == nil || !strings.Contains(err.Error(), "fs") || !strings.Contains(err.Error(), "s3") {
		t.Fatalf("got %v, want error listing valid backends", err)
	}
}
