package main

import (
	"github.com/dataspace-security/dssone/internal/objstore"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestBuildObjectStoreUnsetOpensNothing(t *testing.T) {
	dir := t.TempDir()
	// Run from an empty directory and confirm nothing is created in it.
	t.Chdir(dir)
	st, err := buildObjectStore(config{}, quietLog())
	if err != nil || st != nil {
		t.Fatalf("unset config: store=%v err=%v, want nil, nil", st, err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 0 {
		t.Fatalf("unset config created %d entries", len(entries))
	}
}

func TestBuildObjectStoreFS(t *testing.T) {
	root := filepath.Join(t.TempDir(), "objects")
	st, err := buildObjectStore(config{objectStoreBackend: "fs", objectStoreDir: root}, quietLog())
	if err != nil || st == nil {
		t.Fatalf("fs: store=%v err=%v", st, err)
	}
	if _, err := os.Stat(root); err != nil {
		t.Fatalf("fs root not created: %v", err)
	}
}

func TestBuildObjectStoreS3SecretConflict(t *testing.T) {
	t.Setenv("DLP_OBJECTSTORE_S3_ACCESS_KEY_ID", "inline")
	t.Setenv("DLP_OBJECTSTORE_S3_ACCESS_KEY_ID_FILE", filepath.Join(t.TempDir(), "k"))
	_, err := buildObjectStore(config{objectStoreBackend: "s3"}, quietLog())
	if err == nil || !strings.Contains(err.Error(), "DLP_OBJECTSTORE_S3_ACCESS_KEY_ID") {
		t.Fatalf("want conflict error naming the variable, got %v", err)
	}
}

func TestBuildObjectStoreS3SecretFromFile(t *testing.T) {
	d := t.TempDir()
	idFile := filepath.Join(d, "id")
	secretFile := filepath.Join(d, "secret")
	if err := os.WriteFile(idFile, []byte("AKID\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secretFile, []byte("s3cr3t\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DLP_OBJECTSTORE_S3_ACCESS_KEY_ID_FILE", idFile)
	t.Setenv("DLP_OBJECTSTORE_S3_SECRET_ACCESS_KEY_FILE", secretFile)
	st, err := buildObjectStore(config{
		objectStoreBackend:    "s3",
		objectStoreS3Endpoint: "http://127.0.0.1:9000",
		objectStoreS3Region:   "us-east-1",
		objectStoreS3Bucket:   "b",
	}, quietLog())
	if err != nil || st == nil {
		t.Fatalf("s3 from files: store=%v err=%v", st, err)
	}
}

// A platform that links an S3-compatible service (Temps) sets the standard
// names; the server uses them when its own are not set, and its own win.
func TestObjectStoreUsesLinkedServiceVariables(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "linked-id")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "linked-secret")
	t.Setenv("S3_ENDPOINT", "http://blob.internal:9000")
	t.Setenv("BLOB_REGION", "us-east-1")
	c := objstore.S3Config{}
	applyLinkedS3(&c)
	if c.AccessKeyID != "linked-id" || c.SecretAccessKey != "linked-secret" ||
		c.Endpoint != "http://blob.internal:9000" || c.Region != "us-east-1" {
		t.Fatalf("linked variables not applied: %+v", c)
	}
	c = objstore.S3Config{AccessKeyID: "own", Endpoint: "http://own:9000", Region: "eu-west-1"}
	applyLinkedS3(&c)
	if c.AccessKeyID != "own" || c.Endpoint != "http://own:9000" || c.Region != "eu-west-1" {
		t.Fatalf("DLP_ settings overridden: %+v", c)
	}
	// A DLP_ key id is never paired with the platform's secret.
	if c.SecretAccessKey != "" {
		t.Fatalf("secret mixed in from AWS_SECRET_ACCESS_KEY: %+v", c)
	}
	st, err := buildObjectStore(config{objectStoreBackend: "s3", objectStoreS3Bucket: "dssone"}, quietLog())
	if err != nil || st == nil {
		t.Fatalf("s3 from linked variables: store=%v err=%v", st, err)
	}
}
