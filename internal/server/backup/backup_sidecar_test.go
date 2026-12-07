package backup

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

func TestSidecarRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "b1.sql.enc")
	if err := writeSidecar(p, "abcd", "ef01"); err != nil {
		t.Fatal(err)
	}
	sc, err := readSidecar(p)
	if err != nil || sc.Signature != "abcd" || sc.Checksum != "ef01" {
		t.Fatalf("got %+v, %v", sc, err)
	}
}

func TestPgCommandKeepsPasswordOutOfArgs(t *testing.T) {
	for _, u := range []string{
		"postgres://dlp:s3cret@db:5432/dlp?sslmode=require",
		"postgres://dlp@db/dlp?password=s3cret&sslmode=require",
	} {
		cmd, err := pgCommand(context.Background(), "psql", u, "-f", "-")
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(strings.Join(cmd.Args, " "), "s3cret") {
			t.Fatalf("password in args: %v", cmd.Args)
		}
		found := false
		for _, e := range cmd.Env {
			if e == "PGPASSWORD=s3cret" {
				found = true
			}
		}
		if !found {
			t.Fatalf("PGPASSWORD not set for %s", u)
		}
		if !strings.Contains(strings.Join(cmd.Args, " "), "db") {
			t.Fatalf("host lost: %v", cmd.Args)
		}
	}
}
