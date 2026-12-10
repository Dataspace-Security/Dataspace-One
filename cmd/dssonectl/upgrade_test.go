package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/storetest"
)

type shellCall struct {
	line string
	env  []string
}

func fakeShell(t *testing.T, outputs map[string]string) *[]shellCall {
	t.Helper()
	var calls []shellCall
	prev := runShell
	runShell = func(_ context.Context, line string, env []string, stdout io.Writer) error {
		calls = append(calls, shellCall{line, env})
		for prefix, out := range outputs {
			if strings.HasPrefix(line, prefix) {
				_, _ = io.WriteString(stdout, out)
			}
		}
		return nil
	}
	t.Cleanup(func() { runShell = prev })
	return &calls
}

// PRD 36: plan rehearses, apply takes the backup before touching the
// database and records it, a second plan has nothing pending, and rollback
// restores that backup and starts the previous image.
func TestUpgradeApplyBacksUpFirstAndRollbackRestoresIt(t *testing.T) {
	sc := storetest.NewScratch(t, "dssonectlupgrade")
	state := t.TempDir()
	calls := fakeShell(t, map[string]string{"dssone-server -backup": "backup created: 20261210-101500-abcd1234 (42 bytes)\n"})

	var out bytes.Buffer
	if err := upgradePlan([]string{"-database-url", sc.MigrateURL, "-dry-run=false"}, &out); err != nil {
		t.Fatalf("plan: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "ready:      yes") {
		t.Fatalf("plan output:\n%s", out.String())
	}

	out.Reset()
	err := upgradeApply([]string{"-database-url", sc.MigrateURL, "-dry-run=false", "-state-dir", state,
		"-backup-dir", "/srv/backups", "-compose-file", "/opt/dssone/compose.yml",
		"-from-version", "2026.11.1", "-to-version", "2026.12.2"}, &out)
	if err != nil {
		t.Fatalf("apply: %v\n%s", err, out.String())
	}
	if len(*calls) != 2 || !strings.HasPrefix((*calls)[0].line, "dssone-server -backup") ||
		!strings.Contains((*calls)[1].line, "up -d") || (*calls)[1].env[0] != "DSSONE_VERSION=2026.12.2" {
		t.Fatalf("commands = %+v", *calls)
	}
	path, err := newestRecord(state)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	var rec upgradeRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		t.Fatal(err)
	}
	if rec.State != "applied" || rec.BackupID != "20261210-101500-abcd1234" ||
		rec.BackupPath != filepath.Join("/srv/backups", "20261210-101500-abcd1234.sql.enc") || len(rec.Applied) == 0 {
		t.Fatalf("record = %+v", rec)
	}

	out.Reset()
	if err := upgradePlan([]string{"-database-url", sc.MigrateURL}, &out); err != nil || !strings.Contains(out.String(), "pending:    0") {
		t.Fatalf("plan after apply: %v\n%s", err, out.String())
	}

	// Rollback prints by default and runs nothing.
	*calls = nil
	out.Reset()
	if err := upgradeRollback([]string{"-state-dir", state}, &out); err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 0 || !strings.Contains(out.String(), "-backup-restore /srv/backups/20261210-101500-abcd1234.sql.enc") {
		t.Fatalf("dry rollback ran %d commands:\n%s", len(*calls), out.String())
	}
	if err := upgradeRollback([]string{"-state-dir", state, "-execute"}, &out); err == nil {
		t.Fatal("-execute without -recreate-cmd must refuse")
	}
	if err := upgradeRollback([]string{"-state-dir", state, "-execute", "-recreate-cmd", "recreate-db"}, &out); err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, c := range *calls {
		lines = append(lines, c.line)
	}
	want := []string{"stop server", "recreate-db", "dssone-server -backup-restore '/srv/backups/20261210-101500-abcd1234.sql.enc'", "up -d"}
	for i, w := range want {
		if i >= len(lines) || !strings.Contains(lines[i], w) {
			t.Fatalf("rollback commands = %q, want in order %q", lines, want)
		}
	}
	if (*calls)[3].env[0] != "DSSONE_VERSION=2026.11.1" {
		t.Fatalf("rollback must start the previous version: %v", (*calls)[3].env)
	}
	if err := upgradeRollback([]string{"-state-dir", state}, &out); err == nil {
		t.Fatal("a rolled-back upgrade must not roll back twice")
	}
}

func TestUpgradeApplyStopsWhenTheBackupFails(t *testing.T) {
	sc := storetest.NewScratch(t, "dssonectlnobackup")
	prev := runShell
	runShell = func(context.Context, string, []string, io.Writer) error { return io.ErrUnexpectedEOF }
	t.Cleanup(func() { runShell = prev })
	var out bytes.Buffer
	err := upgradeApply([]string{"-database-url", sc.MigrateURL, "-dry-run=false", "-state-dir", t.TempDir()}, &out)
	if err == nil || !strings.Contains(err.Error(), "nothing was changed") {
		t.Fatalf("apply without a backup = %v", err)
	}
	var out2 bytes.Buffer
	if err := upgradePlan([]string{"-database-url", sc.MigrateURL, "-dry-run=false"}, &out2); err != nil || strings.Contains(out2.String(), "pending:    0") {
		t.Fatalf("the database must be untouched: %v\n%s", err, out2.String())
	}
}

func TestSupportBundleFetchesAndVerifies(t *testing.T) {
	archive := []byte("PK-not-really-a-zip")
	sum := "1f2c6b1c35d5bb7f4b1d2b1a0b8f4e4f7c6a1d3e2b5c4a6f8e9d0c1b2a3f4e5d"
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer owner-key" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/support-bundles":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["consent"] != true || r.Header.Get("Idempotency-Key") == "" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"id":"b1"}`))
		case r.URL.Path == "/api/v1/support-bundles/b1":
			calls++
			state := "pending"
			if calls > 1 {
				state = "ready"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"state": state, "sha256": sum, "redactions": 3})
		case r.URL.Path == "/api/v1/support-bundles/b1/download":
			_, _ = w.Write(archive)
		}
	}))
	defer srv.Close()
	c := &bundleClient{base: srv.URL, token: "owner-key", http: srv.Client(), poll: 1}
	out := filepath.Join(t.TempDir(), "b.zip")
	var log bytes.Buffer
	err := c.fetch(context.Background(), []string{"versions"}, "ticket", out, 5e9, &log)
	if err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("a download whose hash differs from the server's must be refused, got %v", err)
	}
	if _, statErr := os.Stat(out); statErr == nil {
		t.Fatal("a mismatched download was written")
	}
}

func TestSupportBundleOfflineRedactsTheEnvFile(t *testing.T) {
	fakeShell(t, map[string]string{"docker compose": "server  running  user=alice@bank.example\n"})
	dir := t.TempDir()
	env := filepath.Join(dir, ".env")
	if err := os.WriteFile(env, []byte("DLP_SMTP_PASSWORD=hunter2\nDLP_SMTP_HOST=mail.bank.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "b.zip")
	var log bytes.Buffer
	if err := offlineBundle(context.Background(), []string{"versions", "config", "logs"}, env, "compose.yml", out, &log); err != nil {
		t.Fatal(err)
	}
	zr, err := zip.OpenReader(out)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	var all strings.Builder
	for _, f := range zr.File {
		r, _ := f.Open()
		b, _ := io.ReadAll(r)
		r.Close()
		all.Write(b)
	}
	if strings.Contains(all.String(), "hunter2") || strings.Contains(all.String(), "alice@bank.example") ||
		!strings.Contains(all.String(), "DLP_SMTP_HOST=mail.bank.example") {
		t.Fatalf("offline bundle:\n%s", all.String())
	}
}
