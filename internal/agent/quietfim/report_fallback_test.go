package quietfim

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

var errBadRequest = errors.New("400 unknown change kind")

// M10: a server older than the permissions kind refuses a whole report
// holding one. The monitor sends the rest once without them, and the report
// counts as sent, instead of retrying the same refused batch for days.
func TestAnOlderServerGetsTheReportWithoutPermissionChanges(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("permission bits are not meaningful on Windows")
	}
	dir := t.TempDir()
	sudoers := filepath.Join(dir, "sudoers")
	hosts := filepath.Join(dir, "hosts")
	c := &clock{t: fixedStart}
	write(t, sudoers, "root ALL=(ALL) ALL", c.t.Add(-time.Hour))
	write(t, hosts, "127.0.0.1 localhost", c.t.Add(-time.Hour))
	if err := os.Chmod(sudoers, 0o440); err != nil {
		t.Fatal(err)
	}

	var posts []protocol.FIMReport
	m := New(Options{
		DataDir: t.TempDir(), Now: c.now, Log: quiet, GOOS: "linux", Markers: []string{},
		Owner: func(fs.FileInfo) string { return "root" },
		Post: func(_ context.Context, r protocol.FIMReport) error {
			posts = append(posts, r)
			for _, g := range r.Groups {
				if g.Kind == protocol.FIMPermissions {
					return errBadRequest
				}
			}
			return nil
		},
		Refused: func(err error) bool { return errors.Is(err, errBadRequest) },
	})
	w := []Watch{{Path: sudoers, Category: CatSudoers}, {Path: hosts, Category: CatHosts}}
	m.Check(w) // baseline

	c.t = c.t.Add(15 * time.Minute)
	if err := os.Chmod(sudoers, 0o666); err != nil {
		t.Fatal(err)
	}
	write(t, hosts, "127.0.0.1 localhost\n10.6.6.6 bank.example", c.t.Add(-time.Minute))
	m.Check(w)
	m.Report(context.Background(), true)

	if len(posts) != 2 {
		t.Fatalf("%d posts, want the refused one and one without permissions", len(posts))
	}
	if find(posts[1].Groups, sudoers, protocol.FIMPermissions) != nil || find(posts[1].Groups, hosts, protocol.FIMChanged) == nil {
		t.Fatalf("fallback report = %+v", posts[1].Groups)
	}
	// Sent: nothing is due again until something changes.
	m.Report(context.Background(), true)
	if len(posts) != 2 {
		t.Errorf("the refused batch was retried: %d posts", len(posts))
	}
}
