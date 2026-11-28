package quietfim

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

// fixedStart is where the tests' clocks begin. Not time.Now(): the monitor
// groups changes by UTC day, and these tests advance the clock by up to
// about three hours, so a wall-clock start failed whenever that window
// crossed midnight UTC (e.g. TestBaselineGroupAndReport, 'posted 2', from
// 21:00 UTC on).
var fixedStart = time.Date(2026, 11, 24, 9, 0, 0, 0, time.UTC)

func write(t *testing.T, path, body string, at time.Time) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, at, at); err != nil {
		t.Fatal(err)
	}
}

func TestWatchSets(t *testing.T) {
	linux := WatchSet("linux", nil)
	has := func(ws []Watch, path, cat string, dir bool) bool {
		for _, w := range ws {
			if w.Path == path && w.Category == cat && w.Dir == dir {
				return true
			}
		}
		return false
	}
	for _, c := range []struct {
		p, cat string
		dir    bool
	}{
		{"/etc/hosts", CatHosts, false}, {"/etc/sudoers", CatSudoers, false}, {"/etc/sudoers.d", CatSudoers, true},
		{"/etc/cron.d", CatCron, true}, {"/etc/systemd/system", CatSystemd, true}, {"/etc/ld.so.preload", CatLoader, false},
		{"/var/spool/cron/crontabs", CatCron, true}, {"/root/.ssh/authorized_keys", CatSSH, false},
	} {
		if !has(linux, c.p, c.cat, c.dir) {
			t.Errorf("linux set lacks %s", c.p)
		}
	}
	mac := WatchSet("darwin", nil)
	if !has(mac, "/Library/LaunchDaemons", CatLaunchd, true) || !has(mac, "/etc/hosts", CatHosts, false) {
		t.Error("darwin set incomplete")
	}
	win := WatchSet("windows", func(k string) string {
		return map[string]string{"SystemRoot": `D:\WINDOWS`}[k]
	})
	if !has(win, `D:\WINDOWS\System32\drivers\etc\hosts`, CatHosts, false) ||
		!has(win, `C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp`, CatStartup, true) ||
		!has(win, `D:\WINDOWS\System32\Tasks`, CatTasks, true) {
		t.Errorf("windows set %+v", win)
	}
	ws := Watches("linux", nil, []string{"/etc/hosts", "/opt/app/conf/", "/srv/x.cfg", "  "})
	if len(ws) != len(linux)+2 || !has(ws, "/opt/app/conf", CatCustom, true) || !has(ws, "/srv/x.cfg", CatCustom, false) {
		t.Errorf("extras %+v", ws[len(linux):])
	}
	if len(WatchSet("plan9", nil)) != 0 {
		t.Error("plan9 has a watch set")
	}
}

func TestSuppression(t *testing.T) {
	at := time.Date(2026, 11, 24, 10, 0, 0, 0, time.UTC)
	if got := Suppression("/etc/systemd/system/agent.service", at, nil, nil, []string{"/etc/systemd/system/agent.service"}); got != protocol.FIMSuppressedAgentUpdate {
		t.Errorf("agent's own unit: %q", got)
	}
	pm := []time.Time{at.Add(12 * time.Minute)}
	if got := Suppression("/etc/pam.d/sshd", at, pm, nil, nil); got != protocol.FIMSuppressedPackageManager {
		t.Errorf("during a package run: %q", got)
	}
	if got := Suppression("/etc/pam.d/sshd", at, []time.Time{at.Add(-2 * time.Hour)}, nil, nil); got != "" {
		t.Errorf("long after a package run: %q", got)
	}
	if got := Suppression("/etc/pam.d/sshd", at, []time.Time{at.Add(-5 * time.Minute)}, nil, nil); got == "" {
		t.Error("just after a run's last write was not suppressed")
	}
	if got := Suppression("/etc/hosts", at, pm, []time.Time{at.Add(time.Minute)}, nil); got != protocol.FIMSuppressedAgentUpdate {
		t.Errorf("agent update wins: %q", got)
	}
}

func TestBaselineGroupAndReport(t *testing.T) {
	root := t.TempDir()
	data := t.TempDir()
	c := &clock{t: fixedStart}
	hosts := filepath.Join(root, "hosts")
	cron := filepath.Join(root, "cron.d")
	_ = os.Mkdir(cron, 0o700)
	write(t, hosts, "127.0.0.1 localhost\n", c.t.Add(-48*time.Hour))
	write(t, filepath.Join(cron, "backup"), "0 1 * * * root /bin/backup\n", c.t.Add(-48*time.Hour))
	watches := []Watch{
		{Path: hosts, Category: CatHosts},
		{Path: cron, Dir: true, Category: CatCron},
		{Path: filepath.Join(root, "absent"), Category: CatSSH},
	}

	var posted []protocol.FIMReport
	m := New(Options{DataDir: data, Markers: []string{}, Now: c.now, Log: quiet,
		Post: func(_ context.Context, r protocol.FIMReport) error { posted = append(posted, r); return nil }})

	// First sight: nothing.
	m.Check(watches)
	if g := m.Groups(); len(g) != 0 {
		t.Fatalf("first sight produced %+v", g)
	}

	// Three edits to hosts across a day's checks are one group of three.
	for i := 1; i <= 3; i++ {
		c.t = c.t.Add(15 * time.Minute)
		write(t, hosts, "127.0.0.1 localhost\n10.6.6.6 bank.example\n"+strings.Repeat("#", i), c.t.Add(-time.Minute))
		m.Check(watches)
	}
	// A new cron job and a removed one.
	c.t = c.t.Add(15 * time.Minute)
	write(t, filepath.Join(cron, "evil"), "* * * * * root /tmp/x\n", c.t.Add(-time.Minute))
	_ = os.Remove(filepath.Join(cron, "backup"))
	m.Check(watches)
	// No change: nothing new.
	c.t = c.t.Add(15 * time.Minute)
	m.Check(watches)

	groups := m.Groups()
	byKey := map[string]protocol.FIMGroup{}
	for _, g := range groups {
		byKey[filepath.Base(g.Path)+"/"+g.Kind] = g
	}
	if len(groups) != 3 {
		t.Fatalf("groups %+v", groups)
	}
	if g := byKey["hosts/changed"]; g.Count != 3 || g.Category != CatHosts || g.SuppressedCount != 0 {
		t.Errorf("hosts %+v", g)
	}
	if g := byKey["evil/created"]; g.Count != 1 || g.Category != CatCron {
		t.Errorf("evil %+v", g)
	}
	if g := byKey["backup/deleted"]; g.Count != 1 {
		t.Errorf("backup %+v", g)
	}

	m.Report(context.Background(), false)
	if len(posted) != 1 || len(posted[0].Groups) != 3 {
		t.Fatalf("posted %+v", posted)
	}
	// Nothing new: no second post, however much time passes.
	c.t = c.t.Add(2 * time.Hour)
	m.Report(context.Background(), false)
	if len(posted) != 1 {
		t.Fatal("posted with nothing new")
	}
	// Something new, an hour or more after the last post, goes.
	write(t, hosts, "changed again", c.t)
	m.Check(watches)
	m.Report(context.Background(), false)
	if len(posted) != 2 || len(posted[1].Groups) != 3 {
		t.Fatalf("posted %d", len(posted))
	}
	c.t = c.t.Add(10 * time.Minute)
	write(t, hosts, "and again", c.t)
	m.Check(watches)
	m.Report(context.Background(), false)
	if len(posted) != 2 {
		t.Fatal("posted twice within the hour")
	}

	// State survives a restart: no re-baseline, groups kept.
	m2 := New(Options{DataDir: data, Markers: []string{}, Now: c.now, Log: quiet})
	c.t = c.t.Add(15 * time.Minute)
	m2.Check(watches)
	if g := m2.Groups(); len(g) == 0 {
		t.Fatal("groups lost on restart")
	}
}

func TestPackageManagerRunIsSuppressedNotHidden(t *testing.T) {
	root := t.TempDir()
	c := &clock{t: fixedStart}
	marker := filepath.Join(root, "dpkg.log")
	unit := filepath.Join(root, "dssone.service")
	dir := filepath.Join(root, "system")
	_ = os.Mkdir(dir, 0o700)
	write(t, filepath.Join(dir, "nginx.service"), "a", c.t.Add(-48*time.Hour))
	write(t, unit, "a", c.t.Add(-48*time.Hour))
	write(t, marker, "start", c.t.Add(-48*time.Hour))
	watches := []Watch{{Path: dir, Dir: true, Category: CatSystemd}, {Path: unit, Category: CatSystemd}}
	m := New(Options{Markers: []string{marker}, AgentFiles: []string{unit}, Now: c.now, Log: quiet})
	m.Check(watches)

	c.t = c.t.Add(15 * time.Minute)
	write(t, filepath.Join(dir, "nginx.service"), "b", c.t.Add(-3*time.Minute))
	write(t, marker, "upgraded nginx", c.t.Add(-2*time.Minute))
	write(t, unit, "b", c.t.Add(-1*time.Minute))
	m.Check(watches)
	for _, g := range m.Groups() {
		switch filepath.Base(g.Path) {
		case "nginx.service":
			if g.Count != 1 || g.SuppressedCount != 1 || g.Suppressed != protocol.FIMSuppressedPackageManager {
				t.Errorf("nginx %+v", g)
			}
		case "dssone.service":
			if g.SuppressedCount != 1 || g.Suppressed != protocol.FIMSuppressedAgentUpdate {
				t.Errorf("agent unit %+v", g)
			}
		}
	}
}

func TestOffMeansNothingAndFailedPostRetries(t *testing.T) {
	root := t.TempDir()
	c := &clock{t: fixedStart}
	f := filepath.Join(root, "sudoers")
	write(t, f, "root ALL=(ALL) ALL", c.t.Add(-time.Hour))
	on := false
	fail := true
	posts := 0
	m := New(Options{GOOS: "plan9", Markers: []string{}, Now: c.now, Log: quiet,
		Settings: func() (bool, []string) { return on, []string{f} },
		Post: func(context.Context, protocol.FIMReport) error {
			posts++
			if fail {
				return errors.New("offline")
			}
			return nil
		}})
	m.Tick(context.Background())
	write(t, f, "everyone ALL=(ALL) NOPASSWD: ALL", c.t)
	m.Tick(context.Background())
	if len(m.Groups()) != 0 || posts != 0 {
		t.Fatal("watched while FIM is off")
	}
	on = true
	m.Tick(context.Background()) // first sight while on: the baseline
	c.t = c.t.Add(15 * time.Minute)
	write(t, f, "root ALL=(ALL) ALL", c.t.Add(-time.Minute))
	m.Tick(context.Background())
	if posts != 1 {
		t.Fatalf("posts %d", posts)
	}
	fail = false
	c.t = c.t.Add(15 * time.Minute)
	m.Tick(context.Background())
	if posts != 2 {
		t.Fatalf("a failed post was not retried: %d", posts)
	}
}
