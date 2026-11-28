package quietfim

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

func sum(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

func find(gs []protocol.FIMGroup, path, kind string) *protocol.FIMGroup {
	for i := range gs {
		if gs[i].Path == path && gs[i].Kind == kind {
			return &gs[i]
		}
	}
	return nil
}

// A watched path's options decide which kinds are reported, the detail
// carries the hashes either side, and a scanned path reports counts.
func TestRulesFilterKindsAndCarryDetail(t *testing.T) {
	dir := t.TempDir()
	payroll := filepath.Join(dir, "payroll")
	if err := os.Mkdir(payroll, 0o755); err != nil {
		t.Fatal(err)
	}
	ledger := filepath.Join(payroll, "march.csv")
	c := &clock{t: fixedStart}
	write(t, ledger, "a", c.t.Add(-time.Hour))

	scanned := 0
	m := New(Options{
		Now: c.now, Log: quiet, GOOS: "linux", Markers: []string{},
		Owner: func(fs.FileInfo) string { return "sanjay.b" },
		Scan: func(p string) []protocol.MatchSummary {
			scanned++
			return []protocol.MatchSummary{{Detector: "pan", Count: 41}}
		},
	})
	rules := []protocol.FIMWatch{{Path: payroll, Ops: []string{protocol.FIMOpModified, protocol.FIMOpCreated}, ScanSensitive: true}}
	w := []Watch{{Path: payroll, Dir: true, Category: CatCustom}}
	m.CheckWith(w, rules) // baseline

	c.t = c.t.Add(15 * time.Minute)
	write(t, ledger, "b", c.t.Add(-time.Minute))
	m.CheckWith(w, rules)
	g := find(m.Groups(), ledger, protocol.FIMChanged)
	if g == nil {
		t.Fatalf("modified file not reported: %+v", m.Groups())
	}
	if g.SHA256Before != sum("a") || g.SHA256After != sum("b") || g.Owner != "sanjay.b" {
		t.Fatalf("detail = %+v", g)
	}
	if len(g.Matches) != 1 || g.Matches[0].Count != 41 || scanned != 1 {
		t.Fatalf("scan matches = %+v (scanned %d)", g.Matches, scanned)
	}

	// Deleted is not selected for this path: nothing is reported.
	c.t = c.t.Add(15 * time.Minute)
	if err := os.Remove(ledger); err != nil {
		t.Fatal(err)
	}
	m.CheckWith(w, rules)
	if find(m.Groups(), ledger, protocol.FIMDeleted) != nil {
		t.Fatal("a deletion was reported on a path that does not watch deletions")
	}
}

func TestPermissionChangeIsItsOwnKind(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("permission bits are not meaningful on Windows")
	}
	dir := t.TempDir()
	sudoers := filepath.Join(dir, "sudoers")
	c := &clock{t: fixedStart}
	write(t, sudoers, "root ALL=(ALL) ALL", c.t.Add(-time.Hour))
	if err := os.Chmod(sudoers, 0o440); err != nil {
		t.Fatal(err)
	}
	m := New(Options{Now: c.now, Log: quiet, GOOS: "linux", Markers: []string{}, Owner: func(fs.FileInfo) string { return "root" }})
	w := []Watch{{Path: sudoers, Category: CatSudoers}}
	m.Check(w)
	c.t = c.t.Add(15 * time.Minute)
	if err := os.Chmod(sudoers, 0o644); err != nil {
		t.Fatal(err)
	}
	m.Check(w)
	g := find(m.Groups(), sudoers, protocol.FIMPermissions)
	if g == nil {
		t.Fatalf("permission change not reported: %+v", m.Groups())
	}
	if g.ModeBefore != "0440" || g.ModeAfter != "0644" || g.Owner != "root" {
		t.Fatalf("detail = %+v", g)
	}
	if find(m.Groups(), sudoers, protocol.FIMChanged) != nil {
		t.Fatal("a mode-only change was also reported as a content change")
	}
	// The same rule with permissions not selected reports nothing.
	m2 := New(Options{Now: c.now, Log: quiet, GOOS: "linux", Markers: []string{}})
	rules := []protocol.FIMWatch{{Path: sudoers, Ops: []string{protocol.FIMOpModified}}}
	m2.CheckWith(w, rules)
	c.t = c.t.Add(15 * time.Minute)
	if err := os.Chmod(sudoers, 0o600); err != nil {
		t.Fatal(err)
	}
	m2.CheckWith(w, rules)
	if len(m2.Groups()) != 0 {
		t.Fatalf("unselected kind reported: %+v", m2.Groups())
	}
}

func TestFIMOpAllowed(t *testing.T) {
	if !protocol.FIMOpAllowed(nil, protocol.FIMDeleted) {
		t.Fatal("empty ops must allow every kind")
	}
	if !protocol.FIMOpAllowed([]string{"modified"}, protocol.FIMChanged) {
		t.Fatal("modified must select the changed kind")
	}
	if protocol.FIMOpAllowed([]string{"modified"}, protocol.FIMPermissions) {
		t.Fatal("modified must not select permissions")
	}
}
