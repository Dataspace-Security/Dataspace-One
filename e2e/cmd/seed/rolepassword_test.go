package main

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/storetest"
)

// TestRolePasswordDrift is the "single source of truth" guard for the
// bootstrap role password.
//
// The password is used from two trees: the Go test suites and the seed build
// their role connections from storetest.RolePassword, while e2e/run.sh -- a
// shell script that cannot import Go -- spells it as the ROLE_PASSWORD
// default. The two copies can only drift silently, and a drifted default is a
// server that starts with the wrong role credentials and fails opaquely at
// /readyz. This test reads e2e/run.sh from the repository and asserts its
// default still equals the Go constant, so the shell-side mirror is pinned
// to the Go-side source of truth.
func TestRolePasswordDrift(t *testing.T) {
	root, err := seedRepoRoot()
	if err != nil {
		t.Fatalf("locate the repository: %v", err)
	}
	path := filepath.Join(root, "e2e", "run.sh")
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open e2e/run.sh: %v", err)
	}
	defer f.Close()

	var roleLine string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.Contains(line, "DLP_E2E_ROLE_PASSWORD") {
			roleLine = line
			break
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("read e2e/run.sh: %v", err)
	}
	if roleLine == "" {
		t.Fatalf("e2e/run.sh has no DLP_E2E_ROLE_PASSWORD line; the role password default is gone")
	}

	// The default is the literal inside the ${DLP_E2E_ROLE_PASSWORD:-...}
	// expansion: it must be the Go constant, spelled nowhere else.
	want := "DLP_E2E_ROLE_PASSWORD:-" + storetest.RolePassword + "}"
	if !strings.Contains(roleLine, want) {
		t.Fatalf("e2e/run.sh's ROLE_PASSWORD default drifted from storetest.RolePassword:\n  run.sh line: %s\n  want it to contain: %s",
			roleLine, want)
	}
}

// seedRepoRoot walks up from the test's working directory to the directory
// that holds go.mod. (The seed package sits in e2e/cmd/seed, so it needs the
// directory several levels up rather than a package-local one.)
func seedRepoRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", os.ErrNotExist
		}
		dir = parent
	}
}
