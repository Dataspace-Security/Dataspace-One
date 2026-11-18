package deploy

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The restore-drill runbook, its script, the CI job that runs it and the
// server's preflight checks are four files that must agree. Nothing but
// discipline holds them together otherwise, so this test does. It is separate
// from deploy_test.go, which checks the compose manifests.

// Re-declared rather than shared: deploy_test.go is a different package and is
// deliberately left alone.
var runbookDeclaredFlag = regexp.MustCompile(`flag\.\w+Var\([^,]+,\s*"([a-z][a-z0-9-]*)"`)

func readRepoFile(t *testing.T, rel ...string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(append([]string{".."}, rel...)...))
	if err != nil {
		t.Fatalf("read %s: %v", filepath.Join(rel...), err)
	}
	return string(raw)
}

func serverFlags(t *testing.T) map[string]bool {
	t.Helper()
	dir := filepath.Join("..", "cmd", "dssone-server")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read cmd/dssone-server: %v", err)
	}
	declared := map[string]bool{}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range runbookDeclaredFlag.FindAllStringSubmatch(string(raw), -1) {
			declared[m[1]] = true
		}
	}
	if len(declared) < 5 {
		t.Fatalf("only found %d declared flags; the pattern has stopped matching", len(declared))
	}
	return declared
}

func TestRestoreDrillRunbookIsConsistent(t *testing.T) {
	runbook := readRepoFile(t, "docs", "runbooks", "restore-drill.md")

	flags := serverFlags(t)
	for _, f := range []string{"verify", "migrate"} {
		if !flags[f] {
			t.Errorf("cmd/dssone-server does not declare -%s, which the runbook depends on", f)
		}
		if !strings.Contains(runbook, "-"+f) {
			t.Errorf("the restore-drill runbook does not mention -%s", f)
		}
	}

	// The script exists and is referenced from both places that must run it.
	script := readRepoFile(t, "scripts", "restore-drill.sh")
	if !strings.HasPrefix(script, "#!") {
		t.Error("scripts/restore-drill.sh has no shebang")
	}
	if !strings.Contains(runbook, "scripts/restore-drill.sh") {
		t.Error("the runbook does not reference scripts/restore-drill.sh")
	}
	ci := readRepoFile(t, ".github", "workflows", "ci.yml")
	if !strings.Contains(ci, "scripts/restore-drill.sh") {
		t.Error(".github/workflows/ci.yml does not run scripts/restore-drill.sh")
	}
	if !strings.Contains(ci, "restore-drill:") {
		t.Error(".github/workflows/ci.yml has no restore-drill job")
	}

	// Every check preflight emits is explained in the runbook, and the script
	// requires each of them in the report.
	for _, check := range []string{
		"schema", "key manager", "deployment key", "sealed values",
		"object store", "patch repository", "patch signing key", "email relay",
		"audit chain",
	} {
		if !strings.Contains(runbook, check) {
			t.Errorf("the runbook does not explain the %q check", check)
		}
		if !strings.Contains(script, `"`+check+`"`) {
			t.Errorf("scripts/restore-drill.sh does not require the %q line", check)
		}
	}
}

// Every check name the runbook promises must still be one preflight emits.
func TestRunbookCheckNamesExistInPreflight(t *testing.T) {
	var source strings.Builder
	dir := filepath.Join("..", "internal", "server", "preflight")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".go") && !strings.HasSuffix(e.Name(), "_test.go") {
			raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
			if err != nil {
				t.Fatal(err)
			}
			source.Write(raw)
		}
	}
	for _, check := range []string{
		"schema", "key manager", "deployment key", "sealed values",
		"object store", "patch repository", "patch signing key", "email relay",
		"audit chain",
	} {
		if !strings.Contains(source.String(), `Name: "`+check+`"`) {
			t.Errorf("internal/server/preflight no longer emits a %q check", check)
		}
	}
}
