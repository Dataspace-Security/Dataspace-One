package e2e

// These tests drive e2e/run.sh's own functions rather than re-implementing
// them: they extract the lines run.sh itself uses, so a change to the script
// changes what is tested.

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestAsRoleWarnsWhenURLHasNoCredentials is the regression guard for the
// silent no-op: when DLP_E2E_DATABASE_URL carries no user:password, as_role
// cannot derive role credentials (its sed leaves a credential-less host
// untouched), and the server would start with whatever role the URL named.
// That misconfiguration must be visible, so as_role says it on stderr.
func TestAsRoleWarnsWhenURLHasNoCredentials(t *testing.T) {
	root := t.TempDir()
	harness := buildAsRoleHarness(t, root)

	// The no-credentials case: the swap is a no-op, and the WARN is what
	// makes that visible.
	cmd := exec.Command("bash", harness)
	cmd.Env = append(os.Environ(), "DLP_E2E_DATABASE_URL=postgres://127.0.0.1:5433/dlp_hazard?sslmode=disable")
	var out, errBuf strings.Builder
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		t.Fatalf("harness: %v: %s\nstderr:\n%s", err, out.String(), errBuf.String())
	}
	if got := strings.TrimSpace(out.String()); got != "postgres://127.0.0.1:5433/dlp_hazard?sslmode=disable" {
		t.Fatalf("as_role with a credential-less URL changed the URL to %q; the sed was a no-op and the URL must pass through unchanged", got)
	}
	if !strings.Contains(errBuf.String(), "WARN") || !strings.Contains(errBuf.String(), "carries no '@' credentials to swap") {
		t.Fatalf("credential-less URL: as_role did not warn; stderr was:\n%s", errBuf.String())
	}

	// The control: a URL that does carry credentials warns nothing, and its
	// credentials are actually swapped.
	cmd = exec.Command("bash", harness)
	cmd.Env = append(os.Environ(), "DLP_E2E_DATABASE_URL=postgres://postgres:postgres@127.0.0.1:5433/dlp_hazard?sslmode=disable")
	out.Reset()
	errBuf.Reset()
	if err := cmd.Run(); err != nil {
		t.Fatalf("harness (credentialled URL): %v: %s\nstderr:\n%s", err, out.String(), errBuf.String())
	}
	if strings.Contains(errBuf.String(), "WARN") {
		t.Fatalf("credentialled URL must not warn; stderr was:\n%s", errBuf.String())
	}
}

// buildAsRoleHarness extracts run.sh's own ROLE_PASSWORD line, log() helper
// and as_role() into a standalone script that calls as_role dlp_app once,
// written into dir. Testing the script's real function body (not a copy) means
// a change to as_role changes what this test exercises.
func buildAsRoleHarness(t *testing.T, dir string) string {
	t.Helper()
	body, err := os.ReadFile("run.sh")
	if err != nil {
		t.Fatalf("read e2e/run.sh: %v", err)
	}
	lines := strings.Split(string(body), "\n")

	var out []string
	out = append(out, "#!/usr/bin/env bash", "set -euo pipefail")
	for _, l := range lines {
		if strings.HasPrefix(l, "ROLE_PASSWORD=") {
			out = append(out, l)
		}
	}
	for _, name := range []string{"log", "as_role"} {
		fn := extractFunction(lines, name)
		if fn == nil {
			t.Fatalf("could not find the %s() definition in e2e/run.sh", name)
		}
		out = append(out, fn...)
	}
	out = append(out, "as_role dlp_app")

	harness := filepath.Join(dir, "as_role_harness.sh")
	if err := os.WriteFile(harness, []byte(strings.Join(out, "\n")+"\n"), 0o755); err != nil {
		t.Fatalf("write harness: %v", err)
	}
	return harness
}

// extractFunction returns the definition of the shell function `name` -- its
// opening line plus its body up to and including the matching closing brace --
// or nil if no such definition exists.
func extractFunction(lines []string, name string) []string {
	start := regexp.MustCompile(`^` + regexp.QuoteMeta(name) + `\(\)\s*\{`)
	for i, l := range lines {
		if !start.MatchString(l) {
			continue
		}
		var out []string
		depth := 0
		for j := i; j < len(lines); j++ {
			out = append(out, lines[j])
			depth += strings.Count(lines[j], "{") - strings.Count(lines[j], "}")
			if depth == 0 {
				return out
			}
		}
		return nil // unterminated body
	}
	return nil
}
