package deploy_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// jamfUninstallFor writes a copy of the Jamf uninstall script that uses a
// test's stand-in agent and skips the root check, which is all a test cannot
// satisfy.
func jamfUninstallFor(t *testing.T, dir, agent string) string {
	t.Helper()
	raw, err := os.ReadFile("macos/jamf/uninstall-agent.sh")
	if err != nil {
		t.Fatal(err)
	}
	body := string(raw)
	for from, to := range map[string]string{
		"\nAGENT=/usr/local/bin/dssone-agent\n": "\nAGENT=" + agent + "\n",
		`if [ "$(id -u)" -ne 0 ]; then`:         "if false; then",
	} {
		if !strings.Contains(body, from) {
			t.Fatalf("uninstall-agent.sh no longer has %q", strings.TrimSpace(from))
		}
		body = strings.Replace(body, from, to, 1)
	}
	path := filepath.Join(dir, "uninstall-agent.sh")
	if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

// The Jamf removal passes the uninstall code (parameter 5, or
// DSSONE_UNINSTALL_CODE) to the agent, never prints it, and on a refusal
// fails the policy with the agent left in place.
func TestJamfUninstallPassesTheUninstallCode(t *testing.T) {
	const code = "ABCD-EFGH-IJKL-MNOP"
	for _, tc := range []struct {
		name     string
		args     []string
		env      map[string]string
		wantArgv string
		wantFail bool
	}{
		{name: "no code", args: []string{"/", "mac", "admin", ""},
			wantArgv: "argv: [uninstall]\n"},
		{name: "code as parameter 5", args: []string{"/", "mac", "admin", "", code},
			wantArgv: "argv: [uninstall] [-code] [" + code + "]\n"},
		{name: "purge and code", args: []string{"/", "mac", "admin", "purge", code},
			wantArgv: "argv: [uninstall] [-purge] [-code] [" + code + "]\n"},
		{name: "code from the environment", args: []string{"/", "mac", "admin"},
			env:      map[string]string{"DSSONE_UNINSTALL_CODE": code},
			wantArgv: "argv: [uninstall] [-code] [" + code + "]\n"},
		{name: "refused", args: []string{"/", "mac", "admin"},
			env: map[string]string{
				"FAKE_UNINSTALL_OUT": `level=ERROR msg=fatal err="uninstall refused: tamper protection is on"`,
				"FAKE_UNINSTALL_RC":  "1",
			},
			wantArgv: "argv: [uninstall]\n", wantFail: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			agent, calls := fakeAgent(t, dir, true, "0")
			env := map[string]string{"CALLS_FILE": calls}
			for k, v := range tc.env {
				env[k] = v
			}
			r := runScript(t, jamfUninstallFor(t, dir, agent), env, tc.args...)
			if failed := r.err != nil; failed != tc.wantFail {
				t.Fatalf("failed = %v, want %v:\n%s", failed, tc.wantFail, r.out)
			}
			if !strings.Contains(r.calls, tc.wantArgv) {
				t.Errorf("agent called with:\n%s\nwant %q", r.calls, tc.wantArgv)
			}
			if strings.Contains(r.out, code) {
				t.Error("the uninstall code appears in the policy log")
			}
			_, err := os.Stat(agent)
			if kept := err == nil; kept != tc.wantFail {
				t.Errorf("agent binary kept = %v, want %v", kept, tc.wantFail)
			}
			if tc.wantFail && !strings.Contains(r.out, "parameter 5") {
				t.Errorf("a refusal does not say how to give the code:\n%s", r.out)
			}
		})
	}
}
