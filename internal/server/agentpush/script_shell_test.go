package agentpush

import (
	"os/exec"
	"strings"
	"testing"
)

// The install script is valid POSIX shell (dash is the strictest common sh).
func TestScriptParsesAsPOSIXShell(t *testing.T) {
	sh, err := exec.LookPath("dash")
	if err != nil {
		if sh, err = exec.LookPath("sh"); err != nil {
			t.Skip("no shell")
		}
	}
	cmd := exec.Command(sh, "-n")
	cmd.Stdin = strings.NewReader(Script("https://one.example.com", "dsone1.abc_DEF-123"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("sh -n: %v %s", err, out)
	}
}
