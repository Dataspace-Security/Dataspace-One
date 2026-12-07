//go:build linux

package agent

import (
	"context"
	"os/exec"
	"testing"
	"time"
)

// P9: the dpkg clean-up after a failed install is bounded by its own
// timeout, even when the install's context has already expired.
func TestRepairDpkgTimesOut(t *testing.T) {
	if _, err := exec.LookPath("sleep"); err != nil {
		t.Skip("no sleep binary")
	}
	oldT, oldC := dpkgConfigureTimeout, dpkgConfigureCmd
	t.Cleanup(func() { dpkgConfigureTimeout, dpkgConfigureCmd = oldT, oldC })
	dpkgConfigureTimeout = 200 * time.Millisecond
	dpkgConfigureCmd = func(ctx context.Context) *exec.Cmd { return exec.CommandContext(ctx, "sleep", "30") }

	expired, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	if err := repairDpkg(expired); err == nil {
		t.Fatal("a hung dpkg --configure -a reported success")
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("repairDpkg took %s; the timeout did not stop it", d)
	}
}
