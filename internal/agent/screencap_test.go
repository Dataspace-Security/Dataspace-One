package agent

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/dataspace-security/dssone/internal/agent/decision"
	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// A blocked screenshot is taken away into the vault (it cannot be
// un-taken); a block on any other channel moves nothing, and an unenforced
// verdict moves nothing.
func TestABlockedScreenshotGoesToTheVault(t *testing.T) {
	a, _, _ := opsAgent(t)
	v, err := openVault(a.cfg.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	a.vault = v
	shot := filepath.Join(t.TempDir(), "Screenshot From 2026-12-09.png")
	if err := os.WriteFile(shot, []byte("\x89PNG\r\n\x1a\nimage"), 0o600); err != nil {
		t.Fatal(err)
	}
	res := func(channel string, v policy.Verdict, applied bool) decision.Result {
		r := decision.Result{Verdict: v, Applied: applied}
		r.Event = protocol.Event{Channel: channel, Object: protocol.Object{Path: shot}}
		return r
	}
	if !a.shouldQuarantine(res("screenshot", policy.Block, true)) {
		t.Error("a blocked screenshot is not taken away")
	}
	if a.shouldQuarantine(res("screenshot", policy.Block, false)) {
		t.Error("a monitor-mode block moved the screenshot")
	}
	if a.shouldQuarantine(res("file", policy.Block, true)) {
		t.Error("a block on another channel moved the file")
	}
	if !a.shouldQuarantine(res("file", policy.Quarantine, true)) {
		t.Error("quarantine itself stopped working")
	}
}
