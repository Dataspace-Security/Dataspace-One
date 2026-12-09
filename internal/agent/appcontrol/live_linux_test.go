//go:build linux

package appcontrol

import (
	"context"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// TestLiveExecGate needs root (fanotify permission events). Run it with:
//
//	sudo -E go test -run TestLiveExecGate ./internal/agent/appcontrol/
func TestLiveExecGate(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root for fanotify")
	}
	src, err := exec.LookPath("true")
	if err != nil {
		t.Skip("no true binary")
	}
	b, _ := os.ReadFile(src)
	exe := filepath.Join(t.TempDir(), "blockme")
	if err := os.WriteFile(exe, b, 0o755); err != nil {
		t.Fatal(err)
	}
	var m atomic.Pointer[Matcher]
	m.Store(Compile(&protocol.AppControlSettings{Mode: "enforce", Rules: []protocol.AppRule{{ID: "r", Match: "name", Value: "blockme"}}}))
	var hits atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errc := make(chan error, 1)
	go func() {
		errc <- Start(ctx, Options{Current: m.Load, Record: func(Hit, int32, bool) { hits.Add(1) }, OwnPID: -1},
			slog.New(slog.NewTextHandler(io.Discard, nil)))
	}()
	time.Sleep(500 * time.Millisecond)
	if err := exec.Command(exe).Run(); err == nil {
		t.Fatal("a listed program ran in enforce mode")
	}
	m.Store(Compile(&protocol.AppControlSettings{Mode: "audit", Rules: []protocol.AppRule{{ID: "r", Match: "name", Value: "blockme"}}}))
	if err := exec.Command(exe).Run(); err != nil {
		t.Fatalf("audit mode stopped the program: %v", err)
	}
	if hits.Load() < 2 {
		t.Fatalf("recorded %d starts, want 2", hits.Load())
	}
	cancel()
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
}
