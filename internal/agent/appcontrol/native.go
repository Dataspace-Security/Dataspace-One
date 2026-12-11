package appcontrol

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"sync"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// NativeManager keeps the Windows native policy in step with the settings.
// It applies a policy only when its content changed, and removes the one it
// applied when native policy is switched off. Elsewhere Sync does nothing.
type NativeManager struct {
	Dir string
	Log *slog.Logger // nil: slog.Default
	mu  sync.Mutex
	st  nativeState
}

// nativeState is kept on disk, so a restart neither re-applies an unchanged
// policy nor forgets one it must remove.
type nativeState struct {
	Kind    string                       `json:"kind"`
	Hash    string                       `json:"hash"`
	Version int                          `json:"version"`
	Status  *protocol.NativePolicyStatus `json:"status,omitempty"`
}

func (n *NativeManager) statePath() string { return filepath.Join(n.Dir, "appcontrol-native.json") }

func (n *NativeManager) load() {
	b, err := os.ReadFile(n.statePath())
	if err == nil {
		if err := json.Unmarshal(b, &n.st); err != nil {
			n.st = nativeState{}
			n.logger().Warn("native app control policy state is corrupt; starting from none", "path", n.statePath(), "err", err)
		}
	}
}

// save records the state; a failure is logged, since a lost record means
// the next start re-applies an unchanged policy or forgets to remove one.
func (n *NativeManager) save() {
	if err := n.saveErr(); err != nil {
		n.logger().Warn("could not save the native app control policy state", "path", n.statePath(), "err", err)
	}
}

func (n *NativeManager) saveErr() error {
	b, err := json.Marshal(n.st)
	if err != nil {
		return err
	}
	tmp := n.statePath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, n.statePath()); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func (n *NativeManager) logger() *slog.Logger {
	if n.Log != nil {
		return n.Log
	}
	return slog.Default()
}

// Sync applies, updates or removes the native policy and returns its status
// (nil when none is managed).
func (n *NativeManager) Sync(ctx context.Context, s *protocol.AppControlSettings) *protocol.NativePolicyStatus {
	if n == nil {
		return nil
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.st.Kind == "" && n.st.Hash == "" {
		n.load()
	}
	return syncNative(ctx, n, s)
}
