package appcontrol

import (
	"context"
	"encoding/json"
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
		_ = json.Unmarshal(b, &n.st)
	}
}

func (n *NativeManager) save() {
	b, _ := json.Marshal(n.st)
	_ = os.WriteFile(n.statePath(), b, 0o600)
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
