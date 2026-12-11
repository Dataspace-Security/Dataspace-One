package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// applyBlocked replaces the packages this device must not install. The list
// arrives on every sync. A ticket signed before the block is refused at
// install time; rollback is not on this list's path.
func (m *Manager) applyBlocked(ids []string) {
	set := map[string]struct{}{}
	for _, id := range ids {
		if id != "" {
			set[id] = struct{}{}
		}
	}
	m.mu.Lock()
	m.blocked = set
	root := ""
	if m.store != nil {
		root = m.store.Root
	}
	m.mu.Unlock()
	if root == "" {
		return
	}
	path := filepath.Join(filepath.Dir(root), "blocked.json")
	raw, err := json.Marshal(ids)
	if err != nil {
		return
	}
	_ = os.WriteFile(path, raw, 0o600)
}

func (m *Manager) loadBlocked() {
	if m.store == nil {
		return
	}
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(m.store.Root), "blocked.json"))
	if err != nil {
		return
	}
	var ids []string
	if err := json.Unmarshal(raw, &ids); err != nil {
		m.log.Warn("blocked-patch list is corrupt; no patch is blocked until it is set again",
			"path", filepath.Join(filepath.Dir(m.store.Root), "blocked.json"), "err", err)
		return
	}
	set := map[string]struct{}{}
	for _, id := range ids {
		if id != "" {
			set[id] = struct{}{}
		}
	}
	m.mu.Lock()
	m.blocked = set
	m.mu.Unlock()
}

func (m *Manager) packageBlocked(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.blocked[id]
	return ok
}
